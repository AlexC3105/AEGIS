//! SQLite schema, operation errors, audit append and the bounded rate limiter.

use aegis_crypto_core::audit::{record_bytes, AuditRecord};
use aegis_crypto_core::HashChain;
use sqlx::SqliteConnection;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Idempotent schema. The `audit_log` table and its trigger names match the layout that
/// the public verifier tools and the demonstration harness expect.
pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS enrollment_codes (
    code_hash BLOB PRIMARY KEY, partner_id BLOB NOT NULL, user_id BLOB NOT NULL,
    expires_at_ms INTEGER NOT NULL, used_at_ms INTEGER);
CREATE TABLE IF NOT EXISTS devices (
    device_id BLOB PRIMARY KEY, user_id BLOB NOT NULL, public_key BLOB NOT NULL,
    token_hash BLOB NOT NULL UNIQUE,
    claimed_os_tier TEXT NOT NULL CHECK (claimed_os_tier IN ('strong','standard','software')),
    claimed_secure_hw INTEGER NOT NULL, claimed_rooted INTEGER NOT NULL,
    claimed_app_version TEXT NOT NULL,
    hardware_assurance TEXT NOT NULL CHECK (hardware_assurance = 'unverified'),
    trust_tier_at_enroll TEXT NOT NULL CHECK (trust_tier_at_enroll = 'unverified'),
    enrolled_by_partner BLOB NOT NULL, enrolled_at_ms INTEGER NOT NULL,
    revoked_at_ms INTEGER, revocation_reason TEXT);
CREATE TABLE IF NOT EXISTS partner_links (
    partner_id BLOB NOT NULL, device_id BLOB NOT NULL, user_id BLOB NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active','suspended')),
    created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (partner_id, device_id));
CREATE TABLE IF NOT EXISTS challenges (
    challenge_id BLOB PRIMARY KEY, partner_id BLOB NOT NULL, user_id BLOB NOT NULL,
    device_id BLOB NOT NULL, canonical BLOB NOT NULL, nonce BLOB NOT NULL,
    issued_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
    consumed_at_ms INTEGER, decided_at_ms INTEGER, outcome TEXT, assertion_jws TEXT);
CREATE INDEX IF NOT EXISTS challenges_by_device ON challenges(device_id, consumed_at_ms);
CREATE TABLE IF NOT EXISTS audit_log (
    idx INTEGER PRIMARY KEY, event_type TEXT NOT NULL, event_bytes BLOB NOT NULL,
    event_hash BLOB NOT NULL, chain_head BLOB NOT NULL, recorded_at_ms INTEGER NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"#;

/// Operation failure. Each variant maps to one generic HTTP error with no detail.
#[derive(Debug)]
pub(crate) enum OpError {
    NotFound,
    Unauthorized,
    Invalid,
    RateLimited,
    Pending,
    LimitExceeded,
    /// Lock timeout, pool exhaustion or a COMMIT with unknown outcome. Never retried.
    Unavailable,
    /// Anything else. The detail goes to the log only.
    Internal(String),
}

impl From<sqlx::Error> for OpError {
    fn from(e: sqlx::Error) -> Self {
        let busy = match &e {
            sqlx::Error::PoolTimedOut => true,
            sqlx::Error::Database(db) => db
                .code()
                .and_then(|c| c.parse::<i32>().ok())
                .map(|c| matches!(c & 0xff, 5 | 6))
                .unwrap_or(false),
            _ => false,
        };
        if busy {
            tracing::warn!("database busy");
            OpError::Unavailable
        } else {
            OpError::Internal(e.to_string())
        }
    }
}

impl From<serde_json::Error> for OpError {
    fn from(e: serde_json::Error) -> Self {
        OpError::Internal(e.to_string())
    }
}

impl From<aegis_crypto_core::Error> for OpError {
    fn from(e: aegis_crypto_core::Error) -> Self {
        OpError::Internal(e.to_string())
    }
}

pub(crate) fn id16(v: &[u8]) -> Result<[u8; 16], OpError> {
    v.try_into()
        .map_err(|_| OpError::Internal("corrupt id".into()))
}

pub fn now_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Current chain length and head. On a write transaction the result is stable until COMMIT.
pub(crate) async fn chain_tail(conn: &mut SqliteConnection) -> Result<(u64, [u8; 32]), OpError> {
    let last: Option<(i64, Vec<u8>)> =
        sqlx::query_as("SELECT idx, chain_head FROM audit_log ORDER BY idx DESC LIMIT 1")
            .fetch_optional(&mut *conn)
            .await?;
    match last {
        None => Ok((0, HashChain::genesis_head())),
        Some((idx, head)) => Ok((
            idx as u64 + 1,
            head.as_slice()
                .try_into()
                .map_err(|_| OpError::Internal("corrupt chain head".into()))?,
        )),
    }
}

/// Append one audit record. PRECONDITION: `conn` is inside the caller's `BEGIN IMMEDIATE`
/// transaction, so the record commits or rolls back with the state change it describes.
pub(crate) async fn append_audit(
    conn: &mut SqliteConnection,
    event_type: &str,
    event: serde_json::Value,
) -> Result<(), OpError> {
    let bytes = serde_json::to_vec(&event)?;
    let (next, head) = chain_tail(conn).await?;
    let mut chain = if next == 0 {
        HashChain::new()
    } else {
        HashChain::resume(head, next)
    };
    let at = now_ms() as i64;
    let e = chain.append(&record_bytes(next as i64, event_type, at, &bytes));
    sqlx::query(
        "INSERT INTO audit_log (idx, event_type, event_bytes, event_hash, chain_head, recorded_at_ms)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(next as i64)
    .bind(event_type)
    .bind(bytes)
    .bind(e.event_hash.as_slice())
    .bind(e.head.as_slice())
    .bind(at)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

type RecordRow = (i64, String, Vec<u8>, Vec<u8>, Vec<u8>, i64);

fn to_record(r: RecordRow) -> AuditRecord {
    AuditRecord {
        idx: r.0,
        event_type: r.1,
        event_bytes: r.2,
        event_hash: r.3,
        chain_head: r.4,
        recorded_at_ms: r.5,
    }
}

const RECORD_COLS: &str = "idx, event_type, event_bytes, event_hash, chain_head, recorded_at_ms";

/// Every audit record in ascending stored order, in one statement (one WAL snapshot).
pub async fn load_records(conn: &mut SqliteConnection) -> Result<Vec<AuditRecord>, sqlx::Error> {
    let rows: Vec<RecordRow> = sqlx::query_as(&format!(
        "SELECT {RECORD_COLS} FROM audit_log ORDER BY idx ASC"
    ))
    .fetch_all(&mut *conn)
    .await?;
    Ok(rows.into_iter().map(to_record).collect())
}

/// Newest `limit` records, newest first, in one statement.
pub(crate) async fn tail_records(
    conn: &mut SqliteConnection,
    limit: i64,
) -> Result<Vec<AuditRecord>, OpError> {
    let rows: Vec<RecordRow> = sqlx::query_as(&format!(
        "SELECT {RECORD_COLS} FROM audit_log ORDER BY idx DESC LIMIT ?"
    ))
    .bind(limit)
    .fetch_all(&mut *conn)
    .await?;
    Ok(rows.into_iter().map(to_record).collect())
}

pub(crate) async fn record_at(
    conn: &mut SqliteConnection,
    idx: i64,
) -> Result<Option<AuditRecord>, OpError> {
    let row: Option<RecordRow> = sqlx::query_as(&format!(
        "SELECT {RECORD_COLS} FROM audit_log WHERE idx = ?"
    ))
    .bind(idx)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(row.map(to_record))
}

/// Fixed-window limiter with a hard bound on tracked keys. When full it purges expired
/// windows and otherwise refuses new keys (fails closed) instead of growing.
pub(crate) struct Limiter {
    buckets: HashMap<String, (Instant, Duration, u32)>,
    max_keys: usize,
}

impl Limiter {
    pub(crate) fn new(max_keys: usize) -> Self {
        Self {
            buckets: HashMap::new(),
            max_keys,
        }
    }

    pub(crate) fn allow(&mut self, key: &str, max: u32, window: Duration) -> bool {
        let now = Instant::now();
        if !self.buckets.contains_key(key) && self.buckets.len() >= self.max_keys {
            self.buckets
                .retain(|_, (start, w, _)| now.duration_since(*start) < *w);
            if self.buckets.len() >= self.max_keys {
                return false;
            }
        }
        let b = self
            .buckets
            .entry(key.to_string())
            .or_insert((now, window, 0));
        if now.duration_since(b.0) >= b.1 {
            *b = (now, window, 0);
        }
        if b.2 >= max {
            return false;
        }
        b.2 += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_is_bounded_and_fails_closed() {
        let mut l = Limiter::new(2);
        let w = Duration::from_secs(60);
        assert!(l.allow("a", 1, w));
        assert!(l.allow("b", 1, w));
        assert!(!l.allow("c", 1, w));
        assert!(!l.allow("a", 1, w));
        assert_eq!(l.buckets.len(), 2);
    }
}
