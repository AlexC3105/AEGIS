//! `aegis-demo-backend`: a bounded demonstration backend for the AEGIS portfolio edition.
//!
//! This crate is NOT the AEGIS trust engine. It is a small synthetic backend written for
//! the public portfolio edition against the documented wire contract, so the partner
//! console, the partner harness, the simulated device and the Android app can be run and
//! tested without any private crate. Its policy is deliberately bounded and labelled:
//!
//! - hardware assurance is always `unverified` and user verification is always
//!   `os_gated_unverified`. No attestation or biometric evidence is evaluated.
//! - `strict` (default) returns at best `step_up_required`.
//! - `portfolio-demo-v1` (explicit opt-in) may return `verified` with the reasons
//!   `ok_demo_profile_software_key` or `ok_demo_profile_unverified_hardware`, and every
//!   assertion names that profile.
//! - client claims can only lower an outcome.
//!
//! Every security-relevant state change and its audit record are written in one
//! `BEGIN IMMEDIATE` SQLite transaction on a single writer connection. Success is reported
//! only after COMMIT, which is the linearization point. Busy and unknown-commit cases give
//! a generic 503 and are never retried. Audit rows are append-only through triggers
//! (defense in depth only) and chained with the public chain v2 encoding from
//! `aegis_crypto_core::audit`.
//!
//! Development use only: loopback HTTP, a local signing key file and synthetic partners.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod config;
mod engine;
mod http;
mod store;

use crate::config::{LoadedConfig, PartnerFixture};
use crate::store::{Limiter, SCHEMA};
use aegis_crypto_core::audit::{verify_records, AuditRecord};
use anyhow::Context;
use axum::Router;
use ed25519_dalek::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::Connection;
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub use http::MAX_BODY_BYTES;
pub use store::now_ms;

/// Assurance profile selected by `AEGIS_ASSURANCE_PROFILE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssuranceProfile {
    /// Default. Without verified hardware evidence the best outcome is step-up.
    Strict,
    /// Explicit demonstration profile. May return a labelled `verified`.
    PortfolioDemoV1,
}

impl AssuranceProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            AssuranceProfile::Strict => "strict",
            AssuranceProfile::PortfolioDemoV1 => "portfolio-demo-v1",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "strict" => Some(AssuranceProfile::Strict),
            "portfolio-demo-v1" => Some(AssuranceProfile::PortfolioDemoV1),
            _ => None,
        }
    }
}

/// Everything needed to start the application in process.
pub struct AppContextConfig {
    pub database_url: String,
    pub admin_token: String,
    pub partners: Vec<PartnerFixture>,
    pub signing_key: SigningKey,
    pub signing_kid: String,
    pub issuer: String,
    pub assurance_profile: AssuranceProfile,
}

impl AppContextConfig {
    pub fn from_loaded(
        cfg: &LoadedConfig,
        database_url: String,
        issuer: String,
        assurance_profile: AssuranceProfile,
    ) -> Self {
        Self {
            database_url,
            admin_token: cfg.admin_token.clone(),
            partners: cfg.partners.clone(),
            signing_key: cfg.signing_key.clone(),
            signing_kid: cfg.kid.clone(),
            issuer,
            assurance_profile,
        }
    }
}

/// A started application: open database pools, keys and partner registry.
#[derive(Clone)]
pub struct AppContext {
    state: http::AppState,
    pub backend_verifying_key: VerifyingKey,
    pub kid: String,
    pub issuer: String,
    pub profile: AssuranceProfile,
}

impl AppContext {
    pub async fn start(cfg: AppContextConfig) -> anyhow::Result<Self> {
        let opts = SqliteConnectOptions::from_str(&cfg.database_url)?
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));
        // One writer connection: every write transaction queues here, then takes SQLite's
        // write lock with BEGIN IMMEDIATE.
        let writer = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .acquire_timeout(Duration::from_secs(10))
            .connect_with(opts)
            .await?;
        sqlx::raw_sql(SCHEMA).execute(&writer).await?;
        let reader = SqlitePoolOptions::new()
            .max_connections(4)
            .acquire_timeout(Duration::from_secs(10))
            .connect_with(
                SqliteConnectOptions::from_str(&cfg.database_url)?
                    .read_only(true)
                    .busy_timeout(Duration::from_secs(5)),
            )
            .await?;
        let mut partners = Vec::new();
        for p in &cfg.partners {
            let pid: [u8; 16] = hex::decode(&p.partner_id_hex)?
                .as_slice()
                .try_into()
                .context("partner_id_hex must be 16 bytes")?;
            tracing::info!(partner = %p.name, partner_id = %p.partner_id_hex, "partner registered");
            partners.push((Sha256::digest(p.token.as_bytes()).into(), pid));
        }
        let vk = cfg.signing_key.verifying_key();
        let engine = engine::Engine {
            writer,
            reader,
            key: cfg.signing_key,
            kid: cfg.signing_kid.clone(),
            issuer: cfg.issuer.clone(),
            profile: cfg.assurance_profile,
            prompts: Mutex::new(Limiter::new(10_000)),
        };
        let report = verify_records(
            &engine
                .audit_records()
                .await
                .map_err(|e| anyhow::anyhow!("cannot read audit log: {e:?}"))?,
        );
        if !report.valid {
            tracing::error!(problem = ?report.problem, "audit chain is invalid at startup");
        }
        tracing::info!(kid = %cfg.signing_kid, profile = cfg.assurance_profile.as_str(),
            "AEGIS demonstration backend ready (not the AEGIS trust engine)");
        Ok(Self {
            state: http::AppState {
                engine: Arc::new(engine),
                partners: Arc::new(partners),
                admin_hash: Sha256::digest(cfg.admin_token.as_bytes()).into(),
                limiter: Arc::new(Mutex::new(Limiter::new(10_000))),
                auth_failures: Arc::new(Mutex::new((Instant::now(), 0, 0))),
            },
            backend_verifying_key: vk,
            kid: cfg.signing_kid,
            issuer: cfg.issuer,
            profile: cfg.assurance_profile,
        })
    }
}

pub fn build_app(ctx: AppContext) -> Router {
    http::router(ctx.state)
}

/// Read every audit record of a database file opened read-only (for `audit-verify`).
pub async fn read_audit_file(db: &Path) -> anyhow::Result<Vec<AuditRecord>> {
    let opts = SqliteConnectOptions::new()
        .filename(db)
        .read_only(true)
        .create_if_missing(false);
    let mut conn = sqlx::SqliteConnection::connect_with(&opts)
        .await
        .context("cannot open database")?;
    store::load_records(&mut conn)
        .await
        .context("cannot read audit_log")
}
