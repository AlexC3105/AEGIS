//! Audit chain record encoding, chain verification and signed checkpoints.
//!
//! This module is storage-free and shared by every backend and every public verifier, so
//! the chain bytes and checkpoint digests are identical everywhere.
//!
//! # Chain v2 record encoding
//!
//! ```text
//! "aegis.audit.record.v2" || i64_be(idx) || u32_be(len(event_type)) || event_type
//!   || i64_be(recorded_at_ms) || u32_be(len(event_bytes)) || event_bytes
//! ```
//! The record bytes are appended to a [`HashChain`], so the index, event type, timestamp
//! and event payload of every entry are covered by the chain head.
//!
//! # Signed checkpoints
//!
//! ```text
//! digest = SHA-256("aegis.audit.checkpoint.v1" || u64_be(index) || head || u64_be(time_ms))
//! ```
//! `index` is the number of entries covered (`0..index`) and `head` the chain head after
//! them (the genesis head when `index` is 0). The digest is signed with the backend
//! Ed25519 key. A checkpoint retained outside the database lets an operator detect
//! truncation below `index` and any rewrite of entries before `index`. Truncation after
//! the latest retained checkpoint, or without one, is not detectable.

use crate::hash_chain::HashChain;
use base64ct::{Base64UrlUnpadded, Encoding};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Domain label of the audit record encoding that the hash chain covers (chain v2).
pub const AUDIT_RECORD_LABEL: &[u8] = b"aegis.audit.record.v2";
/// Domain label of the signed checkpoint digest.
pub const CHECKPOINT_LABEL: &[u8] = b"aegis.audit.checkpoint.v1";
pub const CHECKPOINT_VERSION: u8 = 1;

/// Canonical chain v2 bytes of one audit record.
pub fn record_bytes(
    idx: i64,
    event_type: &str,
    recorded_at_ms: i64,
    event_bytes: &[u8],
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(AUDIT_RECORD_LABEL.len() + 28 + event_type.len() + event_bytes.len());
    out.extend_from_slice(AUDIT_RECORD_LABEL);
    out.extend_from_slice(&idx.to_be_bytes());
    out.extend_from_slice(&(event_type.len() as u32).to_be_bytes());
    out.extend_from_slice(event_type.as_bytes());
    out.extend_from_slice(&recorded_at_ms.to_be_bytes());
    out.extend_from_slice(&(event_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(event_bytes);
    out
}

/// A persisted audit record. `chain_head` is the chain head after this entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditRecord {
    pub idx: i64,
    pub event_type: String,
    pub event_bytes: Vec<u8>,
    pub event_hash: Vec<u8>,
    pub chain_head: Vec<u8>,
    pub recorded_at_ms: i64,
}

/// Result of recomputing the chain from genesis.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ChainReport {
    pub valid: bool,
    /// Number of records examined.
    pub entries: u64,
    /// Head after the last valid entry (genesis head when none).
    pub head_hex: String,
    /// Position of the first inconsistency, when invalid.
    pub first_invalid_index: Option<u64>,
    /// Machine-readable problem code: `index_gap_or_reorder`, `event_hash_mismatch` or
    /// `chain_head_mismatch`.
    pub problem: Option<&'static str>,
}

/// Recompute the whole chain. `records` must be in ascending stored `idx` order.
///
/// Detects modified events, event types, timestamps and indexes, modified hashes, broken
/// head links, deletions in the middle and reordering. Tail truncation and a full rewrite
/// with recomputed heads are detectable only against a retained checkpoint.
pub fn verify_records(records: &[AuditRecord]) -> ChainReport {
    let mut chain = HashChain::new();
    let mut last_good = HashChain::genesis_head();
    for (pos, r) in records.iter().enumerate() {
        let problem = if r.idx != pos as i64 {
            Some("index_gap_or_reorder")
        } else {
            let rb = record_bytes(r.idx, &r.event_type, r.recorded_at_ms, &r.event_bytes);
            let computed: [u8; 32] = Sha256::digest(&rb).into();
            if computed.as_slice() != r.event_hash.as_slice() {
                Some("event_hash_mismatch")
            } else {
                let e = chain.append(&rb);
                if e.head.as_slice() != r.chain_head.as_slice() {
                    Some("chain_head_mismatch")
                } else {
                    last_good = e.head;
                    None
                }
            }
        };
        if let Some(p) = problem {
            return ChainReport {
                valid: false,
                entries: records.len() as u64,
                head_hex: hex::encode(last_good),
                first_invalid_index: Some(pos as u64),
                problem: Some(p),
            };
        }
    }
    ChainReport {
        valid: true,
        entries: records.len() as u64,
        head_hex: hex::encode(last_good),
        first_invalid_index: None,
        problem: None,
    }
}

pub fn checkpoint_digest(index: u64, head: &[u8; 32], time_ms: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CHECKPOINT_LABEL);
    h.update(index.to_be_bytes());
    h.update(head);
    h.update(time_ms.to_be_bytes());
    h.finalize().into()
}

/// Wire and file form of a signed checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCheckpoint {
    pub v: u8,
    /// Number of audit entries covered.
    pub index: u64,
    pub head_hex: String,
    pub time_ms: u64,
    pub kid: String,
    /// Ed25519 signature over [`checkpoint_digest`], base64url without padding.
    pub signature_b64u: String,
}

pub fn sign_checkpoint(
    index: u64,
    head: &[u8; 32],
    time_ms: u64,
    kid: &str,
    signer: &SigningKey,
) -> SignedCheckpoint {
    let sig: Signature = signer.sign(&checkpoint_digest(index, head, time_ms));
    SignedCheckpoint {
        v: CHECKPOINT_VERSION,
        index,
        head_hex: hex::encode(head),
        time_ms,
        kid: kid.to_string(),
        signature_b64u: Base64UrlUnpadded::encode_string(&sig.to_bytes()),
    }
}

/// Verify the checkpoint signature with the pinned key and key id. Returns the head.
pub fn verify_checkpoint_signature(
    cp: &SignedCheckpoint,
    key: &VerifyingKey,
    pinned_kid: &str,
) -> Result<[u8; 32], &'static str> {
    if cp.v != CHECKPOINT_VERSION {
        return Err("checkpoint_version_unsupported");
    }
    if cp.kid != pinned_kid {
        return Err("checkpoint_kid_mismatch");
    }
    let head: [u8; 32] = hex::decode(&cp.head_hex)
        .ok()
        .and_then(|v| v.as_slice().try_into().ok())
        .ok_or("checkpoint_malformed")?;
    let sig: [u8; 64] = Base64UrlUnpadded::decode_vec(&cp.signature_b64u)
        .ok()
        .and_then(|v| v.as_slice().try_into().ok())
        .ok_or("checkpoint_malformed")?;
    key.verify_strict(
        &checkpoint_digest(cp.index, &head, cp.time_ms),
        &Signature::from_bytes(&sig),
    )
    .map_err(|_| "checkpoint_signature_invalid")?;
    Ok(head)
}

/// Outcome of checking stored records against a retained checkpoint.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CheckpointReport {
    pub valid: bool,
    pub index: u64,
    /// `log_truncated_before_checkpoint`, `index_gap_or_reorder`,
    /// `history_rewritten_before_checkpoint` or a signature problem code.
    pub problem: Option<&'static str>,
}

/// Check that the stored log still contains, unchanged, everything the checkpoint covers.
/// The head is recomputed from the record bytes, so a rewrite with recomputed stored heads
/// is still detected.
pub fn verify_against_checkpoint(
    records: &[AuditRecord],
    cp: &SignedCheckpoint,
    key: &VerifyingKey,
    pinned_kid: &str,
) -> CheckpointReport {
    let fail = |p| CheckpointReport {
        valid: false,
        index: cp.index,
        problem: Some(p),
    };
    let head = match verify_checkpoint_signature(cp, key, pinned_kid) {
        Ok(h) => h,
        Err(p) => return fail(p),
    };
    if (records.len() as u64) < cp.index {
        return fail("log_truncated_before_checkpoint");
    }
    let mut chain = HashChain::new();
    let mut computed = HashChain::genesis_head();
    for (pos, r) in records.iter().take(cp.index as usize).enumerate() {
        if r.idx != pos as i64 {
            return fail("index_gap_or_reorder");
        }
        computed = chain
            .append(&record_bytes(
                r.idx,
                &r.event_type,
                r.recorded_at_ms,
                &r.event_bytes,
            ))
            .head;
    }
    if computed != head {
        return fail("history_rewritten_before_checkpoint");
    }
    CheckpointReport {
        valid: true,
        index: cp.index,
        problem: None,
    }
}

/// Chain report plus the optional checkpoint report, as printed by the verifier tools.
#[derive(Debug, Clone, Serialize)]
pub struct FullReport {
    pub chain: ChainReport,
    pub checkpoint: Option<CheckpointReport>,
}

impl FullReport {
    pub fn valid(&self) -> bool {
        self.chain.valid && self.checkpoint.as_ref().map(|c| c.valid).unwrap_or(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    fn rec(chain: &mut HashChain, idx: i64, ev: &[u8]) -> AuditRecord {
        let e = chain.append(&record_bytes(idx, "t", 0, ev));
        AuditRecord {
            idx,
            event_type: "t".into(),
            event_bytes: ev.to_vec(),
            event_hash: e.event_hash.to_vec(),
            chain_head: e.head.to_vec(),
            recorded_at_ms: 0,
        }
    }

    #[test]
    fn record_bytes_layout_is_pinned() {
        let b = record_bytes(1, "ab", 2, b"xyz");
        let mut want = b"aegis.audit.record.v2".to_vec();
        want.extend_from_slice(&1i64.to_be_bytes());
        want.extend_from_slice(&2u32.to_be_bytes());
        want.extend_from_slice(b"ab");
        want.extend_from_slice(&2i64.to_be_bytes());
        want.extend_from_slice(&3u32.to_be_bytes());
        want.extend_from_slice(b"xyz");
        assert_eq!(b, want);
    }

    #[test]
    fn checkpoint_detects_truncation_and_rewrite() {
        let sk = SigningKey::generate(&mut OsRng);
        let mut c = HashChain::new();
        let recs: Vec<_> = (0..5).map(|i| rec(&mut c, i, &[i as u8])).collect();
        let head: [u8; 32] = recs[3].chain_head.as_slice().try_into().unwrap();
        let cp = sign_checkpoint(4, &head, 1, "k", &sk);
        let vk = sk.verifying_key();
        assert!(verify_against_checkpoint(&recs, &cp, &vk, "k").valid);
        assert_eq!(
            verify_against_checkpoint(&recs[..3], &cp, &vk, "k").problem,
            Some("log_truncated_before_checkpoint")
        );
        let mut c2 = HashChain::new();
        let rewritten: Vec<_> = (0..5).map(|i| rec(&mut c2, i, &[9, i as u8])).collect();
        assert!(verify_records(&rewritten).valid);
        assert_eq!(
            verify_against_checkpoint(&rewritten, &cp, &vk, "k").problem,
            Some("history_rewritten_before_checkpoint")
        );
        assert_eq!(
            verify_against_checkpoint(&recs, &cp, &vk, "other").problem,
            Some("checkpoint_kid_mismatch")
        );
        let other = SigningKey::generate(&mut OsRng).verifying_key();
        assert_eq!(
            verify_against_checkpoint(&recs, &cp, &other, "k").problem,
            Some("checkpoint_signature_invalid")
        );
    }

    #[test]
    fn chain_covers_event_type_timestamp_index_and_order() {
        let mut c = HashChain::new();
        let recs: Vec<_> = (0..5).map(|i| rec(&mut c, i, &[i as u8])).collect();
        assert!(verify_records(&recs).valid);
        let mut typed = recs.clone();
        typed[2].event_type = "link_suspended".into();
        let mut timed = recs.clone();
        timed[2].recorded_at_ms = 1;
        for t in [typed, timed] {
            assert_eq!(verify_records(&t).problem, Some("event_hash_mismatch"));
        }
        let mut swapped = recs.clone();
        swapped.swap(1, 2);
        assert_eq!(
            verify_records(&swapped).problem,
            Some("index_gap_or_reorder")
        );
        let mut gap = recs.clone();
        gap.remove(1);
        assert_eq!(verify_records(&gap).first_invalid_index, Some(1));
    }
}
