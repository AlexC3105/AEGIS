//! `aegis-uniffi` — the **narrow** uniffi-rs bridge between AEGIS Rust and AEGIS clients.
//!
//! Per `docs/architecture.md` and the agreed Phase 4.3 scope, this crate exposes only the
//! **four** functions a mobile client genuinely needs:
//!
//! - [`encode_challenge`] — produce canonical TLV bytes from a `ChallengeRecord`.
//! - [`decode_challenge`] — parse canonical TLV bytes back into a `ChallengeRecord`.
//! - [`hash_intent`] — SHA-256 of the canonical encoding of an `IntentRecord`.
//! - [`verify_assertion`] — verify a `TrustAssertion` JWS against a backend public key.
//!
//! Anything beyond these four is intentionally out of scope. Adding to this surface is a
//! deliberate decision, not a routine extension. uniffi is treated as a stable contract;
//! every additional exported symbol is one more thing whose signature can break the
//! Android build when crypto-core evolves.
//!
//! The transcript digest a client signs is `SHA-256(encode_challenge(...))`; clients
//! compute it locally rather than trust the server's claim. Kotlin/Java can do the
//! SHA-256 with `java.security.MessageDigest` — no helper is needed on this surface.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use aegis_crypto_core::{
    verify_compact, AssertionExpectations, Challenge, ChallengeId, DeviceId, DisplayText, Intent,
    IntentType, Money, PartnerId, TrustedKey, UserId, AUDIENCE,
};
use ed25519_dalek::VerifyingKey as EdVerifier;
use thiserror::Error;

uniffi::setup_scaffolding!();

// =========================================================================================
// Errors
// =========================================================================================

#[derive(Debug, Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum AegisError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("malformed canonical encoding: {0}")]
    Decode(String),
    #[error("signature verification failed")]
    SignatureInvalid,
    #[error("crypto error: {0}")]
    Crypto(String),
}

impl From<aegis_crypto_core::Error> for AegisError {
    fn from(e: aegis_crypto_core::Error) -> Self {
        use aegis_crypto_core::Error::*;
        match e {
            SignatureInvalid => AegisError::SignatureInvalid,
            other => AegisError::Crypto(other.to_string()),
        }
    }
}

// =========================================================================================
// Records (Kotlin/Swift data classes after binding)
// =========================================================================================

#[derive(Debug, Clone, uniffi::Record)]
pub struct MoneyRecord {
    /// ISO 4217 alpha code, e.g. "USD".
    pub currency: String,
    /// Value in the currency's minor units (cents for USD, etc.).
    pub value_minor_units: i64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DisplayTextRecord {
    pub title: String,
    pub body: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct IntentRecord {
    pub intent_type: String,
    pub amount: Option<MoneyRecord>,
    pub party: Option<String>,
    pub scope_extra: Option<Vec<u8>>,
    pub display: DisplayTextRecord,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ChallengeRecord {
    pub v: u8,
    /// Exactly 16 bytes.
    pub challenge_id: Vec<u8>,
    /// Exactly 16 bytes.
    pub partner_id: Vec<u8>,
    /// Exactly 16 bytes.
    pub user_id: Vec<u8>,
    /// Exactly 16 bytes.
    pub device_id: Vec<u8>,
    pub intent: IntentRecord,
    pub audience: String,
    pub issued_at: u64,
    pub expires_at: u64,
    /// Exactly 32 bytes.
    pub nonce: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AssuranceRecord {
    /// "unverified" in this edition (no verified platform attestation).
    pub hardware: String,
    /// "os_gated_unverified": OS-gated key use that the server cannot prove was biometric.
    pub user_verification: String,
    /// "strict" or "portfolio-demo-v1".
    pub profile: String,
}

/// Device-reported values, never verified evidence. `secure_hardware_key` is the device's
/// local report that its key is in secure hardware, not remotely verified attestation.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SelfReportedDeviceStateRecord {
    pub os_tier: String,
    pub secure_hardware_key: bool,
    pub rooted_jailbroken_flag: bool,
    pub app_version: String,
}

/// Payload of a fully verified assertion (version 2). Only produced by `verify_assertion`
/// after every contextual check passed, so UI code may treat these fields as authoritative.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TrustAssertionPayloadRecord {
    pub v: u8,
    pub iss: String,
    pub aud: String,
    pub assertion_id: String,
    pub challenge_id: String,
    pub partner_id: String,
    /// One of: "verified" | "step_up_required" | "denied".
    pub outcome: String,
    pub outcome_reason: String,
    pub assurance: AssuranceRecord,
    pub self_reported_device_state: SelfReportedDeviceStateRecord,
    pub intent_digest: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub nonce_echo: String,
}

/// Trust anchor and context the client already holds. The key and key id must come from
/// an independently configured source (build configuration), never from the server response.
#[derive(Debug, Clone, uniffi::Record)]
pub struct AssertionContextRecord {
    /// 32-byte Ed25519 public key of the backend, pinned out of band.
    pub backend_ed25519_pubkey: Vec<u8>,
    /// Key id pinned together with the key.
    pub backend_kid: String,
    pub issuer: String,
    pub expected_partner_id_hex: String,
    pub expected_challenge_id_hex: String,
    pub expected_nonce_b64u: String,
    /// base64url(SHA-256(canonical challenge bytes)) computed locally by the client.
    pub expected_intent_digest_b64u: String,
    pub now_ms: u64,
    pub max_skew_ms: u64,
    /// Assurance profiles the client accepts, e.g. `["strict"]` or
    /// `["strict", "portfolio-demo-v1"]` for a labelled demonstration build.
    pub allowed_profiles: Vec<String>,
}

// =========================================================================================
// The four exported functions
// =========================================================================================

/// Encode a `ChallengeRecord` to canonical TLV bytes (crypto-spec.md §2.2).
#[uniffi::export]
pub fn encode_challenge(record: ChallengeRecord) -> Result<Vec<u8>, AegisError> {
    let challenge = record_to_challenge(record)?;
    Ok(challenge.canonical())
}

/// Decode canonical TLV bytes back into a `ChallengeRecord`. Errors on malformed input,
/// version mismatch, or audience mismatch (the server claim and the canonical bytes must
/// agree on the AEGIS audience).
#[uniffi::export]
pub fn decode_challenge(bytes: Vec<u8>) -> Result<ChallengeRecord, AegisError> {
    let c = Challenge::decode(&bytes).map_err(|e| AegisError::Decode(e.to_string()))?;
    // Decision D4: the display text must be the deterministic derivation of the signed
    // intent fields, so a client can never render text that contradicts what it signs.
    c.intent
        .check_display()
        .map_err(|e| AegisError::Decode(e.to_string()))?;
    Ok(challenge_to_record(&c))
}

/// SHA-256 of the canonical encoding of an Intent. Used by clients that need the
/// `intent_digest` independently of a full Challenge (rare; included for completeness).
#[uniffi::export]
pub fn hash_intent(intent: IntentRecord) -> Result<Vec<u8>, AegisError> {
    let i = record_to_intent(intent)?;
    Ok(i.digest().to_vec())
}

/// Fully verify an AEGIS `TrustAssertion` JWS (this replaces the earlier
/// signature-only check, so the surface stays at four functions).
///
/// Verification covers the exact received bytes, the pinned key and key id, issuer,
/// audience and partner, challenge, nonce, intent digest, issuance time, expiry and the
/// payload schema. On success the returned payload is the only data a UI may present as
/// the trust result.
#[uniffi::export]
pub fn verify_assertion(
    jws_compact: String,
    context: AssertionContextRecord,
) -> Result<TrustAssertionPayloadRecord, AegisError> {
    let pk: [u8; 32] = context
        .backend_ed25519_pubkey
        .as_slice()
        .try_into()
        .map_err(|_| AegisError::InvalidInput("ed25519 pubkey must be 32 bytes".into()))?;
    let verifier = EdVerifier::from_bytes(&pk)
        .map_err(|e| AegisError::InvalidInput(format!("pubkey parse: {e}")))?;
    let keys = [TrustedKey {
        kid: &context.backend_kid,
        key: &verifier,
    }];
    let profiles: Vec<&str> = context
        .allowed_profiles
        .iter()
        .map(String::as_str)
        .collect();
    let exp = AssertionExpectations {
        issuer: &context.issuer,
        partner_id_hex: &context.expected_partner_id_hex,
        challenge_id_hex: &context.expected_challenge_id_hex,
        nonce_b64u: &context.expected_nonce_b64u,
        intent_digest_b64u: Some(&context.expected_intent_digest_b64u),
        now_ms: context.now_ms,
        max_skew_ms: context.max_skew_ms,
        allowed_profiles: &profiles,
    };
    let p = verify_compact(&jws_compact, &keys, &exp).map_err(|e| match e {
        aegis_crypto_core::Error::SignatureInvalid => AegisError::SignatureInvalid,
        other => AegisError::Crypto(other.to_string()),
    })?;
    Ok(TrustAssertionPayloadRecord {
        v: p.v,
        iss: p.iss,
        aud: p.aud,
        assertion_id: p.assertion_id,
        challenge_id: p.challenge_id,
        partner_id: p.partner_id,
        outcome: p.outcome.as_str().to_string(),
        outcome_reason: p.outcome_reason,
        assurance: AssuranceRecord {
            hardware: p.assurance.hardware,
            user_verification: p.assurance.user_verification,
            profile: p.assurance.profile,
        },
        self_reported_device_state: SelfReportedDeviceStateRecord {
            os_tier: p.self_reported_device_state.os_tier,
            secure_hardware_key: p.self_reported_device_state.secure_hardware_key,
            rooted_jailbroken_flag: p.self_reported_device_state.rooted_jailbroken_flag,
            app_version: p.self_reported_device_state.app_version,
        },
        intent_digest: p.intent_digest,
        issued_at: p.issued_at,
        expires_at: p.expires_at,
        nonce_echo: p.nonce_echo,
    })
}

// =========================================================================================
// Record <-> crypto-core type conversions
// =========================================================================================

fn parse_16(field: &str, bytes: &[u8]) -> Result<[u8; 16], AegisError> {
    if bytes.len() != 16 {
        return Err(AegisError::InvalidInput(format!(
            "{field} must be 16 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn parse_32(field: &str, bytes: &[u8]) -> Result<[u8; 32], AegisError> {
    if bytes.len() != 32 {
        return Err(AegisError::InvalidInput(format!(
            "{field} must be 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn record_to_intent(r: IntentRecord) -> Result<Intent, AegisError> {
    Ok(Intent {
        intent_type: IntentType(r.intent_type),
        amount: r.amount.map(|m| Money {
            currency: m.currency,
            value_minor_units: m.value_minor_units,
        }),
        party: r.party,
        scope_extra: r.scope_extra,
        display: DisplayText {
            title: r.display.title,
            body: r.display.body,
        },
    })
}

fn record_to_challenge(r: ChallengeRecord) -> Result<Challenge, AegisError> {
    if r.audience != AUDIENCE {
        return Err(AegisError::InvalidInput(format!(
            "audience must be {AUDIENCE:?}, got {:?}",
            r.audience
        )));
    }
    Ok(Challenge {
        v: r.v,
        challenge_id: ChallengeId(parse_16("challenge_id", &r.challenge_id)?),
        partner_id: PartnerId(parse_16("partner_id", &r.partner_id)?),
        user_id: UserId(parse_16("user_id", &r.user_id)?),
        device_id: DeviceId(parse_16("device_id", &r.device_id)?),
        intent: record_to_intent(r.intent)?,
        audience: r.audience,
        issued_at: r.issued_at,
        expires_at: r.expires_at,
        nonce: parse_32("nonce", &r.nonce)?,
    })
}

fn intent_to_record(i: &Intent) -> IntentRecord {
    IntentRecord {
        intent_type: i.intent_type.as_str().to_string(),
        amount: i.amount.as_ref().map(|m| MoneyRecord {
            currency: m.currency.clone(),
            value_minor_units: m.value_minor_units,
        }),
        party: i.party.clone(),
        scope_extra: i.scope_extra.clone(),
        display: DisplayTextRecord {
            title: i.display.title.clone(),
            body: i.display.body.clone(),
        },
    }
}

fn challenge_to_record(c: &Challenge) -> ChallengeRecord {
    ChallengeRecord {
        v: c.v,
        challenge_id: c.challenge_id.0.to_vec(),
        partner_id: c.partner_id.0.to_vec(),
        user_id: c.user_id.0.to_vec(),
        device_id: c.device_id.0.to_vec(),
        intent: intent_to_record(&c.intent),
        audience: c.audience.clone(),
        issued_at: c.issued_at,
        expires_at: c.expires_at,
        nonce: c.nonce.to_vec(),
    }
}

// =========================================================================================
// Tests
// =========================================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_crypto_core::{
        b64u, Assurance, DeviceState, OsTier, SelfReportedDeviceState, SignedAssertion,
        TrustAssertion, TrustAssertionPayload, TrustOutcome, TrustTier,
    };
    use ed25519_dalek::SigningKey as EdSigner;
    use rand_core::OsRng;

    fn sample_intent_record() -> IntentRecord {
        IntentRecord {
            intent_type: "payment".into(),
            amount: Some(MoneyRecord {
                currency: "USD".into(),
                value_minor_units: 2500,
            }),
            party: Some("Acme Coffee".into()),
            scope_extra: None,
            display: DisplayTextRecord {
                title: "Approve payment".into(),
                body: "$25.00 at Acme Coffee".into(),
            },
        }
    }

    fn sample_challenge_record() -> ChallengeRecord {
        ChallengeRecord {
            v: 1,
            challenge_id: vec![0x11; 16],
            partner_id: vec![0x22; 16],
            user_id: vec![0x33; 16],
            device_id: vec![0x44; 16],
            intent: sample_intent_record(),
            audience: AUDIENCE.into(),
            issued_at: 1_700_000_000_000,
            expires_at: 1_700_000_000_120,
            nonce: vec![0x55; 32],
        }
    }

    #[test]
    fn encode_decode_roundtrip() {
        let r = sample_challenge_record();
        let bytes = encode_challenge(r.clone()).unwrap();
        let back = decode_challenge(bytes).unwrap();
        assert_eq!(back.challenge_id, r.challenge_id);
        assert_eq!(back.audience, r.audience);
        assert_eq!(back.intent.intent_type, "payment");
    }

    #[test]
    fn encode_rejects_wrong_audience() {
        let mut r = sample_challenge_record();
        r.audience = "not.aegis".into();
        let err = encode_challenge(r).unwrap_err();
        assert!(matches!(err, AegisError::InvalidInput(_)));
    }

    #[test]
    fn encode_rejects_short_id() {
        let mut r = sample_challenge_record();
        r.challenge_id = vec![0u8; 15];
        let err = encode_challenge(r).unwrap_err();
        assert!(matches!(err, AegisError::InvalidInput(_)));
    }

    #[test]
    fn hash_intent_matches_crypto_core_digest() {
        let r = sample_intent_record();
        let h = hash_intent(r.clone()).unwrap();
        // Cross-check against direct crypto-core digest
        let i = record_to_intent(r).unwrap();
        assert_eq!(h, i.digest().to_vec());
    }

    fn signed_v2(signer: &EdSigner, now: u64) -> String {
        let payload = TrustAssertionPayload {
            v: 2,
            iss: "aegis-test".into(),
            aud: hex::encode([0x22u8; 16]),
            assertion_id: "test-1".into(),
            challenge_id: hex::encode([0x11u8; 16]),
            partner_id: hex::encode([0x22u8; 16]),
            outcome: TrustOutcome::StepUpRequired,
            outcome_reason: "hardware_assurance_unverified".into(),
            assurance: Assurance {
                hardware: "unverified".into(),
                user_verification: "os_gated_unverified".into(),
                profile: "strict".into(),
            },
            self_reported_device_state: SelfReportedDeviceState {
                os_tier: "software".into(),
                secure_hardware_key: false,
                rooted_jailbroken_flag: false,
                app_version: "0.1.0".into(),
            },
            intent_digest: b64u(&[0x77u8; 32]),
            issued_at: now,
            expires_at: now + 30_000,
            nonce_echo: b64u(&[0x55u8; 32]),
        };
        TrustAssertion::sign(payload, "test-kid", signer)
            .unwrap()
            .compact
    }

    fn ctx(pk: Vec<u8>, now: u64) -> AssertionContextRecord {
        AssertionContextRecord {
            backend_ed25519_pubkey: pk,
            backend_kid: "test-kid".into(),
            issuer: "aegis-test".into(),
            expected_partner_id_hex: hex::encode([0x22u8; 16]),
            expected_challenge_id_hex: hex::encode([0x11u8; 16]),
            expected_nonce_b64u: b64u(&[0x55u8; 32]),
            expected_intent_digest_b64u: b64u(&[0x77u8; 32]),
            now_ms: now + 1_000,
            max_skew_ms: 60_000,
            allowed_profiles: vec!["strict".into()],
        }
    }

    #[test]
    fn verify_assertion_requires_full_context() {
        let signer = EdSigner::generate(&mut OsRng);
        let pk = signer.verifying_key().to_bytes().to_vec();
        let now = 1_800_000_000_000;
        let jws = signed_v2(&signer, now);

        let ok = verify_assertion(jws.clone(), ctx(pk.clone(), now)).unwrap();
        assert_eq!(ok.outcome, "step_up_required");
        assert_eq!(ok.assurance.hardware, "unverified");

        let wrong = EdSigner::generate(&mut OsRng)
            .verifying_key()
            .to_bytes()
            .to_vec();
        assert!(matches!(
            verify_assertion(jws.clone(), ctx(wrong, now)).unwrap_err(),
            AegisError::SignatureInvalid
        ));

        let mut c = ctx(pk.clone(), now);
        c.backend_kid = "substituted-kid".into();
        assert!(verify_assertion(jws.clone(), c).is_err());
        let mut c = ctx(pk.clone(), now);
        c.expected_partner_id_hex = hex::encode([0xB2u8; 16]);
        assert!(verify_assertion(jws.clone(), c).is_err());
        let mut c = ctx(pk.clone(), now);
        c.expected_challenge_id_hex = hex::encode([0x99u8; 16]);
        assert!(verify_assertion(jws.clone(), c).is_err());
        let mut c = ctx(pk.clone(), now);
        c.expected_intent_digest_b64u = b64u(&[0x78u8; 32]);
        assert!(verify_assertion(jws.clone(), c).is_err());
        let mut c = ctx(pk, now);
        c.now_ms = now + 31_000;
        assert!(verify_assertion(jws, c).is_err());
    }

    #[test]
    fn decode_rejects_display_that_contradicts_signed_fields() {
        let mut r = sample_challenge_record();
        let bytes = encode_challenge(r.clone()).unwrap();
        assert!(decode_challenge(bytes).is_ok());
        r.intent.amount = Some(MoneyRecord {
            currency: "USD".into(),
            value_minor_units: 250_000,
        });
        let bytes = encode_challenge(r).unwrap();
        assert!(decode_challenge(bytes).is_err());
    }

    #[test]
    fn unused_conversion_paths_still_compile() {
        // Type-tickle so all helpers stay covered if a refactor removes a call site.
        let ds = DeviceState {
            os_tier: OsTier::Strong,
            attestation_ok: true,
            rooted_jailbroken_flag: false,
            app_version: "0.1.0".into(),
            app_build_hash: [0u8; 32],
            trust_tier_at_enroll: TrustTier::strong(),
        };
        let _ = SignedAssertion::sign(
            ChallengeId([0u8; 16]),
            [0u8; 32],
            ds,
            None,
            &p256::ecdsa::SigningKey::random(&mut OsRng),
        );
    }
}
