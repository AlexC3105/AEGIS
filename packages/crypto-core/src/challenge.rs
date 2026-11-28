//! `Challenge` — the structure the device signs.
//!
//! See crypto-spec.md §2.1 / §2.2. Signing a bare nonce is explicitly forbidden —
//! the signature MUST cover every field below, in this canonical encoding.

use crate::error::{Error, Result};
use crate::intent::Intent;
use crate::tlv::{Reader, Writer};
use crate::{AUDIENCE, SPEC_VERSION};
use serde::{Deserialize, Serialize};

// ---- Tags (crypto-spec.md Appendix A, pending freeze) ----
const TAG_V: u8 = 0x01;
const TAG_CHALLENGE_ID: u8 = 0x02;
const TAG_PARTNER_ID: u8 = 0x03;
const TAG_USER_ID: u8 = 0x04;
const TAG_DEVICE_ID: u8 = 0x05;
const TAG_INTENT: u8 = 0x06;
const TAG_AUDIENCE: u8 = 0x07;
const TAG_ISSUED_AT: u8 = 0x08;
const TAG_EXPIRES_AT: u8 = 0x09;
const TAG_NONCE: u8 = 0x0A;

/// 16-byte opaque identifier types. Wrappers exist for type safety only — they all share
/// the same TLV representation. The crate does not constrain how the underlying bytes are
/// chosen (server-issued, UUIDv4, random, etc.); that is the backend's policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ChallengeId(pub [u8; 16]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PartnerId(pub [u8; 16]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UserId(pub [u8; 16]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeviceId(pub [u8; 16]);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Challenge {
    pub v: u8,
    pub challenge_id: ChallengeId,
    pub partner_id: PartnerId,
    pub user_id: UserId,
    pub device_id: DeviceId,
    pub intent: Intent,
    pub audience: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub nonce: [u8; 32],
}

impl Challenge {
    /// Construct a Challenge with the crate-pinned spec version and audience.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        challenge_id: ChallengeId,
        partner_id: PartnerId,
        user_id: UserId,
        device_id: DeviceId,
        intent: Intent,
        issued_at: u64,
        expires_at: u64,
        nonce: [u8; 32],
    ) -> Self {
        Self {
            v: SPEC_VERSION,
            challenge_id,
            partner_id,
            user_id,
            device_id,
            intent,
            audience: AUDIENCE.to_string(),
            issued_at,
            expires_at,
            nonce,
        }
    }

    /// Canonical TLV encoding (crypto-spec.md §2.2). Field order is fixed by the schema.
    pub fn canonical(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.write_u8(TAG_V, self.v);
        w.write_fixed16(TAG_CHALLENGE_ID, &self.challenge_id.0);
        w.write_fixed16(TAG_PARTNER_ID, &self.partner_id.0);
        w.write_fixed16(TAG_USER_ID, &self.user_id.0);
        w.write_fixed16(TAG_DEVICE_ID, &self.device_id.0);
        w.write_composite(TAG_INTENT, |inner| self.intent.encode_into(inner));
        w.write_str(TAG_AUDIENCE, &self.audience);
        w.write_u64_be(TAG_ISSUED_AT, self.issued_at);
        w.write_u64_be(TAG_EXPIRES_AT, self.expires_at);
        w.write_fixed32(TAG_NONCE, &self.nonce);
        w.into_bytes()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let v = r.read_u8(TAG_V)?;
        if v != SPEC_VERSION {
            return Err(Error::VersionMismatch {
                got: v,
                want: SPEC_VERSION,
            });
        }
        let challenge_id = ChallengeId(r.read_fixed16(TAG_CHALLENGE_ID)?);
        let partner_id = PartnerId(r.read_fixed16(TAG_PARTNER_ID)?);
        let user_id = UserId(r.read_fixed16(TAG_USER_ID)?);
        let device_id = DeviceId(r.read_fixed16(TAG_DEVICE_ID)?);

        let mut intent_r = r.read_composite(TAG_INTENT)?;
        let intent = Intent::decode_from(&mut intent_r)?;
        intent_r.finish()?;

        let audience = r.read_string(TAG_AUDIENCE)?;
        if audience != AUDIENCE {
            return Err(Error::AudienceMismatch {
                got: audience,
                want: AUDIENCE.to_string(),
            });
        }
        let issued_at = r.read_u64_be(TAG_ISSUED_AT)?;
        let expires_at = r.read_u64_be(TAG_EXPIRES_AT)?;
        let nonce = r.read_fixed32(TAG_NONCE)?;
        r.finish()?;

        Ok(Challenge {
            v,
            challenge_id,
            partner_id,
            user_id,
            device_id,
            intent,
            audience,
            issued_at,
            expires_at,
            nonce,
        })
    }

    /// Transcript digest = SHA-256 of the canonical encoding. This is the value the device
    /// actually signs (crypto-spec.md §2.2 / §3).
    pub fn transcript_digest(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let bytes = self.canonical();
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let out = hasher.finalize();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&out);
        digest
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intent::{DisplayText, IntentType, Money};

    fn sample() -> Challenge {
        Challenge::new(
            ChallengeId([0x11; 16]),
            PartnerId([0x22; 16]),
            UserId([0x33; 16]),
            DeviceId([0x44; 16]),
            Intent {
                intent_type: IntentType::payment(),
                amount: Some(Money {
                    currency: "USD".into(),
                    value_minor_units: 2500,
                }),
                party: Some("Acme Coffee".into()),
                scope_extra: None,
                display: DisplayText {
                    title: "Approve payment".into(),
                    body: "$25.00 at Acme Coffee".into(),
                },
            },
            1_700_000_000_000,
            1_700_000_000_120,
            [0x55; 32],
        )
    }

    #[test]
    fn roundtrip() {
        let c = sample();
        let bytes = c.canonical();
        let c2 = Challenge::decode(&bytes).unwrap();
        assert_eq!(c, c2);
    }

    #[test]
    fn transcript_digest_is_deterministic() {
        let a = sample().transcript_digest();
        let b = sample().transcript_digest();
        assert_eq!(a, b);
    }

    #[test]
    fn nonce_change_changes_digest() {
        let mut c = sample();
        let d1 = c.transcript_digest();
        c.nonce[0] ^= 0x01;
        let d2 = c.transcript_digest();
        assert_ne!(d1, d2);
    }

    #[test]
    fn wrong_audience_rejected() {
        let mut c = sample();
        c.audience = "not.aegis".into();
        let bytes = c.canonical();
        let err = Challenge::decode(&bytes).unwrap_err();
        assert!(matches!(err, Error::AudienceMismatch { .. }));
    }
}
