//! `SignedAssertion` (device → backend) and `TrustAssertion` (backend → partner).
//!
//! See crypto-spec.md §3 and §7.
//!
//! The two are intentionally different wire formats:
//! - `SignedAssertion` is canonical TLV, signed with ECDSA-P256-SHA256 by the device key.
//!   The signature is over `transcript_digest` (Challenge §2), not over the assertion bytes.
//! - `TrustAssertion` is a JWS with EdDSA signed by an AEGIS backend Ed25519 key. The
//!   payload is JSON because partners consume it via standard JWS tooling.

use crate::challenge::ChallengeId;
use crate::device_state::DeviceState;
use crate::error::{Error, Result};
use crate::tlv::{Reader, Writer};
use crate::{DEVICE_SIG_ALG, SPEC_VERSION};

use base64ct::{Base64UrlUnpadded, Encoding as _};
#[allow(unused_imports)]
use ed25519_dalek::Signer as _;
use ed25519_dalek::{Signature as EdSignature, SigningKey as EdSigner, VerifyingKey as EdVerifier};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256Signer, VerifyingKey as P256Verifier,
};
use serde::{Deserialize, Serialize};

// ---- SignedAssertion tags ----
const TAG_V: u8 = 0x01;
const TAG_CHALLENGE_ID: u8 = 0x02;
const TAG_TRANSCRIPT_DIGEST: u8 = 0x03;
const TAG_DEVICE_STATE: u8 = 0x04;
const TAG_ALG: u8 = 0x05;
const TAG_SIGNATURE: u8 = 0x06;
const TAG_PRESENCE_ATTESTATION: u8 = 0x10;
const TAG_ATTESTATION: u8 = 0x07;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum SigningAlg {
    EcdsaP256Sha256,
}

impl SigningAlg {
    pub fn as_str(self) -> &'static str {
        match self {
            SigningAlg::EcdsaP256Sha256 => DEVICE_SIG_ALG,
        }
    }
}

/// Device-produced assertion. The signature is ECDSA over `transcript_digest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedAssertion {
    pub v: u8,
    pub challenge_id: ChallengeId,
    pub transcript_digest: [u8; 32],
    pub device_state: DeviceState,
    pub alg: SigningAlg,
    pub signature: Vec<u8>,
    pub attestation: Option<Vec<u8>>,
}

impl SignedAssertion {
    pub fn canonical(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.write_u8(TAG_V, self.v);
        w.write_fixed16(TAG_CHALLENGE_ID, &self.challenge_id.0);
        w.write_fixed32(TAG_TRANSCRIPT_DIGEST, &self.transcript_digest);
        w.write_composite(TAG_DEVICE_STATE, |inner| {
            self.device_state.encode_into(inner)
        });
        w.write_str(TAG_ALG, self.alg.as_str());
        w.write_bytes(TAG_SIGNATURE, &self.signature);
        w.write_bool(TAG_PRESENCE_ATTESTATION, self.attestation.is_some());
        if let Some(a) = &self.attestation {
            w.write_bytes(TAG_ATTESTATION, a);
        }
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
        let transcript_digest = r.read_fixed32(TAG_TRANSCRIPT_DIGEST)?;
        let mut ds_r = r.read_composite(TAG_DEVICE_STATE)?;
        let device_state = DeviceState::decode_from(&mut ds_r)?;
        ds_r.finish()?;
        let alg_s = r.read_string(TAG_ALG)?;
        let alg = match alg_s.as_str() {
            DEVICE_SIG_ALG => SigningAlg::EcdsaP256Sha256,
            _ => return Err(Error::InvalidSignature),
        };
        let signature = r.read_bytes(TAG_SIGNATURE)?;
        let has_att = r.read_bool(TAG_PRESENCE_ATTESTATION)?;
        let attestation = if has_att {
            Some(r.read_bytes(TAG_ATTESTATION)?)
        } else {
            None
        };
        r.finish()?;
        Ok(Self {
            v,
            challenge_id,
            transcript_digest,
            device_state,
            alg,
            signature,
            attestation,
        })
    }

    /// Sign a freshly built assertion. `transcript_digest` must already be computed by the
    /// caller (typically `Challenge::transcript_digest`). The signing key is held by the
    /// secure element on real devices; in this crate it is a test helper.
    ///
    /// The signature covers `signing_input(transcript_digest, device_state)` — NOT the
    /// raw `transcript_digest`. This binds `device_state` cryptographically so a malicious
    /// app on the device cannot rewrite the trust signals after the OS performs the
    /// hardware-backed signing call. See crypto-spec.md §3.1 (T-22).
    pub fn sign(
        challenge_id: ChallengeId,
        transcript_digest: [u8; 32],
        device_state: DeviceState,
        attestation: Option<Vec<u8>>,
        signer: &P256Signer,
    ) -> Self {
        let input = signing_input(&transcript_digest, &device_state);
        let sig: P256Signature = signer.sign(&input);
        Self {
            v: SPEC_VERSION,
            challenge_id,
            transcript_digest,
            device_state,
            alg: SigningAlg::EcdsaP256Sha256,
            signature: sig.to_der().as_bytes().to_vec(),
            attestation,
        }
    }

    /// Verify the device signature against a stored public key. Returns `Ok(())` on success,
    /// `Err(Error::SignatureInvalid)` otherwise.
    ///
    /// The verifier reconstructs `signing_input(self.transcript_digest, self.device_state)`
    /// and verifies the signature against it — so any post-hoc tampering with `device_state`
    /// invalidates the signature.
    pub fn verify(&self, verifier: &P256Verifier) -> Result<()> {
        let sig = P256Signature::from_der(&self.signature).map_err(|_| Error::InvalidSignature)?;
        let input = signing_input(&self.transcript_digest, &self.device_state);
        verifier
            .verify(&input, &sig)
            .map_err(|_| Error::SignatureInvalid)
    }
}

/// Compute the byte sequence the device's private key actually signs.
///
/// The format is deliberately a **simple, length-prefixed, language-portable**
/// serialization rather than the TLV canonical encoding used elsewhere in this crate.
/// The signing input is the cross-implementation contract — any client (Android via
/// JNI/uniffi, future Swift/iOS, future TS SDK) must reproduce these bytes byte-for-byte
/// from the spec alone, without needing a TLV reader/writer.
///
/// Layout:
///
/// ```text
/// SHA-256(
///   "aegis.assertion.signing-input.v1"      // 32 bytes ASCII, fixed
///   || transcript_digest                     // 32 bytes
///   || "device-state.v1"                     // 15 bytes ASCII, fixed
///   || u32_be(len(os_tier))   || os_tier     // length-prefixed UTF-8 string
///   || attestation_ok                        // 1 byte: 0 or 1
///   || rooted_jailbroken_flag                // 1 byte: 0 or 1
///   || u32_be(len(app_version)) || app_version
///   || app_build_hash                        // 32 raw bytes
///   || u32_be(len(trust_tier_at_enroll)) || trust_tier_at_enroll
/// )
/// ```
///
/// Bumping the format (e.g., adding a field) requires bumping the domain label suffix
/// (`v1` → `v2`) and version-gating verifier acceptance.
pub fn signing_input(transcript_digest: &[u8; 32], device_state: &DeviceState) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    fn put_str(h: &mut Sha256, s: &str) {
        let b = s.as_bytes();
        h.update((b.len() as u32).to_be_bytes());
        h.update(b);
    }
    let mut h = Sha256::new();
    h.update(b"aegis.assertion.signing-input.v1");
    h.update(transcript_digest);
    h.update(b"device-state.v1");
    put_str(&mut h, device_state.os_tier.as_str());
    h.update([u8::from(device_state.attestation_ok)]);
    h.update([u8::from(device_state.rooted_jailbroken_flag)]);
    put_str(&mut h, &device_state.app_version);
    h.update(device_state.app_build_hash);
    put_str(&mut h, device_state.trust_tier_at_enroll.as_str());
    let out = h.finalize();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&out);
    digest
}

// =========================================================================================
// TrustAssertion (backend → partner), payload version 2
// =========================================================================================
//
// Wire form: compact JWS `b64u(header).b64u(payload).b64u(signature)`, EdDSA (Ed25519).
// Verification is performed over the exact received `header.payload` bytes and is never
// signature-only: `verify_compact` also enforces issuer, key id, audience (partner),
// challenge, nonce, intent digest, issuance time, expiry and lifetime. Unknown header or
// payload fields are rejected.

pub const ASSERTION_VERSION: u8 = 2;
pub const ASSERTION_ALG: &str = "EdDSA";
pub const ASSERTION_TYP: &str = "aegis-assertion+jws";
/// Upper bound on `expires_at - issued_at` accepted by verifiers.
pub const MAX_ASSERTION_LIFETIME_MS: u64 = 300_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustOutcome {
    Verified,
    StepUpRequired,
    Denied,
}

impl TrustOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            TrustOutcome::Verified => "verified",
            TrustOutcome::StepUpRequired => "step_up_required",
            TrustOutcome::Denied => "denied",
        }
    }
}

/// How much of the decision is independently evidenced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assurance {
    /// "unverified" unless platform attestation was verified against pinned roots
    /// (not implemented in this edition, so always "unverified").
    pub hardware: String,
    /// "os_gated_unverified": the key requires OS user authentication per use, but the
    /// server cannot independently prove a biometric took place.
    pub user_verification: String,
    /// "strict" or "portfolio-demo-v1". The demo profile is the only one that may
    /// return `verified` without verified hardware evidence, and says so here.
    pub profile: String,
}

/// Device-state values exactly as the device reported them.
///
/// None of these are verified evidence. In particular `secure_hardware_key` is the device's
/// own local report (on Android, `KeyInfo` says the key is inside secure hardware). It is NOT
/// remotely verified platform attestation. On the signing-input wire this value travels in
/// the field historically named `attestation_ok` (crypto-spec Appendix B, note 8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfReportedDeviceState {
    pub os_tier: String,
    pub secure_hardware_key: bool,
    pub rooted_jailbroken_flag: bool,
    pub app_version: String,
}

impl From<&DeviceState> for SelfReportedDeviceState {
    fn from(ds: &DeviceState) -> Self {
        Self {
            os_tier: ds.os_tier.as_str().into(),
            secure_hardware_key: ds.attestation_ok,
            rooted_jailbroken_flag: ds.rooted_jailbroken_flag,
            app_version: ds.app_version.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustAssertionPayload {
    pub v: u8,
    /// Issuer identifier configured on the backend (e.g. "aegis-local-dev").
    pub iss: String,
    /// Audience: hex partner id the assertion is for. Equal to `partner_id`.
    pub aud: String,
    pub assertion_id: String,
    pub challenge_id: String,
    pub partner_id: String,
    pub outcome: TrustOutcome,
    pub outcome_reason: String,
    pub assurance: Assurance,
    pub self_reported_device_state: SelfReportedDeviceState,
    /// base64url(no padding) of the challenge transcript digest.
    pub intent_digest: String,
    pub issued_at: u64,
    pub expires_at: u64,
    /// base64url(no padding) of the challenge nonce.
    pub nonce_echo: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwsHeader {
    pub alg: String,
    pub kid: String,
    pub typ: String,
}

/// A signed assertion as produced by the backend. `compact` is the exact wire string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustAssertion {
    pub header: JwsHeader,
    pub payload: TrustAssertionPayload,
    pub compact: String,
}

impl TrustAssertion {
    pub fn sign(payload: TrustAssertionPayload, kid: &str, signer: &EdSigner) -> Result<Self> {
        let header = JwsHeader {
            alg: ASSERTION_ALG.into(),
            kid: kid.into(),
            typ: ASSERTION_TYP.into(),
        };
        let signing_input = format!(
            "{}.{}",
            Base64UrlUnpadded::encode_string(&serde_json::to_vec(&header)?),
            Base64UrlUnpadded::encode_string(&serde_json::to_vec(&payload)?),
        );
        let sig: EdSignature = signer.sign(signing_input.as_bytes());
        let compact = format!(
            "{signing_input}.{}",
            Base64UrlUnpadded::encode_string(&sig.to_bytes())
        );
        Ok(Self {
            header,
            payload,
            compact,
        })
    }
}

/// A verification key the relying party trusts, established out of band.
#[derive(Clone, Copy, Debug)]
pub struct TrustedKey<'a> {
    pub kid: &'a str,
    pub key: &'a EdVerifier,
}

/// Context the relying party already knows and the assertion must match.
#[derive(Clone, Copy, Debug)]
pub struct AssertionExpectations<'a> {
    pub issuer: &'a str,
    pub partner_id_hex: &'a str,
    pub challenge_id_hex: &'a str,
    pub nonce_b64u: &'a str,
    /// Expected transcript digest, when the verifier holds the canonical challenge.
    pub intent_digest_b64u: Option<&'a str>,
    pub now_ms: u64,
    /// Allowed clock skew for `issued_at` in the future.
    pub max_skew_ms: u64,
    /// Assurance profiles this relying party accepts. A strict relying party passes
    /// `&["strict"]` and therefore rejects any demonstration-profile assertion.
    pub allowed_profiles: &'a [&'a str],
}

/// Assurance values this edition can legitimately produce.
pub const HARDWARE_UNVERIFIED: &str = "unverified";
pub const USER_VERIFICATION_OS_GATED: &str = "os_gated_unverified";
pub const PROFILE_STRICT: &str = "strict";
pub const PROFILE_DEMO: &str = "portfolio-demo-v1";

fn reject(why: &'static str) -> Error {
    Error::AssertionRejected(why)
}

/// Verify the signature over the exact received bytes with a key selected by `kid`.
/// Returns the parsed header and payload. Context is NOT checked here.
fn verify_bytes(
    jws: &str,
    trusted: &[TrustedKey<'_>],
) -> Result<(JwsHeader, TrustAssertionPayload)> {
    let mut parts = jws.split('.');
    let (h, p, s) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s), None) if !h.is_empty() && !p.is_empty() && !s.is_empty() => {
            (h, p, s)
        }
        _ => return Err(reject("malformed compact serialization")),
    };
    let header_bytes = Base64UrlUnpadded::decode_vec(h).map_err(|_| Error::Base64)?;
    let header: JwsHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| reject("invalid header"))?;
    if header.alg != ASSERTION_ALG {
        return Err(reject("unexpected alg"));
    }
    if header.typ != ASSERTION_TYP {
        return Err(reject("unexpected typ"));
    }
    let key = trusted
        .iter()
        .find(|k| k.kid == header.kid)
        .ok_or(reject("unknown key id"))?
        .key;
    let sig_bytes = Base64UrlUnpadded::decode_vec(s).map_err(|_| Error::Base64)?;
    let sig_arr: [u8; ed25519_dalek::SIGNATURE_LENGTH] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidSignature)?;
    let sig = EdSignature::from_bytes(&sig_arr);
    let signed_len = h.len() + 1 + p.len();
    key.verify_strict(&jws.as_bytes()[..signed_len], &sig)
        .map_err(|_| Error::SignatureInvalid)?;
    let payload_bytes = Base64UrlUnpadded::decode_vec(p).map_err(|_| Error::Base64)?;
    let payload: TrustAssertionPayload =
        serde_json::from_slice(&payload_bytes).map_err(|_| reject("invalid payload schema"))?;
    if payload.v != ASSERTION_VERSION {
        return Err(reject("unsupported assertion version"));
    }
    Ok((header, payload))
}

/// Full contextual verification. A valid signature alone is never sufficient.
pub fn verify_compact(
    jws: &str,
    trusted: &[TrustedKey<'_>],
    exp: &AssertionExpectations<'_>,
) -> Result<TrustAssertionPayload> {
    let (_header, p) = verify_bytes(jws, trusted)?;
    if p.iss != exp.issuer {
        return Err(reject("issuer mismatch"));
    }
    if p.aud != exp.partner_id_hex || p.partner_id != exp.partner_id_hex {
        return Err(reject("audience or partner mismatch"));
    }
    if p.challenge_id != exp.challenge_id_hex {
        return Err(reject("challenge mismatch"));
    }
    if p.nonce_echo != exp.nonce_b64u {
        return Err(reject("nonce mismatch"));
    }
    if let Some(d) = exp.intent_digest_b64u {
        if p.intent_digest != d {
            return Err(reject("intent digest mismatch"));
        }
    }
    if p.expires_at <= p.issued_at || p.expires_at - p.issued_at > MAX_ASSERTION_LIFETIME_MS {
        return Err(reject("invalid lifetime"));
    }
    if p.issued_at > exp.now_ms.saturating_add(exp.max_skew_ms) {
        return Err(reject("issued in the future"));
    }
    if exp.now_ms >= p.expires_at {
        return Err(reject("expired"));
    }
    if p.outcome_reason.is_empty() || p.outcome_reason.len() > 64 {
        return Err(reject("invalid outcome reason"));
    }
    // Assurance labels: only values this edition can produce are accepted, the profile must
    // be one the relying party opted into, and a strict-profile `verified` is impossible
    // without verified hardware evidence, so it is rejected as inconsistent.
    if p.assurance.hardware != HARDWARE_UNVERIFIED
        || p.assurance.user_verification != USER_VERIFICATION_OS_GATED
    {
        return Err(reject("unsupported assurance labels"));
    }
    if p.assurance.profile != PROFILE_STRICT && p.assurance.profile != PROFILE_DEMO {
        return Err(reject("unknown assurance profile"));
    }
    if !exp.allowed_profiles.contains(&p.assurance.profile.as_str()) {
        return Err(reject("assurance profile not accepted"));
    }
    if p.assurance.profile == PROFILE_STRICT && p.outcome == TrustOutcome::Verified {
        return Err(reject("strict verified without verified hardware"));
    }
    Ok(p)
}

/// Signature-and-schema check over the received bytes WITHOUT context. Only for inspection
/// tooling. Never base a trust decision on this function.
pub fn verify_signature_only(
    jws: &str,
    trusted: &[TrustedKey<'_>],
) -> Result<TrustAssertionPayload> {
    verify_bytes(jws, trusted).map(|(_, p)| p)
}

/// Helper: base64url-encode bytes the way the assertion payload expects.
pub fn b64u(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::challenge::*;
    use crate::device_state::*;
    use crate::intent::*;
    use p256::ecdsa::SigningKey;
    use rand_core::OsRng;

    fn sample_challenge() -> Challenge {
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

    fn sample_device_state() -> DeviceState {
        DeviceState {
            os_tier: OsTier::Strong,
            attestation_ok: true,
            rooted_jailbroken_flag: false,
            app_version: "0.1.0".into(),
            app_build_hash: [0x77; 32],
            trust_tier_at_enroll: TrustTier::strong(),
        }
    }

    #[test]
    fn signed_assertion_sign_then_verify_ok() {
        let signer = SigningKey::random(&mut OsRng);
        let verifier = *signer.verifying_key();
        let ch = sample_challenge();
        let sa = SignedAssertion::sign(
            ch.challenge_id,
            ch.transcript_digest(),
            sample_device_state(),
            None,
            &signer,
        );
        sa.verify(&verifier).unwrap();
    }

    #[test]
    fn signed_assertion_tampered_device_state_rejected() {
        // Regression test for the discovered bug where device_state was not bound to the
        // signature. Flipping `rooted_jailbroken_flag` after signing MUST invalidate
        // verification — otherwise a malicious app on the device could lie about its
        // environment to the backend. See crypto-spec.md §3.1 (T-22).
        let signer = SigningKey::random(&mut OsRng);
        let verifier = *signer.verifying_key();
        let ch = sample_challenge();
        let mut sa = SignedAssertion::sign(
            ch.challenge_id,
            ch.transcript_digest(),
            sample_device_state(),
            None,
            &signer,
        );
        sa.device_state.rooted_jailbroken_flag = !sa.device_state.rooted_jailbroken_flag;
        let err = sa.verify(&verifier).unwrap_err();
        assert!(matches!(err, Error::SignatureInvalid));
    }

    #[test]
    fn signed_assertion_tampered_digest_rejected() {
        let signer = SigningKey::random(&mut OsRng);
        let verifier = *signer.verifying_key();
        let ch = sample_challenge();
        let mut sa = SignedAssertion::sign(
            ch.challenge_id,
            ch.transcript_digest(),
            sample_device_state(),
            None,
            &signer,
        );
        sa.transcript_digest[0] ^= 0x01;
        let err = sa.verify(&verifier).unwrap_err();
        assert!(matches!(err, Error::SignatureInvalid));
    }

    #[test]
    fn signed_assertion_roundtrip_canonical() {
        let signer = SigningKey::random(&mut OsRng);
        let ch = sample_challenge();
        let sa = SignedAssertion::sign(
            ch.challenge_id,
            ch.transcript_digest(),
            sample_device_state(),
            Some(vec![0xAA, 0xBB, 0xCC]),
            &signer,
        );
        let bytes = sa.canonical();
        let sa2 = SignedAssertion::decode(&bytes).unwrap();
        assert_eq!(sa, sa2);
    }

    fn sample_payload(ch: &Challenge, now: u64) -> TrustAssertionPayload {
        TrustAssertionPayload {
            v: ASSERTION_VERSION,
            iss: "aegis-test".into(),
            aud: hex::encode(ch.partner_id.0),
            assertion_id: "assn-1".into(),
            challenge_id: hex::encode(ch.challenge_id.0),
            partner_id: hex::encode(ch.partner_id.0),
            outcome: TrustOutcome::Verified,
            outcome_reason: "ok".into(),
            assurance: Assurance {
                hardware: "unverified".into(),
                user_verification: "os_gated_unverified".into(),
                profile: "portfolio-demo-v1".into(),
            },
            self_reported_device_state: SelfReportedDeviceState::from(&sample_device_state()),
            intent_digest: b64u(&ch.transcript_digest()),
            issued_at: now,
            expires_at: now + 30_000,
            nonce_echo: b64u(&ch.nonce),
        }
    }

    struct Fx {
        signer: EdSigner,
        vk: EdVerifier,
        ch: Challenge,
        now: u64,
    }

    fn fx() -> Fx {
        let signer = EdSigner::generate(&mut OsRng);
        let vk = signer.verifying_key();
        Fx {
            signer,
            vk,
            ch: sample_challenge(),
            now: 1_800_000_000_000,
        }
    }

    fn expect<'a>(
        f: &'a Fx,
        p: &'a str,
        c: &'a str,
        n: &'a str,
        d: &'a str,
    ) -> AssertionExpectations<'a> {
        AssertionExpectations {
            issuer: "aegis-test",
            partner_id_hex: p,
            challenge_id_hex: c,
            nonce_b64u: n,
            intent_digest_b64u: Some(d),
            now_ms: f.now + 1_000,
            max_skew_ms: 60_000,
            allowed_profiles: &["portfolio-demo-v1"],
        }
    }

    #[test]
    fn trust_assertion_verifies_with_full_context() {
        let f = fx();
        let ta = TrustAssertion::sign(sample_payload(&f.ch, f.now), "k1", &f.signer).unwrap();
        let (p, c, n, d) = (
            hex::encode(f.ch.partner_id.0),
            hex::encode(f.ch.challenge_id.0),
            b64u(&f.ch.nonce),
            b64u(&f.ch.transcript_digest()),
        );
        let keys = [TrustedKey {
            kid: "k1",
            key: &f.vk,
        }];
        let got = verify_compact(&ta.compact, &keys, &expect(&f, &p, &c, &n, &d)).unwrap();
        assert_eq!(got, ta.payload);
    }

    #[test]
    fn trust_assertion_context_mismatches_rejected() {
        let f = fx();
        let ta = TrustAssertion::sign(sample_payload(&f.ch, f.now), "k1", &f.signer).unwrap();
        let (p, c, n, d) = (
            hex::encode(f.ch.partner_id.0),
            hex::encode(f.ch.challenge_id.0),
            b64u(&f.ch.nonce),
            b64u(&f.ch.transcript_digest()),
        );
        let keys = [TrustedKey {
            kid: "k1",
            key: &f.vk,
        }];
        let other = hex::encode([0xB2u8; 16]);
        let base = expect(&f, &p, &c, &n, &d);
        let cases: Vec<(&str, AssertionExpectations<'_>)> = vec![
            (
                "wrong partner",
                AssertionExpectations {
                    partner_id_hex: &other,
                    ..base
                },
            ),
            (
                "wrong challenge",
                AssertionExpectations {
                    challenge_id_hex: &other,
                    ..base
                },
            ),
            (
                "wrong nonce",
                AssertionExpectations {
                    nonce_b64u: "AAAA",
                    ..base
                },
            ),
            (
                "wrong digest",
                AssertionExpectations {
                    intent_digest_b64u: Some("AAAA"),
                    ..base
                },
            ),
            (
                "wrong issuer",
                AssertionExpectations {
                    issuer: "someone-else",
                    ..base
                },
            ),
            (
                "expired",
                AssertionExpectations {
                    now_ms: f.now + 30_000,
                    ..base
                },
            ),
            (
                "issued in future",
                AssertionExpectations {
                    now_ms: f.now - 120_000,
                    ..base
                },
            ),
        ];
        for (label, e) in cases {
            assert!(
                verify_compact(&ta.compact, &keys, &e).is_err(),
                "{label} accepted"
            );
        }
        // Unknown kid and wrong key.
        let other_signer = EdSigner::generate(&mut OsRng);
        let other_vk = other_signer.verifying_key();
        assert!(verify_compact(
            &ta.compact,
            &[TrustedKey {
                kid: "k2",
                key: &f.vk
            }],
            &base
        )
        .is_err());
        assert!(verify_compact(
            &ta.compact,
            &[TrustedKey {
                kid: "k1",
                key: &other_vk
            }],
            &base
        )
        .is_err());
        // Lifetime above the maximum.
        let mut long = sample_payload(&f.ch, f.now);
        long.expires_at = f.now + MAX_ASSERTION_LIFETIME_MS + 1;
        let ta_long = TrustAssertion::sign(long, "k1", &f.signer).unwrap();
        assert!(verify_compact(&ta_long.compact, &keys, &base).is_err());
    }

    #[test]
    fn trust_assertion_byte_level_tampering_rejected() {
        let f = fx();
        let ta = TrustAssertion::sign(sample_payload(&f.ch, f.now), "k1", &f.signer).unwrap();
        let (p, c, n, d) = (
            hex::encode(f.ch.partner_id.0),
            hex::encode(f.ch.challenge_id.0),
            b64u(&f.ch.nonce),
            b64u(&f.ch.transcript_digest()),
        );
        let keys = [TrustedKey {
            kid: "k1",
            key: &f.vk,
        }];
        let e = expect(&f, &p, &c, &n, &d);
        let parts: Vec<&str> = ta.compact.split('.').collect();
        // Re-encoded payload with whitespace and an extra claim, original signature.
        let mut obj: serde_json::Value =
            serde_json::from_slice(&Base64UrlUnpadded::decode_vec(parts[1]).unwrap()).unwrap();
        obj.as_object_mut()
            .unwrap()
            .insert("smuggled".into(), serde_json::json!(1));
        let pretty = Base64UrlUnpadded::encode_string(&serde_json::to_vec_pretty(&obj).unwrap());
        assert!(
            verify_compact(&format!("{}.{}.{}", parts[0], pretty, parts[2]), &keys, &e).is_err()
        );
        // Same JSON, only whitespace changed.
        let ws: serde_json::Value =
            serde_json::from_slice(&Base64UrlUnpadded::decode_vec(parts[1]).unwrap()).unwrap();
        let ws = Base64UrlUnpadded::encode_string(&serde_json::to_vec_pretty(&ws).unwrap());
        assert!(verify_compact(&format!("{}.{}.{}", parts[0], ws, parts[2]), &keys, &e).is_err());
        // Header alg swap, flipped signature byte, extra segment.
        let none_hdr = Base64UrlUnpadded::encode_string(
            br#"{"alg":"none","kid":"k1","typ":"aegis-assertion+jws"}"#,
        );
        assert!(verify_compact(
            &format!("{}.{}.{}", none_hdr, parts[1], parts[2]),
            &keys,
            &e
        )
        .is_err());
        let mut sig = Base64UrlUnpadded::decode_vec(parts[2]).unwrap();
        sig[0] ^= 1;
        assert!(verify_compact(
            &format!(
                "{}.{}.{}",
                parts[0],
                parts[1],
                Base64UrlUnpadded::encode_string(&sig)
            ),
            &keys,
            &e
        )
        .is_err());
        assert!(verify_compact(&format!("{}.x", ta.compact), &keys, &e).is_err());
    }

    #[test]
    fn trust_assertion_profile_substitution_rejected() {
        let f = fx();
        let (p, c, n, d) = (
            hex::encode(f.ch.partner_id.0),
            hex::encode(f.ch.challenge_id.0),
            b64u(&f.ch.nonce),
            b64u(&f.ch.transcript_digest()),
        );
        let keys = [TrustedKey {
            kid: "k1",
            key: &f.vk,
        }];
        // A demo-profile verified assertion is rejected by a strict relying party.
        let demo = TrustAssertion::sign(sample_payload(&f.ch, f.now), "k1", &f.signer).unwrap();
        let strict_rp = AssertionExpectations {
            allowed_profiles: &["strict"],
            ..expect(&f, &p, &c, &n, &d)
        };
        assert!(verify_compact(&demo.compact, &keys, &strict_rp).is_err());
        // A payload relabelled strict while still claiming verified is inconsistent.
        let mut forged = sample_payload(&f.ch, f.now);
        forged.assurance.profile = "strict".into();
        let forged = TrustAssertion::sign(forged, "k1", &f.signer).unwrap();
        let both = AssertionExpectations {
            allowed_profiles: &["strict", "portfolio-demo-v1"],
            ..expect(&f, &p, &c, &n, &d)
        };
        assert!(verify_compact(&forged.compact, &keys, &both).is_err());
        // Claimed verified hardware or an unknown profile is never accepted in this edition.
        for (hw, prof) in [
            ("verified_attestation", "portfolio-demo-v1"),
            ("unverified", "lenient"),
        ] {
            let mut x = sample_payload(&f.ch, f.now);
            x.assurance.hardware = hw.into();
            x.assurance.profile = prof.into();
            let x = TrustAssertion::sign(x, "k1", &f.signer).unwrap();
            assert!(verify_compact(&x.compact, &keys, &both).is_err());
        }
        // Strict step-up is accepted by a strict relying party.
        let mut su = sample_payload(&f.ch, f.now);
        su.assurance.profile = "strict".into();
        su.outcome = TrustOutcome::StepUpRequired;
        su.outcome_reason = "hardware_assurance_unverified".into();
        let su = TrustAssertion::sign(su, "k1", &f.signer).unwrap();
        assert!(verify_compact(&su.compact, &keys, &strict_rp).is_ok());
    }

    #[test]
    fn trust_assertion_ternary_outcome_serializes() {
        for o in [
            TrustOutcome::Verified,
            TrustOutcome::StepUpRequired,
            TrustOutcome::Denied,
        ] {
            let s = serde_json::to_string(&o).unwrap();
            assert_eq!(s, format!("\"{}\"", o.as_str()));
        }
    }
}
