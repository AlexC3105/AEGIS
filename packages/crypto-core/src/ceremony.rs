//! Signing inputs for enrollment proof of possession and device-signed revocation
//! (see docs/assurance-model.md).
//!
//! Both are domain-separated SHA-256 digests signed with the existing device ECDSA P-256
//! key (`SHA256withECDSA` on Android, so the signed message is the 32-byte digest below,
//! exactly like `signing_input`). No new primitive is introduced. The layouts are
//! length-prefixed and codec-free so Kotlin reproduces them from this file alone.

use crate::challenge::{DeviceId, UserId};
use crate::error::{Error, Result};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256Verifier};
use sha2::{Digest, Sha256};

pub const ENROLL_POP_LABEL: &[u8] = b"aegis.enroll.pop.v1";
pub const DEVICE_REVOKE_LABEL: &[u8] = b"aegis.device.revoke.v1";

/// SHA-256 of the enrollment code as UTF-8. The server stores only this hash.
pub fn enrollment_code_hash(code: &str) -> [u8; 32] {
    Sha256::digest(code.as_bytes()).into()
}

/// ```text
/// SHA-256( "aegis.enroll.pop.v1"            // 19 bytes ASCII
///       || enrollment_code_hash             // 32 bytes
///       || user_id                          // 16 bytes
///       || u32_be(len(public_key_sec1)) || public_key_sec1 )
/// ```
pub fn enrollment_pop_input(
    code_hash: &[u8; 32],
    user_id: &UserId,
    public_key_sec1: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(ENROLL_POP_LABEL);
    h.update(code_hash);
    h.update(user_id.0);
    h.update((public_key_sec1.len() as u32).to_be_bytes());
    h.update(public_key_sec1);
    h.finalize().into()
}

/// ```text
/// SHA-256( "aegis.device.revoke.v1"         // 22 bytes ASCII
///       || device_id                        // 16 bytes
///       || u64_be(issued_at_ms) )
/// ```
pub fn device_revoke_input(device_id: &DeviceId, issued_at_ms: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DEVICE_REVOKE_LABEL);
    h.update(device_id.0);
    h.update(issued_at_ms.to_be_bytes());
    h.finalize().into()
}

/// Verify a DER ECDSA P-256 signature over one of the 32-byte inputs above.
pub fn verify_device_signature(
    public_key_sec1: &[u8],
    input: &[u8; 32],
    signature_der: &[u8],
) -> Result<()> {
    let vk = P256Verifier::from_sec1_bytes(public_key_sec1).map_err(|_| Error::InvalidPublicKey)?;
    let sig = P256Signature::from_der(signature_der).map_err(|_| Error::InvalidSignature)?;
    vk.verify(input, &sig).map_err(|_| Error::SignatureInvalid)
}

/// Parse and validate an uncompressed SEC1 P-256 public key (65 bytes, 0x04 prefix, on curve).
pub fn validate_device_public_key(public_key_sec1: &[u8]) -> Result<()> {
    if public_key_sec1.len() != 65 || public_key_sec1[0] != 0x04 {
        return Err(Error::InvalidPublicKey);
    }
    P256Verifier::from_sec1_bytes(public_key_sec1)
        .map(|_| ())
        .map_err(|_| Error::InvalidPublicKey)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::SigningKey;
    use rand_core::OsRng;

    fn pinned_pk() -> Vec<u8> {
        let mut pk = vec![0x04];
        pk.extend([0x11u8; 32]);
        pk.extend([0x22u8; 32]);
        pk
    }

    #[test]
    fn pop_and_revoke_inputs_are_pinned() {
        let code_hash = enrollment_code_hash("enroll-code-vector");
        let pop = enrollment_pop_input(&code_hash, &UserId([0x33; 16]), &pinned_pk());
        let rev = device_revoke_input(&DeviceId([0x44; 16]), 1_700_000_000_000);
        assert_eq!(hex::encode(code_hash), crate::ceremony::vectors::CODE_HASH);
        assert_eq!(hex::encode(pop), crate::ceremony::vectors::POP_INPUT);
        assert_eq!(hex::encode(rev), crate::ceremony::vectors::REVOKE_INPUT);
    }

    #[test]
    fn signatures_bind_every_field() {
        let sk = SigningKey::random(&mut OsRng);
        let pk = sk
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        validate_device_public_key(&pk).unwrap();
        let input = enrollment_pop_input(&enrollment_code_hash("c1"), &UserId([1; 16]), &pk);
        let sig: P256Signature = sk.sign(&input);
        let der = sig.to_der().as_bytes().to_vec();
        verify_device_signature(&pk, &input, &der).unwrap();
        for other in [
            enrollment_pop_input(&enrollment_code_hash("c2"), &UserId([1; 16]), &pk),
            enrollment_pop_input(&enrollment_code_hash("c1"), &UserId([2; 16]), &pk),
            device_revoke_input(&DeviceId([1; 16]), 1),
        ] {
            assert!(verify_device_signature(&pk, &other, &der).is_err());
        }
    }

    #[test]
    fn malformed_public_keys_rejected() {
        assert!(validate_device_public_key(&[4u8; 65]).is_err());
        assert!(validate_device_public_key(&pinned_pk()[..33]).is_err());
        let sk = SigningKey::random(&mut OsRng);
        let compressed = sk
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec();
        assert!(validate_device_public_key(&compressed).is_err());
    }
}

/// Pinned hex vectors for the ceremony inputs (shared with Kotlin and Python tests).
pub mod vectors {
    pub const CODE_HASH: &str = "4632b1e9c5909a97a7cd2805ab9336f6975a4c197fb5e6c9edc8e1e82c5f2e99";
    pub const POP_INPUT: &str = "431b5ef09272fed6bfe3ea6ae3e5b4b22a8820f0737035712988b943a8695c78";
    pub const REVOKE_INPUT: &str =
        "eafa61b28c52a8e26f42ff318e4bb58e85d022f0e29a14b7a65370c16832ac12";
}
