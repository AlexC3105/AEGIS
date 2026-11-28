//! `DeviceState` — coarse trust signals signed inside the device transcript.
//!
//! See crypto-spec.md §3.1. None of these fields contain personal data. They exist so a
//! malicious app on the device cannot lie about its environment without invalidating the
//! signature (T-22).

use crate::error::{Error, Result};
use crate::tlv::{Reader, Writer};
use serde::{Deserialize, Serialize};

// ---- Tags (crypto-spec.md Appendix A, pending freeze) ----
const TAG_OS_TIER: u8 = 0x01;
const TAG_ATTESTATION_OK: u8 = 0x02;
const TAG_ROOTED_JAILBROKEN: u8 = 0x03;
const TAG_APP_VERSION: u8 = 0x04;
const TAG_APP_BUILD_HASH: u8 = 0x05;
const TAG_TRUST_TIER_AT_ENROLL: u8 = 0x06;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsTier {
    /// StrongBox-class HSM, Secure Enclave equivalent.
    Strong,
    /// TEE-backed Keystore, Secure Enclave on older iOS.
    Standard,
    /// Software-only keystore (legitimate users on dev devices, custom ROMs, etc.).
    Software,
}

impl OsTier {
    fn discriminant(self) -> u8 {
        match self {
            OsTier::Strong => 0x01,
            OsTier::Standard => 0x02,
            OsTier::Software => 0x03,
        }
    }
    fn from_discriminant(b: u8) -> Result<Self> {
        Ok(match b {
            0x01 => OsTier::Strong,
            0x02 => OsTier::Standard,
            0x03 => OsTier::Software,
            other => return Err(Error::UnknownDiscriminant(other)),
        })
    }
    pub fn as_str(self) -> &'static str {
        match self {
            OsTier::Strong => "strong",
            OsTier::Standard => "standard",
            OsTier::Software => "software",
        }
    }
}

/// String form of the trust tier as recorded at enrollment. Stored as a string (rather
/// than the `OsTier` enum) because the enrollment-time tier is a contract field that may
/// outlive enum-shape changes — keep it loosely typed on the wire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustTier(pub String);

impl TrustTier {
    pub fn strong() -> Self {
        Self("strong".into())
    }
    pub fn standard() -> Self {
        Self("standard".into())
    }
    pub fn software() -> Self {
        Self("software".into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceState {
    pub os_tier: OsTier,
    pub attestation_ok: bool,
    pub rooted_jailbroken_flag: bool,
    pub app_version: String,
    pub app_build_hash: [u8; 32],
    pub trust_tier_at_enroll: TrustTier,
}

impl DeviceState {
    pub fn encode_into(&self, w: &mut Writer) {
        w.write_u8(TAG_OS_TIER, self.os_tier.discriminant());
        w.write_bool(TAG_ATTESTATION_OK, self.attestation_ok);
        w.write_bool(TAG_ROOTED_JAILBROKEN, self.rooted_jailbroken_flag);
        w.write_str(TAG_APP_VERSION, &self.app_version);
        w.write_fixed32(TAG_APP_BUILD_HASH, &self.app_build_hash);
        w.write_str(TAG_TRUST_TIER_AT_ENROLL, self.trust_tier_at_enroll.as_str());
    }

    pub fn canonical(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.encode_into(&mut w);
        w.into_bytes()
    }

    pub fn decode_from(r: &mut Reader) -> Result<Self> {
        let os_tier = OsTier::from_discriminant(r.read_u8(TAG_OS_TIER)?)?;
        let attestation_ok = r.read_bool(TAG_ATTESTATION_OK)?;
        let rooted_jailbroken_flag = r.read_bool(TAG_ROOTED_JAILBROKEN)?;
        let app_version = r.read_string(TAG_APP_VERSION)?;
        let app_build_hash = r.read_fixed32(TAG_APP_BUILD_HASH)?;
        let trust_tier_at_enroll = TrustTier(r.read_string(TAG_TRUST_TIER_AT_ENROLL)?);
        Ok(Self {
            os_tier,
            attestation_ok,
            rooted_jailbroken_flag,
            app_version,
            app_build_hash,
            trust_tier_at_enroll,
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let ds = Self::decode_from(&mut r)?;
        r.finish()?;
        Ok(ds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> DeviceState {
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
    fn roundtrip() {
        let s = sample();
        let bytes = s.canonical();
        let s2 = DeviceState::decode(&bytes).unwrap();
        assert_eq!(s, s2);
    }

    #[test]
    fn unknown_os_tier_rejected() {
        let mut w = Writer::new();
        w.write_u8(TAG_OS_TIER, 0x09);
        w.write_bool(TAG_ATTESTATION_OK, true);
        w.write_bool(TAG_ROOTED_JAILBROKEN, false);
        w.write_str(TAG_APP_VERSION, "0.1.0");
        w.write_fixed32(TAG_APP_BUILD_HASH, &[0u8; 32]);
        w.write_str(TAG_TRUST_TIER_AT_ENROLL, "strong");
        let bytes = w.into_bytes();
        let err = DeviceState::decode(&bytes).unwrap_err();
        assert!(matches!(err, Error::UnknownDiscriminant(0x09)));
    }
}
