//! TEST ONLY simulated device used by the console checks.
//! SIMULATED DEVICE: software key, not hardware-backed, no biometric or OS user verification.
//! Honest claims (`os_tier: software`, secure-hardware key false, rooted false). Negative
//! fixtures can only lower an outcome.

#![allow(dead_code)]

use aegis_crypto_core::ceremony::{enrollment_code_hash, enrollment_pop_input};
use aegis_crypto_core::{Challenge, DeviceState, OsTier, SignedAssertion, TrustTier, UserId};
use anyhow::{anyhow, bail, Context};
use base64ct::{Base64, Encoding};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use rand_core::OsRng;
use serde_json::{json, Value};

pub const LABEL: &str =
    "SIMULATED DEVICE (test only): software key, not hardware-backed, no biometric or OS user verification";

pub struct SimDevice {
    pub signer: SigningKey,
    pub user_hex: String,
    pub device_hex: String,
    pub token: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fixture {
    Honest,
    RootedClaim,
    WrongKey,
}

impl Fixture {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        Ok(match s {
            "honest" => Fixture::Honest,
            "rooted-claim" => Fixture::RootedClaim,
            "wrong-key" => Fixture::WrongKey,
            _ => bail!("unknown fixture {s}"),
        })
    }
}

fn pk_of(s: &SigningKey) -> Vec<u8> {
    s.verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

pub async fn enroll(
    http: &reqwest::Client,
    base: &str,
    code: &str,
    user_hex: &str,
) -> anyhow::Result<SimDevice> {
    let user: [u8; 16] = hex::decode(user_hex)?
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("user id must be 16 bytes"))?;
    let signer = SigningKey::random(&mut OsRng);
    let pk = pk_of(&signer);
    let pop: Signature = signer.sign(&enrollment_pop_input(
        &enrollment_code_hash(code),
        &UserId(user),
        &pk,
    ));
    let r = http
        .post(format!("{base}/v1/devices/enroll"))
        .json(&json!({
            "enrollment_code": code,
            "user_id_hex": user_hex,
            "public_key_b64": Base64::encode_string(&pk),
            "pop_signature_der_b64": Base64::encode_string(pop.to_der().as_bytes()),
            "claimed": {
                "os_tier": "software",
                "attestation_ok": false,
                "rooted_jailbroken_flag": false,
                "app_version": "0.2.0",
                "app_build_hash_hex": hex::encode([0x77u8; 32]),
            },
        }))
        .send()
        .await?;
    let st = r.status().as_u16();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    if st != 200 {
        bail!("enrollment failed with HTTP {st}");
    }
    Ok(SimDevice {
        signer,
        user_hex: user_hex.to_string(),
        device_hex: v["device_id_hex"]
            .as_str()
            .context("no device id")?
            .to_string(),
        token: v["device_token"].as_str().context("no token")?.to_string(),
    })
}

/// Find the pending challenge, decode and display-check it, sign and submit. Returns the
/// backend HTTP status and body.
pub async fn approve(
    http: &reqwest::Client,
    base: &str,
    dev: &SimDevice,
    challenge_hex: &str,
    fixture: Fixture,
) -> anyhow::Result<(u16, Value)> {
    let pending: Value = http
        .get(format!("{base}/v1/device/challenges/pending"))
        .bearer_auth(&dev.token)
        .send()
        .await?
        .json()
        .await?;
    let item = pending
        .as_array()
        .and_then(|a| {
            a.iter()
                .find(|i| i["challenge_id_hex"].as_str() == Some(challenge_hex))
        })
        .ok_or_else(|| anyhow!("challenge {challenge_hex} is not pending for this device"))?;
    let canonical = Base64::decode_vec(item["canonical_b64"].as_str().context("canonical")?)
        .map_err(|_| anyhow!("canonical is not base64"))?;
    let ch = Challenge::decode(&canonical).map_err(|e| anyhow!("decode: {e}"))?;
    ch.intent
        .check_display()
        .map_err(|e| anyhow!("display check: {e}"))?;
    if hex::encode(ch.device_id.0) != dev.device_hex || hex::encode(ch.user_id.0) != dev.user_hex {
        bail!("challenge is not for this device and user");
    }
    let ds = DeviceState {
        os_tier: OsTier::Software,
        attestation_ok: false,
        rooted_jailbroken_flag: fixture == Fixture::RootedClaim,
        app_version: "0.2.0".into(),
        app_build_hash: [0x77u8; 32],
        trust_tier_at_enroll: TrustTier("unverified".into()),
    };
    let other;
    let key = if fixture == Fixture::WrongKey {
        other = SigningKey::random(&mut OsRng);
        &other
    } else {
        &dev.signer
    };
    let sa = SignedAssertion::sign(ch.challenge_id, ch.transcript_digest(), ds, None, key);
    let r = http
        .post(format!("{base}/v1/device/assertions"))
        .bearer_auth(&dev.token)
        .json(&json!({
            "challenge_id_hex": challenge_hex,
            "signature_der_b64": Base64::encode_string(&sa.signature),
            "device_state": {
                "os_tier": sa.device_state.os_tier.as_str(),
                "attestation_ok": sa.device_state.attestation_ok,
                "rooted_jailbroken_flag": sa.device_state.rooted_jailbroken_flag,
                "app_version": sa.device_state.app_version,
                "app_build_hash_hex": hex::encode(sa.device_state.app_build_hash),
                "trust_tier_at_enroll": sa.device_state.trust_tier_at_enroll.as_str(),
            },
        }))
        .send()
        .await?;
    let st = r.status().as_u16();
    Ok((st, r.json().await.unwrap_or(Value::Null)))
}

/// Persist to a state file (0600) for the example CLI. Test credentials in temp dirs only.
pub fn save(dev: &SimDevice, path: &std::path::Path) -> anyhow::Result<()> {
    use std::io::Write;
    let body = serde_json::to_vec(&json!({
        "label": LABEL,
        "signing_key_hex": hex::encode(dev.signer.to_bytes()),
        "user_id_hex": dev.user_hex,
        "device_id_hex": dev.device_hex,
        "device_token": dev.token,
    }))?;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)?.write_all(&body)?;
    Ok(())
}

pub fn load(path: &std::path::Path) -> anyhow::Result<SimDevice> {
    let v: Value = serde_json::from_slice(&std::fs::read(path)?)?;
    let sk = hex::decode(v["signing_key_hex"].as_str().context("key")?)?;
    Ok(SimDevice {
        signer: SigningKey::from_slice(&sk).map_err(|_| anyhow!("bad key"))?,
        user_hex: v["user_id_hex"].as_str().context("user")?.to_string(),
        device_hex: v["device_id_hex"].as_str().context("device")?.to_string(),
        token: v["device_token"].as_str().context("token")?.to_string(),
    })
}
