#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Cross-implementation test vectors.
//!
//! These vectors pin the canonical encoding of specific inputs. Any future implementation
//! (Kotlin via uniffi, hand-written TypeScript SDK, etc.) MUST reproduce the same bytes
//! and digests for the same inputs. If you change a vector, you are changing the wire
//! format — that requires a spec amendment, not just a test edit.
//!
//! Snapshots are stored as lowercase hex strings so a failed assertion prints both the
//! expected and actual values, making intentional updates easy to inspect in review.

use aegis_crypto_core::{
    signing_input, Challenge, ChallengeId, DeviceId, DeviceState, DisplayText, HashChain, Intent,
    IntentType, Money, OsTier, PartnerId, TrustTier, UserId,
};

fn pinned_intent() -> Intent {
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
    }
}

fn pinned_challenge() -> Challenge {
    Challenge::new(
        ChallengeId([0x11; 16]),
        PartnerId([0x22; 16]),
        UserId([0x33; 16]),
        DeviceId([0x44; 16]),
        pinned_intent(),
        1_700_000_000_000,
        1_700_000_000_120,
        [0x55; 32],
    )
}

fn pinned_device_state() -> DeviceState {
    DeviceState {
        os_tier: OsTier::Strong,
        attestation_ok: true,
        rooted_jailbroken_flag: false,
        app_version: "0.1.0".into(),
        app_build_hash: [0x77; 32],
        trust_tier_at_enroll: TrustTier::strong(),
    }
}

// ---- Snapshots (pinned) ----
// To regenerate intentionally: run `cargo test --test vectors`, read the failing
// assertion's `got:` line, replace the constant below, and document why in the PR.

const SNAPSHOT_INTENT_DIGEST: &str =
    "32069d97b12b10d949142555e09c95dc7545d4bee8bd901492790028214c84d4";
const SNAPSHOT_INTENT_CANONICAL_LEN: usize = 90;
const SNAPSHOT_CHALLENGE_TRANSCRIPT: &str =
    "8bdaba18e5affe6ffbb9a0abc25a36416110d086c46db8524e2692adf0965005";
const SNAPSHOT_CHALLENGE_CANONICAL_LEN: usize = 237;
const SNAPSHOT_DEVICE_STATE_CANONICAL: &str =
    "0101010201010301000405302e312e300520777777777777777777777777777777777777777777777777777777777777777706067374726f6e67";
const SNAPSHOT_HASH_CHAIN_GENESIS: &str =
    "2ee90a0aa189d6ce03978cf7fe7f5c310239f037df697efdcfcca909aac5185a";
const SNAPSHOT_SIGNING_INPUT: &str =
    "31c55232336ded65dee1a5b9227fa686d5b4fd5785a92d60b5f0ee3e8fa488fb";

#[test]
fn challenge_canonical_roundtrips() {
    let c = pinned_challenge();
    let bytes = c.canonical();
    let c2 = Challenge::decode(&bytes).unwrap();
    assert_eq!(c, c2);
}

#[test]
fn challenge_canonical_is_stable_across_runs() {
    let a = pinned_challenge().canonical();
    let b = pinned_challenge().canonical();
    assert_eq!(a, b);
}

#[test]
fn intent_digest_snapshot() {
    let got = hex::encode(pinned_intent().digest());
    assert_eq!(
        got, SNAPSHOT_INTENT_DIGEST,
        "intent digest snapshot mismatch"
    );
}

#[test]
fn intent_canonical_length_snapshot() {
    let len = pinned_intent().canonical().len();
    assert_eq!(
        len, SNAPSHOT_INTENT_CANONICAL_LEN,
        "intent canonical length mismatch"
    );
}

#[test]
fn challenge_transcript_digest_snapshot() {
    let got = hex::encode(pinned_challenge().transcript_digest());
    assert_eq!(
        got, SNAPSHOT_CHALLENGE_TRANSCRIPT,
        "challenge transcript snapshot mismatch"
    );
}

#[test]
fn challenge_canonical_length_snapshot() {
    let len = pinned_challenge().canonical().len();
    assert_eq!(
        len, SNAPSHOT_CHALLENGE_CANONICAL_LEN,
        "challenge canonical length mismatch"
    );
}

#[test]
fn device_state_canonical_snapshot() {
    let got = hex::encode(pinned_device_state().canonical());
    assert_eq!(
        got, SNAPSHOT_DEVICE_STATE_CANONICAL,
        "device state canonical snapshot mismatch"
    );
}

#[test]
fn device_state_canonical_roundtrips() {
    let s = pinned_device_state();
    let bytes = s.canonical();
    let s2 = DeviceState::decode(&bytes).unwrap();
    assert_eq!(s, s2);
}

#[test]
fn hash_chain_genesis_snapshot() {
    let got = hex::encode(HashChain::genesis_head());
    assert_eq!(
        got, SNAPSHOT_HASH_CHAIN_GENESIS,
        "hash chain genesis snapshot mismatch"
    );
}

#[test]
fn signing_input_snapshot() {
    // The signing input is THE cross-implementation contract for the device-side
    // signature. Any Kotlin/Swift port must reproduce these bytes byte-for-byte from
    // the spec alone (see crypto-spec.md §3.1a).
    let got = hex::encode(signing_input(
        &pinned_challenge().transcript_digest(),
        &pinned_device_state(),
    ));
    assert_eq!(
        got, SNAPSHOT_SIGNING_INPUT,
        "signing input snapshot mismatch"
    );
}
