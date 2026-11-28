//! `aegis-crypto-core` — canonical encoding, transcript hashing, signature verification,
//! and hash-chain primitives for AEGIS.
//!
//! This crate is the **single source of truth** for the wire-format and verification logic
//! defined in `docs/crypto-spec.md`. Any other implementation (Android via uniffi, future
//! TypeScript SDK, etc.) MUST produce byte-for-byte identical output for the same input;
//! the test vectors in `tests/vectors.rs` are the contract.
//!
//! See `docs/architecture.md`, `docs/threat-model.md`, and `docs/crypto-spec.md`.

// Workspace lints forbid unwrap/expect/panic in production code; relax inside test code,
// where they are idiomatic for failure-mode assertions.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod assertion;
pub mod audit;
pub mod ceremony;
pub mod challenge;
pub mod device_state;
pub mod display;
pub mod error;
pub mod hash_chain;
pub mod intent;
pub mod tlv;

pub use assertion::{
    b64u, signing_input, verify_compact, verify_signature_only, AssertionExpectations, Assurance,
    JwsHeader, SelfReportedDeviceState, SignedAssertion, SigningAlg, TrustAssertion,
    TrustAssertionPayload, TrustOutcome, TrustedKey, ASSERTION_VERSION, HARDWARE_UNVERIFIED,
    MAX_ASSERTION_LIFETIME_MS, PROFILE_DEMO, PROFILE_STRICT, USER_VERIFICATION_OS_GATED,
};
pub use challenge::{Challenge, ChallengeId, DeviceId, PartnerId, UserId};
pub use device_state::{DeviceState, OsTier, TrustTier};
pub use display::{derive_display, format_money};
pub use error::{Error, Result};
pub use hash_chain::{ChainEntry, HashChain};
pub use intent::{DisplayText, Intent, IntentType, Money};

/// The spec version this crate implements (matches `v: 1` fields in the wire format).
pub const SPEC_VERSION: u8 = 1;

/// The fixed `audience` string for the AEGIS trust layer. See crypto-spec.md §2.1.
pub const AUDIENCE: &str = "aegis.trust.v1";

/// The fixed signing algorithm identifier device signatures carry. See crypto-spec.md §3.
pub const DEVICE_SIG_ALG: &str = "ECDSA-P256-SHA256";
