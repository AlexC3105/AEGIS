//! Profiles, canonical intent, partner request matching, signature, expiry, single use
//! and assertion context.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use aegis_crypto_core::{derive_display, OsTier};
use aegis_demo_backend::AssuranceProfile;
use common::*;
use p256::ecdsa::SigningKey;
use rand_core::OsRng;
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn profile_isolation_and_strict_relying_party() {
    let strict = boot(AssuranceProfile::Strict).await;
    let d = strict.enroll(0).await;
    let ch = strict.challenge(0, &d).await;
    let (st, v) = strict.approve(&d, &ch).await;
    assert_eq!(st, 200, "{v}");
    let jws = v["assertion_jws"].as_str().unwrap();
    let p = strict.check(jws, &ch, STRICT).unwrap();
    assert_eq!(p.outcome.as_str(), "step_up_required");
    assert_eq!(
        p.outcome_reason,
        "enrollment_key_not_reported_in_secure_hardware"
    );
    assert_eq!(p.assurance.profile, "strict");
    assert_eq!(p.expires_at - p.issued_at, 30_000);

    let demo = boot(AssuranceProfile::PortfolioDemoV1).await;
    let d = demo.enroll(0).await;
    let ch = demo.challenge(0, &d).await;
    let (_, v) = demo.approve(&d, &ch).await;
    let jws = v["assertion_jws"].as_str().unwrap();
    // A strict relying party (the default) rejects the demonstration assertion.
    let err = demo.check(jws, &ch, STRICT).unwrap_err().to_string();
    assert!(err.contains("assurance profile not accepted"), "{err}");
    let p = demo.check(jws, &ch, BOTH).unwrap();
    assert_eq!(
        (
            p.outcome.as_str(),
            p.outcome_reason.as_str(),
            p.assurance.profile.as_str()
        ),
        (
            "verified",
            "ok_demo_profile_software_key",
            "portfolio-demo-v1"
        )
    );
    assert_eq!(p.assurance.hardware, "unverified");
    // The strict backend's key is not the demo backend's key (separate init-dev), and a
    // strict verifier never accepts a strict `verified` (impossible without hardware).
    assert!(strict.check(jws, &ch, BOTH).is_err());
    println!("DEMO|profiles strict=step_up_required demo=verified strict_rp_rejects_demo=true");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn canonical_intent_and_partner_request_matching() {
    let env = boot(AssuranceProfile::Strict).await;
    let d = env.enroll(0).await;
    let cases = [
        json!({"intent_type": "payment", "amount": {"currency": "EUR", "value_minor_units": 1999}, "party": "Synthetic Grocer"}),
        json!({"intent_type": "atm_withdrawal", "amount": {"currency": "JPY", "value_minor_units": 5000}, "party": "Synthetic ATM"}),
        json!({"intent_type": "card_unlock", "party": "Synthetic Card"}),
        json!({"intent_type": "step_up", "party": "Synthetic Bank"}),
    ];
    for (req, life) in cases.iter().zip([120_000u64, 90_000, 120_000, 60_000]) {
        let (st, ch) = env.try_challenge(0, &d, req.clone()).await;
        assert_eq!(st, 200, "{ch}");
        let c = Env::decode(&ch);
        // The canonical bytes carry exactly what the partner requested.
        assert_eq!(c.intent.intent_type.as_str(), req["intent_type"]);
        assert_eq!(c.intent.party.as_deref(), req["party"].as_str());
        match req.get("amount") {
            None => assert!(c.intent.amount.is_none()),
            Some(a) => {
                let m = c.intent.amount.clone().unwrap();
                assert_eq!(m.currency, a["currency"]);
                assert_eq!(
                    m.value_minor_units,
                    a["value_minor_units"].as_i64().unwrap()
                );
            }
        }
        assert_eq!(hex::encode(c.partner_id.0), env.partner_id(0));
        assert_eq!(hex::encode(c.user_id.0), USER);
        assert_eq!(hex::encode(c.device_id.0), d.id);
        assert_eq!(hex::encode(c.challenge_id.0), ch["challenge_id_hex"]);
        assert_eq!(c.expires_at - c.issued_at, life);
        // Display is the deterministic derivation, and the response matches the bytes.
        c.intent.check_display().unwrap();
        let want = derive_display(
            &c.intent.intent_type,
            c.intent.amount.as_ref(),
            c.intent.party.as_deref(),
        )
        .unwrap();
        assert_eq!(ch["display"]["title"], want.title);
        assert_eq!(ch["display"]["body"], want.body);
        assert_eq!(
            hex::encode(c.transcript_digest()),
            ch["transcript_digest_hex"]
        );
        // The device sees the same bytes in its pending list.
        let (_, pending) = env.get("/v1/device/challenges/pending", &d.token).await;
        assert!(pending
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["canonical_b64"] == ch["canonical_b64"]
                && p["transcript_digest_hex"] == ch["transcript_digest_hex"]));
        // The assertion binds the digest of those bytes.
        let (_, v) = env.approve(&d, &ch).await;
        env.check(v["assertion_jws"].as_str().unwrap(), &ch, STRICT)
            .unwrap();
    }
    // Client display fields are rejected (unknown field). Invalid intents are refused.
    let bad = [
        (
            json!({"intent_type": "payment", "amount": {"currency": "USD", "value_minor_units": 1}, "party": "X", "display": {"title": "t", "body": "b"}}),
            400,
        ),
        (
            json!({"intent_type": "transfer_all", "party": "Synthetic"}),
            400,
        ),
        (
            json!({"intent_type": "payment", "amount": {"currency": "XXX", "value_minor_units": 1}, "party": "Synthetic"}),
            400,
        ),
        (
            json!({"intent_type": "payment", "amount": {"currency": "USD", "value_minor_units": 0}, "party": "Synthetic"}),
            400,
        ),
        (
            json!({"intent_type": "payment", "amount": {"currency": "USD", "value_minor_units": 1}, "party": " padded "}),
            400,
        ),
    ];
    for (b, want) in bad {
        let (st, v) = env.try_challenge(0, &d, b.clone()).await;
        assert_eq!(st, want, "{b} {v}");
        assert_generic(&v);
    }
    println!("DEMO|canonical_intent intents_checked=4 rejected_requests=5");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_key_tampered_state_and_claims() {
    let env = boot(AssuranceProfile::PortfolioDemoV1).await;
    let d = env.enroll(0).await;
    let other = SigningKey::random(&mut OsRng);
    let ds = honest_state();
    let outcome = |v: &serde_json::Value| {
        let p = env.payload(v["assertion_jws"].as_str().unwrap());
        format!(
            "{}/{}",
            p["outcome"].as_str().unwrap(),
            p["outcome_reason"].as_str().unwrap()
        )
    };
    // Wrong key.
    let ch = env.challenge(0, &d).await;
    let (_, v) = env
        .submit(&d, &ch, &ds, &sign_challenge(&other, &ch, &ds))
        .await;
    assert_eq!(outcome(&v), "denied/signature_invalid");
    // Signed honest state, submitted with a different state.
    let ch = env.challenge(0, &d).await;
    let sig = sign_challenge(&d.sk, &ch, &ds);
    let lie = state(OsTier::Software, true, false, "unverified");
    let (_, v) = env.submit(&d, &ch, &lie, &sig).await;
    assert_eq!(outcome(&v), "denied/signature_invalid");
    // Garbage signature bytes.
    let ch = env.challenge(0, &d).await;
    let (_, v) = env.submit(&d, &ch, &ds, "MAYCAQECAQE=").await;
    assert_eq!(outcome(&v), "denied/signature_invalid");
    // Rooted claim, tier escalation.
    for (ds, want) in [
        (
            state(OsTier::Software, false, true, "unverified"),
            "denied/rooted_jailbroken_flag_set",
        ),
        (
            state(OsTier::Standard, false, false, "unverified"),
            "denied/device_state_tier_escalation",
        ),
    ] {
        let ch = env.challenge(0, &d).await;
        let (_, v) = env
            .submit(&d, &ch, &ds, &sign_challenge(&d.sk, &ch, &ds))
            .await;
        assert_eq!(outcome(&v), want);
    }
    // Tier downgrade relative to the enrollment claim gives step-up.
    let d2 = env
        .enroll_with(
            0,
            USER2,
            &Claims {
                os_tier: "standard",
                secure_hw: false,
                rooted: false,
            },
        )
        .await;
    let ch = env.challenge(0, &d2).await;
    let (_, v) = env
        .submit(&d2, &ch, &ds, &sign_challenge(&d2.sk, &ch, &ds))
        .await;
    assert_eq!(outcome(&v), "step_up_required/trust_tier_downgrade");
    // A rooted claim at enrollment denies every later approval.
    let d3 = env
        .enroll_with(
            0,
            USER2,
            &Claims {
                os_tier: "software",
                secure_hw: false,
                rooted: true,
            },
        )
        .await;
    let ch = env.challenge(0, &d3).await;
    let (_, v) = env.approve(&d3, &ch).await;
    assert_eq!(outcome(&v), "denied/rooted_jailbroken_flag_set");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expiry_single_use_and_assertion_retrieval() {
    let env = boot(AssuranceProfile::PortfolioDemoV1).await;
    let d = env.enroll(0).await;
    let ch = env.challenge(0, &d).await;
    let cid = ch["challenge_id_hex"].as_str().unwrap();
    let path = format!("/v1/challenges/{cid}/assertion");
    // Own undecided: 409 pending. Other partner: 404.
    assert_eq!(env.get(&path, &env.partner(0)).await.0, 409);
    assert_eq!(env.get(&path, &env.partner(1)).await.0, 404);
    let (_, first) = env.approve(&d, &ch).await;
    let first_jws = first["assertion_jws"].as_str().unwrap().to_string();
    let (st, stored) = env.get(&path, &env.partner(0)).await;
    assert_eq!(
        (st, stored["assertion_jws"].as_str()),
        (200, Some(first_jws.as_str()))
    );
    // Replay: a fresh denied assertion is returned, the stored one is untouched.
    let (_, again) = env.approve(&d, &ch).await;
    let p = env.payload(again["assertion_jws"].as_str().unwrap());
    assert_eq!(p["outcome_reason"], "challenge_replay");
    assert_eq!(
        env.get(&path, &env.partner(0)).await.1["assertion_jws"],
        first_jws.as_str()
    );
    // Expired challenge: denied/challenge_expired, consumed and stored.
    let ch = env.challenge(0, &d).await;
    let mut db = env.db().await;
    sqlx::query("UPDATE challenges SET expires_at_ms = 1 WHERE challenge_id = ?")
        .bind(hex::decode(ch["challenge_id_hex"].as_str().unwrap()).unwrap())
        .execute(&mut db)
        .await
        .unwrap();
    let (_, v) = env.approve(&d, &ch).await;
    let p = env.payload(v["assertion_jws"].as_str().unwrap());
    assert_eq!(
        (p["outcome"].as_str(), p["outcome_reason"].as_str()),
        (Some("denied"), Some("challenge_expired"))
    );
    assert_eq!(
        env.count("SELECT COUNT(*) FROM challenges WHERE consumed_at_ms IS NOT NULL AND expires_at_ms = 1 AND assertion_jws IS NOT NULL").await,
        1
    );
    // Expired challenges are no longer pending.
    let (_, pending) = env.get("/v1/device/challenges/pending", &d.token).await;
    assert!(pending.as_array().unwrap().is_empty(), "{pending}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_party_verification_consumes_nothing_and_context_binds() {
    let env = boot(AssuranceProfile::PortfolioDemoV1).await;
    let a = env.enroll(0).await;
    let b = env.enroll_with(1, USER2, &HONEST).await;
    let ch = env.challenge(0, &a).await;
    let ds = honest_state();
    let sig = sign_challenge(&a.sk, &ch, &ds);
    let relay = json!({"challenge_id_hex": ch["challenge_id_hex"], "signature_der_b64": sig, "device_state": state_json(&ds)});
    // Partner B relays partner A's challenge: 404, not consumed.
    let (st, v) = env
        .post(
            "/v1/assertions/verify",
            Some(&env.partner(1)),
            relay.clone(),
        )
        .await;
    assert_eq!((st, v), (404, json!({"error": {"code": "not_found"}})));
    // Device B submits device A's challenge: 404, not consumed.
    let (st, _) = env.submit(&b, &ch, &ds, &sig).await;
    assert_eq!(st, 404);
    assert_eq!(
        env.count("SELECT COUNT(*) FROM challenges WHERE consumed_at_ms IS NOT NULL")
            .await,
        0
    );
    // Partner A relays: verified, with the informational copy of the outcome.
    let (st, v) = env
        .post("/v1/assertions/verify", Some(&env.partner(0)), relay)
        .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["outcome"], "verified");
    let jws = v["assertion_jws"].as_str().unwrap();
    let p = env.check(jws, &ch, BOTH).unwrap();
    assert_eq!(p.partner_id, env.partner_id(0));
    assert_eq!(p.aud, env.partner_id(0));
    assert_eq!(p.self_reported_device_state.os_tier, "software");
    // Any context change is rejected by the relying-party verifier.
    let mut wrong = ch.clone();
    wrong["nonce_b64u"] = json!("AAAA");
    assert!(env.check(jws, &wrong, BOTH).is_err());
    let mut wrong = ch.clone();
    wrong["partner_id_hex"] = json!(env.partner_id(1));
    assert!(env.check(jws, &wrong, BOTH).is_err());
    let mut wrong = ch.clone();
    wrong["challenge_id_hex"] = json!("00000000000000000000000000000000");
    assert!(env.check(jws, &wrong, BOTH).is_err());
    let mut wrong = ch.clone();
    wrong["transcript_digest_hex"] = json!(hex::encode([7u8; 32]));
    assert!(env.check(jws, &wrong, BOTH).is_err());
    // Unknown challenge: same 404 as another party's challenge.
    let (st, _) = env
        .post("/v1/assertions/verify", Some(&env.partner(0)), json!({"challenge_id_hex": "000102030405060708090a0b0c0d0e0f", "signature_der_b64": "MAYCAQECAQE=", "device_state": state_json(&ds)}))
        .await;
    assert_eq!(st, 404);
    println!("DEMO|cross_party foreign_attempts=2 consumed_by_foreign=0");
}
