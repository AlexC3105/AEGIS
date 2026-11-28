//! Enrollment authorization, proof of possession, false hardware claims and link scope.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use aegis_demo_backend::AssuranceProfile;
use common::*;
use p256::ecdsa::SigningKey;
use rand_core::OsRng;
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unauthorized_enrollment_and_code_replay() {
    let env = boot(AssuranceProfile::Strict).await;
    let sk = SigningKey::random(&mut OsRng);
    // No code, unknown code, malformed JSON: generic 401, nothing created.
    for body in [
        json!({"user_id_hex": USER}),
        Env::enroll_body("not-a-real-code", USER, &sk, &HONEST),
    ] {
        let (st, v) = env.post("/v1/devices/enroll", None, body).await;
        assert_eq!(st, 401, "{v}");
        assert_eq!(v["error"]["code"], "unauthorized");
        assert_generic(&v);
    }
    let r = env
        .http
        .post(format!("{}/v1/devices/enroll", env.base))
        .header("content-type", "application/json")
        .body("{not json")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);
    // A partner bearer token does not authorize enrollment by itself.
    let (st, _) = env
        .post(
            "/v1/devices/enroll",
            Some(&env.partner(0)),
            json!({"user_id_hex": USER}),
        )
        .await;
    assert_eq!(st, 401);
    assert_eq!(env.count("SELECT COUNT(*) FROM devices").await, 0);

    // Valid code works once. Replay of the same code is refused.
    let code = env.code(0, USER).await;
    let body = Env::enroll_body(&code, USER, &sk, &HONEST);
    let (st, v) = env.post("/v1/devices/enroll", None, body.clone()).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = env.post("/v1/devices/enroll", None, body).await;
    assert_eq!(
        (st, v["error"]["code"].as_str()),
        (401, Some("unauthorized"))
    );
    assert_eq!(env.count("SELECT COUNT(*) FROM devices").await, 1);
    let codes_hashed = env
        .count("SELECT COUNT(*) FROM enrollment_codes WHERE length(code_hash) = 32")
        .await;
    assert_eq!(codes_hashed, 1);
    println!("DEMO|enrollment unauthorized_attempts=4 replay_refused=1 devices=1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proof_of_possession_wrong_user_and_expiry_burn_the_code() {
    let env = boot(AssuranceProfile::Strict).await;
    let sk = SigningKey::random(&mut OsRng);
    let other = SigningKey::random(&mut OsRng);
    let mut burned = 0;

    // PoP signed by another key.
    let code = env.code(0, USER).await;
    let mut body = Env::enroll_body(&code, USER, &other, &HONEST);
    body["public_key_b64"] = Env::enroll_body(&code, USER, &sk, &HONEST)["public_key_b64"].clone();
    let (st, _) = env.post("/v1/devices/enroll", None, body).await;
    assert_eq!(st, 401);
    // The burned code cannot be retried, even with a correct body.
    let (st, _) = env
        .post(
            "/v1/devices/enroll",
            None,
            Env::enroll_body(&code, USER, &sk, &HONEST),
        )
        .await;
    assert_eq!(st, 401);
    burned += 1;

    // Wrong user: the code is bound to USER.
    let code = env.code(0, USER).await;
    let (st, _) = env
        .post(
            "/v1/devices/enroll",
            None,
            Env::enroll_body(&code, USER2, &sk, &HONEST),
        )
        .await;
    assert_eq!(st, 401);
    let (st, _) = env
        .post(
            "/v1/devices/enroll",
            None,
            Env::enroll_body(&code, USER, &sk, &HONEST),
        )
        .await;
    assert_eq!(st, 401);
    burned += 1;

    // Malformed remainder (invalid key) still burns a valid code.
    let code = env.code(0, USER).await;
    let mut body = Env::enroll_body(&code, USER, &sk, &HONEST);
    body["public_key_b64"] = json!("AAAA");
    assert_eq!(env.post("/v1/devices/enroll", None, body).await.0, 401);
    let (st, _) = env
        .post(
            "/v1/devices/enroll",
            None,
            Env::enroll_body(&code, USER, &sk, &HONEST),
        )
        .await;
    assert_eq!(st, 401);
    burned += 1;

    // Expired code (300 s lifetime) is refused and burned.
    let code = env.code(0, USER).await;
    let mut db = env.db().await;
    sqlx::query("UPDATE enrollment_codes SET expires_at_ms = 1 WHERE used_at_ms IS NULL")
        .execute(&mut db)
        .await
        .unwrap();
    let (st, _) = env
        .post(
            "/v1/devices/enroll",
            None,
            Env::enroll_body(&code, USER, &sk, &HONEST),
        )
        .await;
    assert_eq!(st, 401);
    burned += 1;

    assert_eq!(env.count("SELECT COUNT(*) FROM devices").await, 0);
    assert_eq!(
        env.count("SELECT COUNT(*) FROM enrollment_codes WHERE used_at_ms IS NOT NULL")
            .await,
        burned
    );
    assert_eq!(
        env.count("SELECT COUNT(*) FROM audit_log WHERE event_type = 'enrollment_rejected'")
            .await,
        burned
    );
    // Code lifetime is 300 s.
    let (_, v) = env
        .post(
            "/v1/enrollments",
            Some(&env.partner(0)),
            json!({"user_id_hex": USER}),
        )
        .await;
    let left = v["expires_at_ms"].as_i64().unwrap() - aegis_demo_backend::now_ms() as i64;
    assert!((295_000..=300_000).contains(&left), "{left}");
    assert!(env.chain_valid().await);
    println!("DEMO|enrollment_rejections burned_codes={burned} devices_created=0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn false_hardware_claims_stay_unverified() {
    let liar = Claims {
        os_tier: "strong",
        secure_hw: true,
        rooted: false,
    };
    for (profile, outcome, reason) in [
        (
            AssuranceProfile::Strict,
            "step_up_required",
            "hardware_assurance_unverified",
        ),
        (
            AssuranceProfile::PortfolioDemoV1,
            "verified",
            "ok_demo_profile_unverified_hardware",
        ),
    ] {
        let env = boot(profile).await;
        let d = env.enroll_with(0, USER, &liar).await;
        let (st, v) = env
            .get(&format!("/v1/admin/devices/{}", d.id), &env.admin())
            .await;
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["hardware_assurance"], "unverified");
        assert_eq!(
            env.count("SELECT COUNT(*) FROM devices WHERE hardware_assurance = 'unverified' AND trust_tier_at_enroll = 'unverified'").await,
            1
        );
        // The device keeps claiming strong secure hardware at verification time.
        let ch = env.challenge(0, &d).await;
        let ds = state(aegis_crypto_core::OsTier::Strong, true, false, "unverified");
        let (st, v) = env
            .submit(&d, &ch, &ds, &sign_challenge(&d.sk, &ch, &ds))
            .await;
        assert_eq!(st, 200, "{v}");
        let p = env
            .check(v["assertion_jws"].as_str().unwrap(), &ch, BOTH)
            .unwrap();
        assert_eq!(p.outcome.as_str(), outcome);
        assert_eq!(p.outcome_reason, reason);
        assert_eq!(p.assurance.hardware, "unverified");
        assert_eq!(p.assurance.user_verification, "os_gated_unverified");
        assert_eq!(p.assurance.profile, profile.as_str());
        // Claiming a stronger enrollment tier is a claim mismatch, never an upgrade.
        let ch = env.challenge(0, &d).await;
        let ds = state(aegis_crypto_core::OsTier::Strong, true, false, "strong");
        let (_, v) = env
            .submit(&d, &ch, &ds, &sign_challenge(&d.sk, &ch, &ds))
            .await;
        let p = env
            .check(v["assertion_jws"].as_str().unwrap(), &ch, BOTH)
            .unwrap();
        assert_eq!(
            (p.outcome.as_str(), p.outcome_reason.as_str()),
            ("denied", "enrolled_claim_mismatch")
        );
        println!(
            "DEMO|false_hardware_claim profile={} outcome={outcome} reason={reason} hardware=unverified",
            profile.as_str()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_partner_and_link_scope() {
    let env = boot(AssuranceProfile::Strict).await;
    let d = env.enroll(0).await;
    // Partner B holds no link: generic 404, identical to an unknown device.
    let body = json!({"intent_type": "step_up", "party": "Synthetic Bank"});
    let (st, v) = env.try_challenge(1, &d, body.clone()).await;
    assert_eq!(
        (st, v.clone()),
        (404, json!({"error": {"code": "not_found"}}))
    );
    let ghost = Device {
        id: "00000000000000000000000000000001".into(),
        user: USER.into(),
        token: String::new(),
        sk: SigningKey::random(&mut OsRng),
    };
    assert_eq!(
        env.try_challenge(0, &ghost, body.clone()).await,
        (st, v.clone())
    );
    // Partner A with the wrong user for this device: same 404.
    let mut wrong_user = Device {
        user: USER2.into(),
        ..ghost
    };
    wrong_user.id = d.id.clone();
    assert_eq!(env.try_challenge(0, &wrong_user, body.clone()).await.0, 404);
    // Partner B cannot suspend partner A's link.
    let (st, _) = env
        .post(
            &format!("/v1/links/{}/suspend", d.id),
            Some(&env.partner(1)),
            json!({}),
        )
        .await;
    assert_eq!(st, 404);
    assert_eq!(env.try_challenge(0, &d, body.clone()).await.0, 200);
    // Admin provisions a link for partner B. Then B may challenge.
    let (st, v) = env
        .post(
            "/v1/admin/links",
            Some(&env.admin()),
            json!({"partner_id_hex": env.partner_id(1), "device_id_hex": d.id}),
        )
        .await;
    assert_eq!((st, v["status"].as_str()), (200, Some("active")));
    assert_eq!(env.try_challenge(1, &d, body.clone()).await.0, 200);
    // Partner A suspends its own link. A is refused, B is not.
    let (st, v) = env
        .post(
            &format!("/v1/links/{}/suspend", d.id),
            Some(&env.partner(0)),
            json!({}),
        )
        .await;
    assert_eq!((st, v["status"].as_str()), (200, Some("suspended")));
    assert_eq!(env.try_challenge(0, &d, body.clone()).await.0, 404);
    assert_eq!(env.try_challenge(1, &d, body).await.0, 200);
    // Admin link to an unknown partner or device: 404.
    let (st, _) = env
        .post(
            "/v1/admin/links",
            Some(&env.admin()),
            json!({"partner_id_hex": "0000000000000000000000000000000f", "device_id_hex": d.id}),
        )
        .await;
    assert_eq!(st, 404);
    let (st, v) = env
        .get(&format!("/v1/admin/devices/{}", d.id), &env.admin())
        .await;
    assert_eq!(st, 200);
    assert_eq!(v["links"].as_array().unwrap().len(), 2);
    assert!(env.chain_valid().await);
}
