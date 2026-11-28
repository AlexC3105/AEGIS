//! Generic errors, body cap, unknown fields, unauthorized revocation and rate limits.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use aegis_crypto_core::ceremony::device_revoke_input;
use aegis_crypto_core::DeviceId;
use aegis_demo_backend::AssuranceProfile;
use common::*;
use p256::ecdsa::SigningKey;
use rand_core::OsRng;
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn generic_errors_body_cap_and_unknown_fields() {
    let env = boot(AssuranceProfile::Strict).await;
    let (st, v) = env.call("GET", "/health", None, None).await;
    assert_eq!(st, 200);
    let keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, ["status", "version"]);

    let d = env.enroll(0).await;
    let routes = [
        ("POST", "/v1/enrollments", "partner"),
        ("POST", "/v1/challenges/request", "partner"),
        ("POST", "/v1/assertions/verify", "partner"),
        (
            "GET",
            "/v1/challenges/000102030405060708090a0b0c0d0e0f/assertion",
            "partner",
        ),
        (
            "POST",
            "/v1/links/000102030405060708090a0b0c0d0e0f/suspend",
            "partner",
        ),
        ("GET", "/v1/device/challenges/pending", "device"),
        ("POST", "/v1/device/assertions", "device"),
        ("POST", "/v1/device/revoke", "device"),
        (
            "POST",
            "/v1/admin/devices/000102030405060708090a0b0c0d0e0f/revoke",
            "admin",
        ),
        ("POST", "/v1/admin/links", "admin"),
        (
            "GET",
            "/v1/admin/devices/000102030405060708090a0b0c0d0e0f",
            "admin",
        ),
        ("GET", "/v1/admin/audit/tail", "admin"),
        ("GET", "/v1/admin/audit/verify", "admin"),
        ("GET", "/v1/admin/audit/checkpoint", "admin"),
        ("GET", "/v1/admin/audit/entry/0", "admin"),
    ];
    let unauthorized = json!({"error": {"code": "unauthorized"}});
    for (m, p, role) in routes {
        // Missing token, wrong token and a token of another role: identical generic 401.
        let wrong_role = if role == "admin" {
            env.partner(0)
        } else {
            env.admin()
        };
        for tok in [
            None,
            Some("x".repeat(40)),
            Some(wrong_role.clone()),
            Some(d.token.clone()).filter(|_| role != "device"),
        ] {
            let (st, v) = env.call(m, p, tok.as_deref(), Some(json!({}))).await;
            assert_eq!((st, &v), (401, &unauthorized), "{m} {p} {role}");
        }
    }
    // Unknown route and unknown resources: generic 404.
    let nf = json!({"error": {"code": "not_found"}});
    assert_eq!(
        env.call("GET", "/v1/nothing", None, None).await,
        (404, nf.clone())
    );
    assert_eq!(
        env.get("/v1/admin/devices/zz", &env.admin()).await,
        (404, nf.clone())
    );
    assert_eq!(
        env.get("/v1/admin/audit/entry/-1", &env.admin()).await,
        (404, nf.clone())
    );
    assert_eq!(
        env.get("/v1/challenges/xyz/assertion", &env.partner(0))
            .await,
        (404, nf.clone())
    );

    // 16 KiB cap.
    let big = json!({"user_id_hex": "a".repeat(17 * 1024)});
    let (st, v) = env
        .post("/v1/enrollments", Some(&env.partner(0)), big.clone())
        .await;
    assert_eq!(
        (st, v),
        (413, json!({"error": {"code": "payload_too_large"}}))
    );
    assert_eq!(env.post("/v1/devices/enroll", None, big).await.0, 413);
    // Unknown JSON fields rejected everywhere.
    for (p, tok, body) in [
        (
            "/v1/enrollments",
            env.partner(0),
            json!({"user_id_hex": USER, "partner_id_hex": env.partner_id(1)}),
        ),
        (
            "/v1/admin/links",
            env.admin(),
            json!({"partner_id_hex": env.partner_id(1), "device_id_hex": d.id, "force": true}),
        ),
        (
            &format!("/v1/admin/devices/{}/revoke", d.id),
            env.admin(),
            json!({"reason": "x", "extra": 1}),
        ),
        (
            "/v1/device/revoke",
            d.token.clone(),
            json!({"issued_at_ms": 1, "signature_der_b64": "AA==", "device_id_hex": d.id}),
        ),
    ] {
        let (st, v) = env.post(p, Some(&tok), body).await;
        assert_eq!(
            (st, v),
            (400, json!({"error": {"code": "bad_request"}})),
            "{p}"
        );
    }
    let code = env.code(0, USER).await;
    let mut body = Env::enroll_body(&code, USER, &SigningKey::random(&mut OsRng), &HONEST);
    body["hardware_assurance"] = json!("strongbox");
    assert_eq!(
        env.post("/v1/devices/enroll", None, body.clone()).await.0,
        401
    );
    body.as_object_mut().unwrap().remove("hardware_assurance");
    assert_eq!(
        env.post("/v1/devices/enroll", None, body).await.0,
        401,
        "the earlier attempt burned the code"
    );
    assert_eq!(env.count("SELECT COUNT(*) FROM devices").await, 1);
    println!("DEMO|generic_errors protected_routes={} unauthorized_variants_checked=yes body_cap_bytes=16384", routes.len());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unauthorized_revocation() {
    let env = boot(AssuranceProfile::Strict).await;
    let a = env.enroll(0).await;
    let b = env.enroll(0).await;
    let id_a = DeviceId(hex::decode(&a.id).unwrap().try_into().unwrap());
    let now = aegis_demo_backend::now_ms();
    let rev = |sk: &SigningKey, id: &DeviceId, at: u64| json!({"issued_at_ms": at, "signature_der_b64": der(sk, &device_revoke_input(id, at))});
    // Partner tokens cannot use the admin revocation.
    assert_eq!(
        env.post(
            &format!("/v1/admin/devices/{}/revoke", a.id),
            Some(&env.partner(0)),
            json!({"reason": "x"})
        )
        .await
        .0,
        401
    );
    // Device B cannot revoke device A: B's token with A's signature, or B's token with A's id.
    assert_eq!(
        env.post("/v1/device/revoke", Some(&b.token), rev(&a.sk, &id_a, now))
            .await
            .0,
        401
    );
    // Device A: wrong key, stale and future timestamps, garbage signature.
    assert_eq!(
        env.post("/v1/device/revoke", Some(&a.token), rev(&b.sk, &id_a, now))
            .await
            .0,
        401
    );
    assert_eq!(
        env.post(
            "/v1/device/revoke",
            Some(&a.token),
            rev(&a.sk, &id_a, now - 301_000)
        )
        .await
        .0,
        401
    );
    assert_eq!(
        env.post(
            "/v1/device/revoke",
            Some(&a.token),
            rev(&a.sk, &id_a, now + 301_000)
        )
        .await
        .0,
        401
    );
    assert_eq!(
        env.post(
            "/v1/device/revoke",
            Some(&a.token),
            json!({"issued_at_ms": now, "signature_der_b64": "!!"})
        )
        .await
        .0,
        401
    );
    // The removed legacy unauthenticated route does not exist.
    assert_eq!(
        env.post(&format!("/v1/devices/{}/revoke", a.id), None, json!({}))
            .await
            .0,
        404
    );
    assert_eq!(
        env.count("SELECT COUNT(*) FROM devices WHERE revoked_at_ms IS NOT NULL")
            .await,
        0
    );
    // Valid device-signed revocation. The token then stops authenticating.
    let (st, v) = env
        .post("/v1/device/revoke", Some(&a.token), rev(&a.sk, &id_a, now))
        .await;
    assert_eq!(st, 200, "{v}");
    assert!(v["revoked_at_ms"].is_i64());
    assert_eq!(
        env.post("/v1/device/revoke", Some(&a.token), rev(&a.sk, &id_a, now))
            .await
            .0,
        401
    );
    assert_eq!(
        env.get("/v1/device/challenges/pending", &a.token).await.0,
        401
    );
    // Admin revocation of an already revoked or unknown device: generic 404.
    assert_eq!(
        env.post(
            &format!("/v1/admin/devices/{}/revoke", a.id),
            Some(&env.admin()),
            json!({"reason": "x"})
        )
        .await
        .0,
        404
    );
    assert_eq!(
        env.post(
            "/v1/admin/devices/000102030405060708090a0b0c0d0e0f/revoke",
            Some(&env.admin()),
            json!({"reason": "x"})
        )
        .await
        .0,
        404
    );
    let (st, v) = env
        .post(
            &format!("/v1/admin/devices/{}/revoke", b.id),
            Some(&env.admin()),
            json!({"reason": "lost"}),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    let (_, v) = env
        .get(&format!("/v1/admin/devices/{}", b.id), &env.admin())
        .await;
    assert_eq!(
        (v["status"].as_str(), v["revocation_reason"].as_str()),
        (Some("revoked"), Some("lost"))
    );
    assert!(env.chain_valid().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rate_limits_and_bounded_failed_auth_audit() {
    let env = boot(AssuranceProfile::Strict).await;
    let d = env.enroll(0).await;
    let body = json!({"intent_type": "step_up", "party": "Synthetic Bank"});
    // Per-device prompt cap: 10 per minute across linked partners.
    let env_link = env
        .post(
            "/v1/admin/links",
            Some(&env.admin()),
            json!({"partner_id_hex": env.partner_id(1), "device_id_hex": d.id}),
        )
        .await;
    assert_eq!(env_link.0, 200);
    let mut ok = 0;
    for i in 0..10 {
        ok += (env.try_challenge(i % 2, &d, body.clone()).await.0 == 200) as u32;
    }
    let (st, v) = env.try_challenge(1, &d, body.clone()).await;
    assert_eq!(
        (ok, st, v),
        (10, 429, json!({"error": {"code": "rate_limited"}}))
    );
    // Per-partner challenge cap: 60 per minute (unlinked requests count too).
    let ghost = Device {
        id: "000102030405060708090a0b0c0d0e0f".into(),
        user: USER.into(),
        token: String::new(),
        sk: SigningKey::random(&mut OsRng),
    };
    let mut statuses = std::collections::BTreeMap::new();
    for _ in 0..55 {
        *statuses
            .entry(env.try_challenge(0, &ghost, body.clone()).await.0)
            .or_insert(0) += 1;
    }
    assert_eq!(env.try_challenge(0, &ghost, body.clone()).await.0, 429);
    assert_eq!(statuses.get(&404), Some(&55));
    // Failed authentication: many attempts, at most 3 audit rows per minute.
    let before = env.count("SELECT COUNT(*) FROM audit_log").await;
    for i in 0..30 {
        let path = [
            "/v1/enrollments",
            "/v1/admin/audit/verify",
            "/v1/device/challenges/pending",
        ][i % 3];
        let m = if i % 3 == 0 { "POST" } else { "GET" };
        assert_eq!(
            env.call(m, path, Some(&format!("bogus-{i}")), Some(json!({})))
                .await
                .0,
            401
        );
    }
    let rows = env.count("SELECT COUNT(*) FROM audit_log").await - before;
    assert_eq!(rows, 3);
    println!("DEMO|rate_limits device_prompts_allowed={ok} partner_cap_hit_at=61 failed_auth_attempts=30 failed_auth_rows={rows}");
}
