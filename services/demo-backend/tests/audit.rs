//! Atomic audit under fault injection, append-only triggers, chain v2 tamper detection
//! (live endpoint and the `audit-verify` subcommand) and signed checkpoints.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use aegis_crypto_core::audit::{
    verify_against_checkpoint, verify_checkpoint_signature, SignedCheckpoint,
};
use aegis_crypto_core::ceremony::device_revoke_input;
use aegis_crypto_core::DeviceId;
use aegis_demo_backend::AssuranceProfile;
use common::*;
use p256::ecdsa::SigningKey;
use rand_core::OsRng;
use serde_json::{json, Value};
use std::path::Path;

const STATE_SQL: &str = "SELECT
    (SELECT COUNT(*) FROM enrollment_codes) * 1000000000
  + (SELECT COUNT(*) FROM enrollment_codes WHERE used_at_ms IS NOT NULL) * 10000000
  + (SELECT COUNT(*) FROM devices) * 1000000
  + (SELECT COUNT(*) FROM devices WHERE revoked_at_ms IS NOT NULL) * 100000
  + (SELECT COUNT(*) FROM partner_links WHERE status = 'active') * 10000
  + (SELECT COUNT(*) FROM challenges) * 1000
  + (SELECT COUNT(*) FROM challenges WHERE consumed_at_ms IS NOT NULL) * 100
  + (SELECT COUNT(*) FROM challenges WHERE assertion_jws IS NOT NULL) * 10
  + (SELECT COUNT(*) FROM audit_log)";

async fn inject(env: &Env, event_type: &str) {
    let mut db = env.db().await;
    sqlx::raw_sql(&format!(
        "CREATE TRIGGER fault_inject BEFORE INSERT ON audit_log WHEN NEW.event_type = '{event_type}'
         BEGIN SELECT RAISE(ABORT, 'injected fault'); END;"
    ))
    .execute(&mut db)
    .await
    .unwrap();
}

async fn clear(env: &Env) {
    let mut db = env.db().await;
    sqlx::raw_sql("DROP TRIGGER fault_inject")
        .execute(&mut db)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn atomic_audit_under_fault_injection() {
    let env = boot(AssuranceProfile::PortfolioDemoV1).await;
    let d = env.enroll(0).await;
    let spare = env.enroll(0).await;
    let mut checked = 0;

    // Each case: event type to fail, then the operation. The response must be a generic
    // 500 and the whole state, including the audit log, must be unchanged.
    let code = env.code(0, USER).await;
    let sk = SigningKey::random(&mut OsRng);
    let ch = env.challenge(0, &d).await;
    let ds = honest_state();
    let sig = sign_challenge(&d.sk, &ch, &ds);
    let bad_sig = sign_challenge(&sk, &ch, &ds);
    let id = DeviceId(hex::decode(&spare.id).unwrap().try_into().unwrap());

    let cases: Vec<(&str, &str)> = vec![
        ("enrollment_code_issued", "issue_code"),
        ("device_enrolled", "enroll"),
        ("enrollment_rejected", "enroll_bad"),
        ("challenge_issued", "challenge"),
        ("assertion_verified", "verify"),
        ("assertion_denied", "verify_bad"),
        ("device_revoked", "admin_revoke"),
        ("device_revoked", "device_revoke"),
        ("link_suspended", "suspend"),
        ("link_provisioned", "provision"),
        ("audit_checkpoint", "checkpoint"),
    ];
    for (event, op) in cases {
        let before = env.count(STATE_SQL).await;
        inject(&env, event).await;
        let (st, v) = match op {
            "issue_code" => {
                env.post(
                    "/v1/enrollments",
                    Some(&env.partner(0)),
                    json!({"user_id_hex": USER}),
                )
                .await
            }
            "enroll" => {
                env.post(
                    "/v1/devices/enroll",
                    None,
                    Env::enroll_body(&code, USER, &sk, &HONEST),
                )
                .await
            }
            "enroll_bad" => {
                env.post(
                    "/v1/devices/enroll",
                    None,
                    Env::enroll_body(&code, USER2, &sk, &HONEST),
                )
                .await
            }
            "challenge" => {
                env.try_challenge(
                    0,
                    &d,
                    json!({"intent_type": "step_up", "party": "Synthetic Bank"}),
                )
                .await
            }
            "verify" => env.submit(&d, &ch, &ds, &sig).await,
            "verify_bad" => env.submit(&d, &ch, &ds, &bad_sig).await,
            "admin_revoke" => {
                env.post(
                    &format!("/v1/admin/devices/{}/revoke", spare.id),
                    Some(&env.admin()),
                    json!({"reason": "fault"}),
                )
                .await
            }
            "device_revoke" => {
                let at = aegis_demo_backend::now_ms();
                env.post("/v1/device/revoke", Some(&spare.token), json!({"issued_at_ms": at, "signature_der_b64": der(&spare.sk, &device_revoke_input(&id, at))})).await
            }
            "suspend" => {
                env.post(
                    &format!("/v1/links/{}/suspend", d.id),
                    Some(&env.partner(0)),
                    json!({}),
                )
                .await
            }
            "provision" => {
                env.post(
                    "/v1/admin/links",
                    Some(&env.admin()),
                    json!({"partner_id_hex": env.partner_id(1), "device_id_hex": d.id}),
                )
                .await
            }
            "checkpoint" => env.get("/v1/admin/audit/checkpoint", &env.admin()).await,
            _ => unreachable!(),
        };
        clear(&env).await;
        assert_eq!(
            (st, v.clone()),
            (500, json!({"error": {"code": "internal"}})),
            "{op}"
        );
        assert_eq!(
            env.count(STATE_SQL).await,
            before,
            "partial state after {op}"
        );
        checked += 1;
    }
    // Failed-authentication audit failing still answers 401 and writes nothing.
    let before = env.count(STATE_SQL).await;
    inject(&env, "partner_auth_failed").await;
    assert_eq!(
        env.post(
            "/v1/enrollments",
            Some("wrong-token"),
            json!({"user_id_hex": USER})
        )
        .await
        .0,
        401
    );
    clear(&env).await;
    assert_eq!(env.count(STATE_SQL).await, before);
    checked += 1;

    // Without the fault every operation still succeeds on the untouched state.
    assert_eq!(
        env.post(
            "/v1/devices/enroll",
            None,
            Env::enroll_body(&code, USER, &sk, &HONEST)
        )
        .await
        .0,
        200
    );
    let (_, v) = env.submit(&d, &ch, &ds, &sig).await;
    assert_eq!(
        env.payload(v["assertion_jws"].as_str().unwrap())["outcome"],
        "verified"
    );
    assert!(env.chain_valid().await);
    println!("DEMO|fault_injection event_types_failed={checked} partial_states=0 chain_valid=true");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_rows_are_append_only() {
    let env = boot(AssuranceProfile::Strict).await;
    env.code(0, USER).await;
    let mut db = env.db().await;
    for sql in [
        "UPDATE audit_log SET event_type = 'x'",
        "DELETE FROM audit_log",
    ] {
        let e = sqlx::query(sql)
            .execute(&mut db)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("append-only"), "{e}");
    }
}

fn verify_cli(db: &Path, extra: &[&str]) -> (i32, Value) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_aegis-demo-backend"))
        .arg("audit-verify")
        .arg("--db")
        .arg(db)
        .args(extra)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        serde_json::from_slice(&out.stdout).unwrap_or(Value::Null),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chain_v2_tamper_detection_and_checkpoints() {
    let env = boot(AssuranceProfile::PortfolioDemoV1).await;
    let d = env.enroll(0).await;
    for _ in 0..3 {
        let ch = env.challenge(0, &d).await;
        env.approve(&d, &ch).await;
    }
    // Signed checkpoint, retained outside the database.
    let (st, cpv) = env.get("/v1/admin/audit/checkpoint", &env.admin()).await;
    assert_eq!(st, 200, "{cpv}");
    let cp: SignedCheckpoint = serde_json::from_value(cpv.clone()).unwrap();
    let head = verify_checkpoint_signature(&cp, &env.vk, &env.kid).unwrap();
    let (_, entry) = env
        .get(
            &format!("/v1/admin/audit/entry/{}", cp.index - 1),
            &env.admin(),
        )
        .await;
    assert_eq!(entry["chain_head_hex"], hex::encode(head));
    assert_eq!(
        env.get(&format!("/v1/admin/audit/entry/{}", 10_000), &env.admin())
            .await
            .0,
        404
    );
    let recs = env.records().await;
    assert!(verify_against_checkpoint(&recs, &cp, &env.vk, &env.kid).valid);
    assert_eq!(recs.last().unwrap().event_type, "audit_checkpoint");
    assert!(verify_checkpoint_signature(&cp, &env.vk, "aegis-dev-0000000000000000").is_err());
    let (_, tail) = env.get("/v1/admin/audit/tail?limit=3", &env.admin()).await;
    assert_eq!(tail["records"].as_array().unwrap().len(), 3);
    assert_eq!(
        tail["current_chain_head_hex"],
        tail["records"][0]["chain_head_hex"]
    );
    // More entries after the checkpoint.
    let ch = env.challenge(0, &d).await;
    env.approve(&d, &ch).await;
    let n = env.records().await.len() as i64;

    let dir = env.tmp.path();
    let cp_file = dir.join("checkpoint.json");
    std::fs::write(&cp_file, serde_json::to_vec(&cpv).unwrap()).unwrap();
    let cfg = env.cfg_dir.to_str().unwrap().to_string();
    let with_cp = [
        "--checkpoint",
        cp_file.to_str().unwrap(),
        "--config-dir",
        cfg.as_str(),
    ];
    let mut db = env.db().await;
    let snapshot = |name: &str| dir.join(name);
    let mut copies = Vec::new();
    let tampers: [(&str, &str, &str); 9] = [
        ("intact", "", ""),
        ("event_bytes", "UPDATE audit_log SET event_bytes = event_bytes || X'20' WHERE idx = 2", "event_hash_mismatch"),
        ("event_type", "UPDATE audit_log SET event_type = 'link_suspended' WHERE idx = 2", "event_hash_mismatch"),
        ("recorded_at_ms", "UPDATE audit_log SET recorded_at_ms = recorded_at_ms + 1 WHERE idx = 2", "event_hash_mismatch"),
        ("idx", "UPDATE audit_log SET idx = 1000 WHERE idx = 2", "index_gap_or_reorder"),
        ("deletion", "DELETE FROM audit_log WHERE idx = 2", "index_gap_or_reorder"),
        ("reorder", "UPDATE audit_log SET idx = -1 WHERE idx = 2; UPDATE audit_log SET idx = 2 WHERE idx = 3; UPDATE audit_log SET idx = 3 WHERE idx = -1", "event_hash_mismatch"),
        ("truncate_after_cp", "", ""),
        ("truncate_before_cp", "", ""),
    ];
    for (name, _, _) in tampers.iter() {
        let p = snapshot(&format!("{name}.db"));
        sqlx::query(&format!("VACUUM INTO '{}'", p.to_str().unwrap()))
            .execute(&mut db)
            .await
            .unwrap();
        copies.push(p);
    }
    let cut_after = cp.index as i64 + 1;
    let cut_before = cp.index as i64 - 3;
    let mut detected = 0;
    for ((name, sql, problem), path) in tampers.iter().zip(&copies) {
        let mut c =
            sqlx::SqliteConnection::connect(&format!("sqlite://{}", path.to_str().unwrap()))
                .await
                .unwrap();
        let mut script =
            String::from("DROP TRIGGER audit_log_no_update; DROP TRIGGER audit_log_no_delete;");
        script.push_str(sql);
        match *name {
            "truncate_after_cp" => {
                script.push_str(&format!("DELETE FROM audit_log WHERE idx >= {cut_after}"))
            }
            "truncate_before_cp" => {
                script.push_str(&format!("DELETE FROM audit_log WHERE idx >= {cut_before}"))
            }
            _ => {}
        }
        sqlx::raw_sql(&script).execute(&mut c).await.unwrap();
        drop(c);
        let (rc, plain) = verify_cli(path, &[]);
        let (rc_cp, full) = verify_cli(path, &with_cp);
        match *name {
            "intact" => {
                assert_eq!((rc, rc_cp), (0, 0), "{full}");
                assert_eq!(plain["chain"]["entries"], n);
            }
            "truncate_after_cp" => {
                // Truncation after the latest checkpoint is not detectable (documented).
                assert_eq!((rc, rc_cp), (0, 0), "{full}");
                assert_eq!(plain["chain"]["entries"], cut_after);
            }
            "truncate_before_cp" => {
                assert_eq!(rc, 0, "without a checkpoint truncation is not detected");
                assert_eq!(rc_cp, 1);
                assert_eq!(
                    full["checkpoint"]["problem"],
                    "log_truncated_before_checkpoint"
                );
                detected += 1;
            }
            _ => {
                assert_eq!(rc, 1, "{name}: {plain}");
                assert_eq!(plain["chain"]["problem"], *problem, "{name}");
                assert_eq!(rc_cp, 1, "{name}");
                assert_eq!(full["valid"], false);
                detected += 1;
            }
        }
    }
    // Pin errors: wrong kid via --pubkey-hex.
    let pk = hex::encode(env.vk.to_bytes());
    let (rc, v) = verify_cli(
        &copies[0],
        &[
            "--checkpoint",
            cp_file.to_str().unwrap(),
            "--pubkey-hex",
            &pk,
            "--kid",
            "aegis-dev-0000000000000000",
        ],
    );
    assert_eq!(
        (rc, v["checkpoint"]["problem"].as_str()),
        (1, Some("checkpoint_kid_mismatch"))
    );
    assert_eq!(verify_cli(&dir.join("missing.db"), &[]).0, 2);

    // Live database: the admin verify endpoint reports an insider modification.
    assert!(env.chain_valid().await);
    sqlx::raw_sql(
        "DROP TRIGGER audit_log_no_update; UPDATE audit_log SET recorded_at_ms = 0 WHERE idx = 1;",
    )
    .execute(&mut db)
    .await
    .unwrap();
    let (_, v) = env.get("/v1/admin/audit/verify", &env.admin()).await;
    assert_eq!(
        (
            v["valid"].as_bool(),
            v["first_invalid_index"].as_u64(),
            v["problem"].as_str()
        ),
        (Some(false), Some(1), Some("event_hash_mismatch"))
    );
    println!("DEMO|chain_v2_tamper cases={} detected={detected} truncation_after_checkpoint_detected=false", tampers.len() - 1);
}

use sqlx::Connection;
