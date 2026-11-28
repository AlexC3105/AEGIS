//! Concurrent replay (20 rounds of 16 parallel submissions) and revocation versus
//! verification races (40 rounds each, admin and device-signed). The commit order, read
//! back from the audit log, must agree with every response.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use aegis_crypto_core::ceremony::device_revoke_input;
use aegis_crypto_core::DeviceId;
use aegis_demo_backend::AssuranceProfile;
use common::*;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_replay_20x16() {
    let env = Arc::new(boot(AssuranceProfile::PortfolioDemoV1).await);
    let (rounds, parallel) = (20, 16);
    let (mut first, mut replays, mut five_xx, mut other) = (0, 0, 0, 0);
    let mut devices = Vec::new();
    for _ in 0..4 {
        devices.push(Arc::new(env.enroll(0).await));
    }
    for round in 0..rounds {
        let d = devices[round % 4].clone();
        let ch = env.challenge(0, &d).await;
        let ds = honest_state();
        let sig = sign_challenge(&d.sk, &ch, &ds);
        let mut tasks = Vec::new();
        for _ in 0..parallel {
            let (env, d, ch, ds, sig) =
                (env.clone(), d.clone(), ch.clone(), ds.clone(), sig.clone());
            tasks.push(tokio::spawn(
                async move { env.submit(&d, &ch, &ds, &sig).await },
            ));
        }
        let mut decided = 0;
        for t in tasks {
            let (st, v) = t.await.unwrap();
            if st >= 500 {
                five_xx += 1;
                continue;
            }
            assert_eq!(st, 200, "{v}");
            let p = env.payload(v["assertion_jws"].as_str().unwrap());
            match p["outcome_reason"].as_str().unwrap() {
                "ok_demo_profile_software_key" => decided += 1,
                "challenge_replay" => replays += 1,
                _ => other += 1,
            }
        }
        assert_eq!(decided, 1, "round {round}");
        first += decided;
    }
    assert_eq!(
        (first, replays, five_xx, other),
        (rounds, rounds * (parallel - 1), 0, 0)
    );
    assert_eq!(
        env.count("SELECT COUNT(*) FROM audit_log WHERE event_type = 'assertion_verified'")
            .await,
        rounds as i64
    );
    assert!(env.chain_valid().await);
    println!(
        "DEMO|concurrent_replay rounds={rounds} parallel={parallel} decisions={first} replays_denied={replays} http_5xx={five_xx} chain_valid=true"
    );
}

fn audit_idx(
    records: &[aegis_crypto_core::audit::AuditRecord],
    ty: &str,
    key: &str,
    val: &str,
) -> Option<i64> {
    records.iter().find_map(|r| {
        let v: Value = serde_json::from_slice(&r.event_bytes).ok()?;
        (r.event_type == ty && v[key] == val).then_some(r.idx)
    })
}

async fn race(mode: &str) {
    let env = Arc::new(boot(AssuranceProfile::PortfolioDemoV1).await);
    let rounds = 40;
    let (mut verify_first, mut revoke_first, mut token_refused, mut five_xx) = (0, 0, 0, 0);
    for round in 0..rounds {
        // Rounds alternate partners so the per-partner code budget is not the limit.
        let partner = round % 2;
        let d = Arc::new(env.enroll_with(partner, USER, &HONEST).await);
        let ch = env.challenge(partner, &d).await;
        let ds = honest_state();
        let sig = sign_challenge(&d.sk, &ch, &ds);
        // Jitter sweep: alternately delay one side by 0 to 3.9 ms so that both commit orders
        // occur. The assertions below hold for whichever order SQLite serialized.
        let jitter = Duration::from_micros(((round / 2) % 14) as u64 * 300);
        let (v_delay, r_delay) = if round % 2 == 0 {
            (jitter, Duration::ZERO)
        } else {
            (Duration::ZERO, jitter)
        };
        let v_task = {
            let (env, d, ch) = (env.clone(), d.clone(), ch.clone());
            tokio::spawn(async move {
                tokio::time::sleep(v_delay).await;
                env.submit(&d, &ch, &ds, &sig).await
            })
        };
        let r_task = {
            let (env, d) = (env.clone(), d.clone());
            let mode = mode.to_string();
            tokio::spawn(async move {
                tokio::time::sleep(r_delay).await;
                if mode == "admin" {
                    env.post(
                        &format!("/v1/admin/devices/{}/revoke", d.id),
                        Some(&env.admin()),
                        json!({"reason": "race"}),
                    )
                    .await
                } else {
                    let at = aegis_demo_backend::now_ms();
                    let id = DeviceId(hex::decode(&d.id).unwrap().try_into().unwrap());
                    let sig = der(&d.sk, &device_revoke_input(&id, at));
                    env.post(
                        "/v1/device/revoke",
                        Some(&d.token),
                        json!({"issued_at_ms": at, "signature_der_b64": sig}),
                    )
                    .await
                }
            })
        };
        let (vs, vv) = v_task.await.unwrap();
        let (rs, rv) = r_task.await.unwrap();
        five_xx += [vs, rs].iter().filter(|s| **s >= 500).count();
        assert_eq!(rs, 200, "revoke {rv}");
        let records = env.records().await;
        let rev_idx = audit_idx(&records, "device_revoked", "device_id", &d.id).unwrap();
        if vs == 401 {
            // Revocation committed before the device token was checked, so the token no
            // longer authenticates and the submission never reached a decision.
            assert_eq!(vv, json!({"error": {"code": "unauthorized"}}));
            assert!(audit_idx(
                &records,
                "assertion_verified",
                "challenge_id",
                ch["challenge_id_hex"].as_str().unwrap()
            )
            .is_none());
            token_refused += 1;
            continue;
        }
        assert_eq!(vs, 200, "{vv}");
        let p = env.payload(vv["assertion_jws"].as_str().unwrap());
        let reason = p["outcome_reason"].as_str().unwrap();
        let cid = ch["challenge_id_hex"].as_str().unwrap();
        let ty = if reason == "device_revoked" {
            "assertion_denied"
        } else {
            "assertion_verified"
        };
        let dec_idx = audit_idx(&records, ty, "challenge_id", cid).unwrap();
        if dec_idx < rev_idx {
            assert_eq!(reason, "ok_demo_profile_software_key", "round {round}");
            verify_first += 1;
        } else {
            assert_eq!(reason, "device_revoked", "round {round}");
            revoke_first += 1;
        }
        // After the revocation commits, no new challenge can be issued.
        assert_eq!(
            env.try_challenge(
                partner,
                &d,
                json!({"intent_type": "step_up", "party": "Synthetic Bank"})
            )
            .await
            .0,
            404
        );
    }
    assert_eq!(five_xx, 0);
    assert_eq!(verify_first + revoke_first + token_refused, rounds);
    assert!(
        verify_first > 0 && revoke_first + token_refused > 0,
        "both commit orders occurred"
    );
    assert!(env.chain_valid().await);
    println!(
        "DEMO|revoke_vs_verify mode={mode} rounds={rounds} verify_committed_first={verify_first} revoke_first_denied_device_revoked={revoke_first} revoke_first_token_refused={token_refused} inconsistent=0 http_5xx={five_xx} chain_valid=true"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn revoke_vs_verify_admin_40_rounds() {
    race("admin").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn revoke_vs_verify_device_signed_40_rounds() {
    race("device").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_mixed_writes_keep_one_chain() {
    let env = Arc::new(boot(AssuranceProfile::Strict).await);
    let mut tasks = Vec::new();
    for i in 0..48 {
        let env = env.clone();
        tasks.push(tokio::spawn(async move {
            match i % 3 {
                0 => {
                    env.post(
                        "/v1/enrollments",
                        Some(&env.partner(i % 2)),
                        json!({"user_id_hex": USER}),
                    )
                    .await
                    .0
                }
                1 => env.get("/v1/admin/audit/checkpoint", &env.admin()).await.0,
                _ => {
                    env.get("/v1/admin/audit/tail?limit=5", &env.admin())
                        .await
                        .0
                }
            }
        }));
    }
    let mut ok = 0;
    for t in tasks {
        assert_eq!(t.await.unwrap(), 200);
        ok += 1;
    }
    let recs = env.records().await;
    assert_eq!(recs.len(), 32);
    assert!(env.chain_valid().await);
    println!(
        "DEMO|concurrent_mixed requests={ok} audit_rows={} chain_valid=true",
        recs.len()
    );
}
