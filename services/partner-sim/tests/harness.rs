//! Drives the real `aegis-partner-sim` binary against an in-process backend booted from an
//! `init_dev` configuration directory. Synthetic credentials only.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_crypto_core::ceremony::{enrollment_code_hash, enrollment_pop_input};
use aegis_crypto_core::{Challenge, DeviceState, OsTier, SignedAssertion, TrustTier, UserId};
use aegis_demo_backend::config::{init_dev, LoadedConfig};
use aegis_demo_backend::{AppContext, AppContextConfig, AssuranceProfile};
use base64ct::{Base64, Encoding};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use rand_core::OsRng;
use serde_json::{json, Value};
use std::path::Path;

async fn sim(dir: &Path, base: &str, args: &[&str]) -> (i32, Value) {
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_aegis-partner-sim"))
        .env("AEGIS_CONFIG_DIR", dir)
        .env("AEGIS_BASE_URL", base)
        .env_remove("AEGIS_ISSUER")
        .args(args)
        .output()
        .await
        .unwrap();
    let v = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    (out.status.code().unwrap(), v)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partner_sim_full_flow_with_pinned_verification() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("cfg");
    init_dev(&dir, "aegis-local-dev").unwrap();
    let cfg = LoadedConfig::load(&dir).unwrap();
    let db = format!(
        "sqlite://{}?mode=rwc",
        tmp.path().join("a.db").to_string_lossy()
    );
    let ctx = AppContext::start(AppContextConfig::from_loaded(
        &cfg,
        db,
        "aegis-local-dev".into(),
        AssuranceProfile::PortfolioDemoV1,
    ))
    .await
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = aegis_demo_backend::build_app(ctx);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let user = "00112233445566778899aabbccddeeff";
    let (code, v) = sim(&dir, &base, &["enroll-code", "--user", user]).await;
    assert_eq!(code, 0, "{v}");
    let enrollment_code = v["enrollment_code"].as_str().unwrap().to_string();

    // Device side (what the Android app does), over plain HTTP.
    let sk = SigningKey::random(&mut OsRng);
    let pk = sk
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    let uid = UserId(hex::decode(user).unwrap().try_into().unwrap());
    let pop: Signature = sk.sign(&enrollment_pop_input(
        &enrollment_code_hash(&enrollment_code),
        &uid,
        &pk,
    ));
    let http = reqwest::Client::new();
    let e: Value = http
        .post(format!("{base}/v1/devices/enroll"))
        .json(&json!({
            "enrollment_code": enrollment_code,
            "user_id_hex": user,
            "public_key_b64": Base64::encode_string(&pk),
            "pop_signature_der_b64": Base64::encode_string(pop.to_der().as_bytes()),
            "claimed": {"os_tier": "software", "attestation_ok": true, "rooted_jailbroken_flag": false,
                        "app_version": "0.2.0", "app_build_hash_hex": hex::encode([7u8; 32])},
        }))
        .send().await.unwrap().json().await.unwrap();
    let device = e["device_id_hex"].as_str().unwrap().to_string();
    let token = e["device_token"].as_str().unwrap().to_string();

    let (code, ch) = sim(
        &dir,
        &base,
        &[
            "challenge",
            "--user",
            user,
            "--device",
            &device,
            "--type",
            "payment",
            "--amount",
            "2500",
            "--currency",
            "USD",
            "--party",
            "Synthetic Coffee",
        ],
    )
    .await;
    assert_eq!(code, 0, "{ch}");
    assert_eq!(ch["display"]["body"], "$25.00 at Synthetic Coffee");
    let cid = ch["challenge_id_hex"].as_str().unwrap().to_string();

    // Undecided: await-result times out.
    let (code, v) = sim(
        &dir,
        &base,
        &["await-result", "--challenge", &cid, "--timeout-s", "1"],
    )
    .await;
    assert_eq!(code, 1, "{v}");

    // Device fetches pending, decodes, signs and submits.
    let pending: Value = http
        .get(format!("{base}/v1/device/challenges/pending"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let c = Challenge::decode(
        &Base64::decode_vec(pending[0]["canonical_b64"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    c.intent.check_display().unwrap();
    let ds = DeviceState {
        os_tier: OsTier::Software,
        attestation_ok: true,
        rooted_jailbroken_flag: false,
        app_version: "0.2.0".into(),
        app_build_hash: [7u8; 32],
        trust_tier_at_enroll: TrustTier("unverified".into()),
    };
    let s = SignedAssertion::sign(c.challenge_id, c.transcript_digest(), ds.clone(), None, &sk);
    let r = http.post(format!("{base}/v1/device/assertions")).bearer_auth(&token)
        .json(&json!({"challenge_id_hex": cid, "signature_der_b64": Base64::encode_string(&s.signature),
            "device_state": {"os_tier": "software", "attestation_ok": true, "rooted_jailbroken_flag": false,
                "app_version": "0.2.0", "app_build_hash_hex": hex::encode([7u8; 32]), "trust_tier_at_enroll": "unverified"}}))
        .send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);

    // A strict relying party (the default) refuses a demonstration-profile assertion.
    let (code, v) = sim(&dir, &base, &["await-result", "--challenge", &cid]).await;
    assert_eq!(code, 1, "strict default must reject the demo profile: {v}");
    // With explicit opt-in the harness verifies with the pinned key, kid and issuer.
    let (code, v) = sim(
        &dir,
        &base,
        &[
            "await-result",
            "--challenge",
            &cid,
            "--accept-profiles",
            "strict,portfolio-demo-v1",
        ],
    )
    .await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["verified"], true);
    assert_eq!(v["payload"]["outcome"], "verified");
    assert_eq!(v["payload"]["assurance"]["hardware"], "unverified");
    assert_eq!(v["payload"]["assurance"]["profile"], "portfolio-demo-v1");

    // A tampered pin is refused.
    let pub_path = dir.join("backend-public.json");
    let mut pinned: Value = serde_json::from_slice(&std::fs::read(&pub_path).unwrap()).unwrap();
    let good = pinned.clone();
    pinned["kid"] = json!("aegis-dev-0000000000000000");
    std::fs::write(&pub_path, serde_json::to_vec(&pinned).unwrap()).unwrap();
    assert_eq!(
        sim(
            &dir,
            &base,
            &[
                "await-result",
                "--challenge",
                &cid,
                "--accept-profiles",
                "strict,portfolio-demo-v1"
            ]
        )
        .await
        .0,
        1
    );
    std::fs::write(&pub_path, serde_json::to_vec(&good).unwrap()).unwrap();

    // Partner B cannot see partner A's challenge.
    assert_eq!(
        sim(
            &dir,
            &base,
            &[
                "--partner",
                "partner-b",
                "await-result",
                "--challenge",
                &cid
            ]
        )
        .await
        .0,
        1
    );

    // Own-link suspension, then challenges are refused.
    let (code, v) = sim(&dir, &base, &["suspend-link", "--device", &device]).await;
    assert_eq!((code, v["status"].as_str()), (0, Some("suspended")));
    let (code, _) = sim(
        &dir,
        &base,
        &[
            "challenge",
            "--user",
            user,
            "--device",
            &device,
            "--type",
            "step_up",
            "--party",
            "Synthetic Bank",
        ],
    )
    .await;
    assert_eq!(code, 1);
}
