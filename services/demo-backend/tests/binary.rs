//! The built `aegis-demo-backend` binary: init-dev file modes, no secrets on stdout or in
//! logs (trace level), loopback-only bind, strict default and the health shape.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::{json, Value};
use std::process::{Command, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_aegis-demo-backend");

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binary_config_bind_and_no_token_logging() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("cfg");
    let out = Command::new(BIN)
        .args(["init-dev", "--dir"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let admin = std::fs::read_to_string(cfg.join("admin-token")).unwrap();
    let partners: Value =
        serde_json::from_slice(&std::fs::read(cfg.join("partners.json")).unwrap()).unwrap();
    let tokens: Vec<String> = partners
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["token"].as_str().unwrap().to_string())
        .chain([admin.clone()])
        .collect();
    assert_eq!(tokens.len(), 3);
    for t in &tokens {
        assert!(!stdout.contains(t.as_str()), "init-dev printed a token");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |f: &str| std::fs::metadata(cfg.join(f)).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            std::fs::metadata(&cfg).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for f in ["signing-key.ed25519", "admin-token", "partners.json"] {
            assert_eq!(mode(f), 0o600, "{f}");
        }
        let public: Value =
            serde_json::from_slice(&std::fs::read(cfg.join("backend-public.json")).unwrap())
                .unwrap();
        assert_eq!(public.as_object().unwrap().len(), 3);
    }
    // init-dev refuses to overwrite the key. pubkey prints the same kid.
    assert!(!Command::new(BIN)
        .args(["init-dev", "--dir"])
        .arg(&cfg)
        .status()
        .unwrap()
        .success());
    let pk = Command::new(BIN)
        .args(["pubkey", "--dir"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&pk.stdout).contains("aegis-dev-"));

    // Non-loopback bind is refused.
    let refused = Command::new(BIN)
        .arg("serve")
        .env("AEGIS_CONFIG_DIR", &cfg)
        .env("AEGIS_BIND_ADDR", "0.0.0.0:0")
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("non-loopback"));
    // Unknown profile is refused.
    let bad = Command::new(BIN)
        .arg("serve")
        .env("AEGIS_CONFIG_DIR", &cfg)
        .env("AEGIS_ASSURANCE_PROFILE", "lenient")
        .env("AEGIS_BIND_ADDR", "127.0.0.1:0")
        .output()
        .unwrap();
    assert!(!bad.status.success());

    // Serve with trace logging, drive enrollment, verification and admin calls.
    let port = free_port();
    let log_path = tmp.path().join("backend.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let mut child = Command::new(BIN)
        .arg("serve")
        .env("AEGIS_CONFIG_DIR", &cfg)
        .env("AEGIS_BIND_ADDR", format!("127.0.0.1:{port}"))
        .env("RUST_LOG", "trace")
        .env_remove("AEGIS_ASSURANCE_PROFILE")
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .spawn()
        .unwrap();
    let base = format!("http://127.0.0.1:{port}");
    let http = reqwest::Client::new();
    let mut up = false;
    for _ in 0..100 {
        if let Ok(r) = http.get(format!("{base}/health")).send().await {
            let v: Value = r.json().await.unwrap();
            assert_eq!(v.as_object().unwrap().len(), 2);
            assert_eq!(v["status"], "ok");
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(up, "backend did not start");
    let user = "00112233445566778899aabbccddeeff";
    let r: Value = http
        .post(format!("{base}/v1/enrollments"))
        .bearer_auth(&tokens[0])
        .json(&json!({"user_id_hex": user}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = r["enrollment_code"].as_str().unwrap().to_string();
    let sk = p256::ecdsa::SigningKey::random(&mut rand_core::OsRng);
    let pk = sk
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    use aegis_crypto_core::ceremony::{enrollment_code_hash, enrollment_pop_input};
    use base64ct::{Base64, Encoding};
    use p256::ecdsa::signature::Signer;
    let uid = aegis_crypto_core::UserId(hex::decode(user).unwrap().try_into().unwrap());
    let pop: p256::ecdsa::Signature = sk.sign(&enrollment_pop_input(
        &enrollment_code_hash(&code),
        &uid,
        &pk,
    ));
    let e: Value = http
        .post(format!("{base}/v1/devices/enroll"))
        .json(&json!({"enrollment_code": code, "user_id_hex": user,
            "public_key_b64": Base64::encode_string(&pk),
            "pop_signature_der_b64": Base64::encode_string(pop.to_der().as_bytes()),
            "claimed": {"os_tier": "software", "attestation_ok": false, "rooted_jailbroken_flag": false,
                        "app_version": "1", "app_build_hash_hex": hex::encode([0u8; 32])}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let device_token = e["device_token"].as_str().unwrap().to_string();
    let device_id = e["device_id_hex"].as_str().unwrap().to_string();
    let ch: Value = http
        .post(format!("{base}/v1/challenges/request"))
        .bearer_auth(&tokens[0])
        .json(&json!({"user_id_hex": user, "device_id_hex": device_id, "intent_type": "step_up", "party": "Synthetic Bank"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ds = aegis_crypto_core::DeviceState {
        os_tier: aegis_crypto_core::OsTier::Software,
        attestation_ok: false,
        rooted_jailbroken_flag: false,
        app_version: "1".into(),
        app_build_hash: [0u8; 32],
        trust_tier_at_enroll: aegis_crypto_core::TrustTier("unverified".into()),
    };
    let digest: [u8; 32] = hex::decode(ch["transcript_digest_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let sig: p256::ecdsa::Signature = sk.sign(&aegis_crypto_core::signing_input(&digest, &ds));
    let a: Value = http
        .post(format!("{base}/v1/device/assertions"))
        .bearer_auth(&device_token)
        .json(&json!({"challenge_id_hex": ch["challenge_id_hex"], "signature_der_b64": Base64::encode_string(sig.to_der().as_bytes()),
            "device_state": {"os_tier": "software", "attestation_ok": false, "rooted_jailbroken_flag": false,
                             "app_version": "1", "app_build_hash_hex": hex::encode([0u8; 32]), "trust_tier_at_enroll": "unverified"}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // Strict is the default profile.
    let p = a["assertion_jws"]
        .as_str()
        .unwrap()
        .split('.')
        .nth(1)
        .unwrap()
        .to_string();
    let payload: Value =
        serde_json::from_slice(&base64ct::Base64UrlUnpadded::decode_vec(&p).unwrap()).unwrap();
    assert_eq!(payload["assurance"]["profile"], "strict");
    assert_eq!(payload["outcome"], "step_up_required");
    for path in ["/v1/admin/audit/verify", "/v1/admin/audit/tail?limit=5"] {
        let st = http
            .get(format!("{base}{path}"))
            .bearer_auth(admin.trim())
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(st.as_u16(), 200);
    }
    // Failed authentication with a guessable token is logged without the token.
    let st = http
        .get(format!("{base}/v1/admin/audit/verify"))
        .bearer_auth("guess-token-123456")
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(st.as_u16(), 401);
    let _ = child.kill();
    let _ = child.wait();
    let logs = std::fs::read_to_string(&log_path).unwrap();
    assert!(logs.len() > 100, "trace log captured");
    let mut secrets = tokens.clone();
    secrets.push(device_token);
    secrets.push(code);
    secrets.push("guess-token-123456".into());
    for s in &secrets {
        assert!(
            !logs.contains(s.trim()),
            "a token or code appears in the trace log"
        );
    }
    println!(
        "DEMO|binary trace_log_bytes={} secrets_checked={} secrets_found=0 default_profile=strict",
        logs.len(),
        secrets.len()
    );
}

/// The database file and its companions are created owner-only.
#[test]
fn database_file_is_created_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("outside.db");
    let cfg = tmp.path().join("cfg");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_aegis-demo-backend"))
        .args(["init-dev", "--dir"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(out.status.success());
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_aegis-demo-backend"))
        .arg("serve")
        .env("AEGIS_CONFIG_DIR", &cfg)
        .env("AEGIS_BIND_ADDR", "127.0.0.1:0")
        .env(
            "AEGIS_DATABASE_URL",
            format!("sqlite://{}?mode=rwc", db.display()),
        )
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !db.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    std::thread::sleep(std::time::Duration::from_millis(500));
    let _ = child.kill();
    let _ = child.wait();
    for p in [
        db.clone(),
        tmp.path().join("outside.db-wal"),
        tmp.path().join("outside.db-shm"),
    ] {
        if p.exists() {
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{} is {:o}", p.display(), mode);
        }
    }
    assert!(db.exists());
}
