//! Drives the real `aegis-device-sim` binary against the backend application booted in
//! process from an `init_dev` configuration directory (the pattern of the partner-sim
//! harness). Synthetic credentials only, all in temporary directories.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_demo_backend::config::{init_dev, LoadedConfig};
use aegis_demo_backend::{AppContext, AppContextConfig, AssuranceProfile};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;

const LABEL: &str =
    "SIMULATED DEVICE: software key, not hardware-backed, no biometric or OS user verification";
const USER: &str = "00112233445566778899aabbccddeeff";
const BOTH: &str = "strict,portfolio-demo-v1";

struct Server {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    cfg: PathBuf,
    base: String,
    partners: Vec<Value>,
    http: reqwest::Client,
}

async fn boot(profile: AssuranceProfile) -> Server {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let cfg = root.join("cfg");
    init_dev(&cfg, "aegis-local-dev").unwrap();
    let loaded = LoadedConfig::load(&cfg).unwrap();
    let db = format!("sqlite://{}?mode=rwc", root.join("a.db").to_string_lossy());
    let ctx = AppContext::start(AppContextConfig::from_loaded(
        &loaded,
        db,
        "aegis-local-dev".into(),
        profile,
    ))
    .await
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = aegis_demo_backend::build_app(ctx);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let partners: Vec<Value> =
        serde_json::from_slice(&std::fs::read(cfg.join("partners.json")).unwrap()).unwrap();
    Server {
        _tmp: tmp,
        root,
        cfg,
        base,
        partners,
        http: reqwest::Client::new(),
    }
}

impl Server {
    fn token(&self, partner: usize) -> String {
        self.partners[partner]["token"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn state(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    async fn enroll_code(&self, partner: usize) -> String {
        let v: Value = self
            .http
            .post(format!("{}/v1/enrollments", self.base))
            .bearer_auth(self.token(partner))
            .json(&json!({"user_id_hex": USER}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        v["enrollment_code"].as_str().unwrap().to_string()
    }

    async fn challenge(&self, partner: usize, device: &str) -> (u16, Value) {
        let r = self
            .http
            .post(format!("{}/v1/challenges/request", self.base))
            .bearer_auth(self.token(partner))
            .json(
                &json!({"user_id_hex": USER, "device_id_hex": device, "intent_type": "payment",
                          "amount": {"currency": "USD", "value_minor_units": 2500},
                          "party": "Synthetic Coffee"}),
            )
            .send()
            .await
            .unwrap();
        let s = r.status().as_u16();
        (s, r.json().await.unwrap_or(Value::Null))
    }

    async fn cid(&self, partner: usize, device: &str) -> String {
        let (s, v) = self.challenge(partner, device).await;
        assert_eq!(s, 200, "{v}");
        v["challenge_id_hex"].as_str().unwrap().to_string()
    }

    async fn assertion(&self, partner: usize, cid: &str) -> (u16, Value) {
        let r = self
            .http
            .get(format!("{}/v1/challenges/{cid}/assertion", self.base))
            .bearer_auth(self.token(partner))
            .send()
            .await
            .unwrap();
        let s = r.status().as_u16();
        (s, r.json().await.unwrap_or(Value::Null))
    }

    async fn raw(&self, state: &Path, args: &[&str]) -> (i32, String) {
        let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_aegis-device-sim"))
            .env("AEGIS_CONFIG_DIR", &self.cfg)
            .env("AEGIS_BASE_URL", &self.base)
            .env_remove("AEGIS_ISSUER")
            .env_remove("AEGIS_DEVICE_STATE_DIR")
            .arg("--state-dir")
            .arg(state)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .await
            .unwrap();
        (
            out.status.code().unwrap(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    async fn dev(&self, state: &Path, args: &[&str]) -> (i32, Value) {
        let mut a = vec!["--json"];
        a.extend_from_slice(args);
        let (code, out) = self.raw(state, &a).await;
        let v: Value = serde_json::from_str(out.trim()).unwrap_or(Value::Null);
        assert_eq!(v["label"], LABEL, "every output carries the label: {out}");
        (code, v)
    }

    /// Enroll a fresh simulated device with partner `partner`. Returns its device id.
    async fn enroll(&self, state: &Path, partner: usize) -> String {
        let code = self.enroll_code(partner).await;
        let (c, v) = self
            .dev(state, &["enroll", "--code", &code, "--user", USER])
            .await;
        assert_eq!(c, 0, "{v}");
        v["device_id_hex"].as_str().unwrap().to_string()
    }

    async fn pending_ids(&self, state: &Path) -> Vec<String> {
        let (c, v) = self.dev(state, &["pending"]).await;
        assert_eq!(c, 0, "{v}");
        v["challenges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["challenge_id_hex"].as_str().unwrap().to_string())
            .collect()
    }
}

#[cfg(unix)]
fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enroll_with_proof_of_possession_and_private_state() {
    let s = boot(AssuranceProfile::Strict).await;
    let st = s.state("device");
    let code = s.enroll_code(0).await;
    let (c, v) = s
        .dev(&st, &["enroll", "--code", &code, "--user", USER])
        .await;
    assert_eq!(c, 0, "{v}");
    assert_eq!(v["hardware_assurance"], "unverified");
    assert_eq!(v["claims_sent"]["os_tier"], "software");
    assert_eq!(v["claims_sent"]["attestation_ok"], false);
    assert_eq!(v["claims_sent"]["rooted_jailbroken_flag"], false);

    #[cfg(unix)]
    {
        assert_eq!(mode(&st), 0o700);
        assert_eq!(mode(&st.join("device-key.p256")), 0o600);
        assert_eq!(mode(&st.join("enrollment.json")), 0o600);
    }
    // The device token is stored but never printed.
    let stored: Value =
        serde_json::from_slice(&std::fs::read(st.join("enrollment.json")).unwrap()).unwrap();
    let token = stored["device_token"].as_str().unwrap();
    assert!(!v.to_string().contains(token));
    let (_, status_text) = s.raw(&st, &["status"]).await;
    assert!(status_text.starts_with(LABEL));
    assert!(!status_text.contains(token));
    assert!(status_text.contains("device token accepted"));

    // A second enrollment in the same state directory is refused, and the code is single use.
    let (c, _) = s
        .dev(&st, &["enroll", "--code", &code, "--user", USER])
        .await;
    assert_eq!(c, 1);
    let (c, v) = s
        .dev(
            &s.state("device-2"),
            &["enroll", "--code", &code, "--user", USER],
        )
        .await;
    assert_eq!(c, 1, "a burned enrollment code must be refused: {v}");

    // A state directory readable by others is refused.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let open = s.state("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (c, v) = s.dev(&open, &["status"]).await;
        assert_eq!(c, 1);
        assert!(v["error"].as_str().unwrap().contains("0700"), "{v}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approve_needs_confirmation_and_cancel_sends_nothing() {
    let s = boot(AssuranceProfile::Strict).await;
    let st = s.state("device");
    let device = s.enroll(&st, 0).await;
    let cid = s.cid(0, &device).await;

    let (c, v) = s.dev(&st, &["show", "--challenge", &cid]).await;
    assert_eq!(c, 0, "{v}");
    assert_eq!(v["intent"]["display_check"], "pass");
    assert_eq!(v["intent"]["display"]["body"], "$25.00 at Synthetic Coffee");
    assert_eq!(v["intent"]["party"], "Synthetic Coffee");

    // No terminal and no --yes: refused, nothing submitted.
    let (c, v) = s.dev(&st, &["approve", "--challenge", &cid]).await;
    assert_eq!(c, 3, "{v}");
    assert_eq!(v["status"], "refused");
    assert_eq!(v["submitted"], false);
    assert!(s.pending_ids(&st).await.contains(&cid));
    assert_eq!(s.assertion(0, &cid).await.0, 409);
    assert!(!st.join("submissions").join(format!("{cid}.json")).exists());

    // Cancel: nothing submitted, the challenge stays pending and unconsumed.
    let (c, v) = s.dev(&st, &["cancel", "--challenge", &cid]).await;
    assert_eq!(c, 0, "{v}");
    assert_eq!(v["submitted"], false);
    assert!(s.pending_ids(&st).await.contains(&cid));
    assert_eq!(s.assertion(0, &cid).await.0, 409);

    // Explicit --yes under the strict backend: best outcome is step-up, verified strictly.
    let (c, v) = s.dev(&st, &["approve", "--challenge", &cid, "--yes"]).await;
    assert_eq!(c, 0, "{v}");
    let l = &v["labels"];
    assert_eq!(l["signature_verification"], "pass");
    assert_eq!(l["contextual_verification"], "pass");
    assert_eq!(l["intent_verification"], "pass");
    assert_eq!(l["hardware_assurance"], "unverified");
    assert_eq!(l["user_verification_assurance"], "os_gated_unverified");
    assert_eq!(l["policy_outcome"], "step_up_required");
    assert_eq!(
        l["outcome_reason"],
        "enrollment_key_not_reported_in_secure_hardware"
    );
    assert_eq!(l["demonstration_profile"], "strict");
    assert_eq!(l["demo_banner"], false);
    assert_eq!(s.assertion(0, &cid).await.0, 200);
    assert!(!s.pending_ids(&st).await.contains(&cid));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strict_default_rejects_demo_assertion_and_explicit_acceptance_passes() {
    let s = boot(AssuranceProfile::PortfolioDemoV1).await;
    let st = s.state("device");
    let device = s.enroll(&st, 0).await;

    let c1 = s.cid(0, &device).await;
    let (c, v) = s.dev(&st, &["approve", "--challenge", &c1, "--yes"]).await;
    assert_eq!(c, 4, "strict default must not trust a demo assertion: {v}");
    let l = &v["labels"];
    assert_eq!(l["signature_verification"], "pass");
    assert_eq!(
        l["contextual_verification"],
        "fail: assertion rejected: assurance profile not accepted"
    );
    assert_eq!(l["contextual_ok"], false);

    // Same stored assertion, re-verified offline with explicit demo acceptance.
    let (c, v) = s
        .dev(
            &st,
            &["verify", "--challenge", &c1, "--accept-profiles", BOTH],
        )
        .await;
    assert_eq!(c, 0, "{v}");
    assert_eq!(v["labels"]["contextual_verification"], "pass");

    let c2 = s.cid(0, &device).await;
    let (c, v) = s
        .dev(
            &st,
            &[
                "approve",
                "--challenge",
                &c2,
                "--yes",
                "--accept-profiles",
                BOTH,
            ],
        )
        .await;
    assert_eq!(c, 0, "{v}");
    let l = &v["labels"];
    assert_eq!(l["policy_outcome"], "verified");
    assert_eq!(l["outcome_reason"], "ok_demo_profile_software_key");
    assert_eq!(l["hardware_assurance"], "unverified");
    assert_eq!(l["demonstration_profile"], "portfolio-demo-v1");
    assert_eq!(l["demo_banner"], true);
    assert_eq!(
        l["payload"]["self_reported_device_state"]["os_tier"],
        "software"
    );
    assert_eq!(
        l["payload"]["self_reported_device_state"]["secure_hardware_key"],
        false
    );

    // Human output shows the banner and the labels.
    let c3 = s.cid(0, &device).await;
    let (c, text) = s
        .raw(
            &st,
            &[
                "approve",
                "--challenge",
                &c3,
                "--yes",
                "--accept-profiles",
                BOTH,
            ],
        )
        .await;
    assert_eq!(c, 0, "{text}");
    assert!(text.starts_with(LABEL));
    for want in [
        "DEMONSTRATION PROFILE portfolio-demo-v1: demonstration only, hardware not verified",
        "Signature verification:       pass",
        "Contextual verification:      pass",
        "Intent verification:          pass",
        "Hardware assurance:           unverified",
        "User-verification assurance:  os_gated_unverified",
        "Policy outcome:               verified (ok_demo_profile_software_key)",
    ] {
        assert!(text.contains(want), "missing {want:?} in\n{text}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fixtures_only_lower_the_outcome_and_replay_is_denied() {
    let s = boot(AssuranceProfile::PortfolioDemoV1).await;
    let st = s.state("device");
    let device = s.enroll(&st, 0).await;

    for (fixture, reason) in [
        ("rooted-claim", "rooted_jailbroken_flag_set"),
        ("wrong-key", "signature_invalid"),
    ] {
        let cid = s.cid(0, &device).await;
        let (c, v) = s
            .dev(
                &st,
                &[
                    "approve",
                    "--challenge",
                    &cid,
                    "--yes",
                    "--fixture",
                    fixture,
                    "--accept-profiles",
                    BOTH,
                ],
            )
            .await;
        assert_eq!(c, 0, "{v}");
        assert_eq!(v["fixture"], fixture);
        assert_eq!(v["labels"]["signature_verification"], "pass");
        assert_eq!(v["labels"]["contextual_verification"], "pass");
        assert_eq!(v["labels"]["policy_outcome"], "denied", "{v}");
        assert_eq!(v["labels"]["outcome_reason"], reason);
    }
    let (c, v) = s
        .dev(
            &st,
            &["approve", "--challenge", "00", "--fixture", "verified"],
        )
        .await;
    assert_eq!(c, 1, "{v}");

    // Replay of a consumed challenge: a signed denial, the stored decision is untouched.
    let cid = s.cid(0, &device).await;
    let (c, v) = s
        .dev(
            &st,
            &[
                "approve",
                "--challenge",
                &cid,
                "--yes",
                "--accept-profiles",
                BOTH,
            ],
        )
        .await;
    assert_eq!(c, 0, "{v}");
    let first = v["assertion_jws"].as_str().unwrap().to_string();
    let (c, v) = s
        .dev(
            &st,
            &["resubmit", "--challenge", &cid, "--accept-profiles", BOTH],
        )
        .await;
    assert_eq!(c, 0, "{v}");
    assert_eq!(v["labels"]["policy_outcome"], "denied");
    assert_eq!(v["labels"]["outcome_reason"], "challenge_replay");
    let (st_code, stored) = s.assertion(0, &cid).await;
    assert_eq!(st_code, 200);
    assert_eq!(stored["assertion_jws"].as_str().unwrap(), first);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_signed_revoke_then_challenges_are_refused() {
    let s = boot(AssuranceProfile::Strict).await;
    let st = s.state("device");
    let device = s.enroll(&st, 0).await;

    let (c, v) = s.dev(&st, &["revoke"]).await;
    assert_eq!(c, 3, "revoke needs confirmation: {v}");
    assert_eq!(s.challenge(0, &device).await.0, 200);

    let (c, v) = s.dev(&st, &["revoke", "--yes"]).await;
    assert_eq!(c, 0, "{v}");
    assert_eq!(v["device_lifecycle"], "revoked");
    assert_eq!(v["signed_by"], "device key");

    let (code, v) = s.challenge(0, &device).await;
    assert_eq!(code, 404, "{v}");
    let (c, v) = s.dev(&st, &["status"]).await;
    assert_eq!(c, 0);
    assert!(v["server"].as_str().unwrap().contains("refused"), "{v}");
    assert!(v["device_lifecycle"]
        .as_str()
        .unwrap()
        .starts_with("revoked"));
    let (c, _) = s.dev(&st, &["revoke", "--yes"]).await;
    assert_eq!(c, 1);
}

/// Review strict CLI flags: invented or mistyped flags are an error, never silently ignored, and a
/// non-loopback base URL is refused before any token could be sent.
#[test]
fn unknown_flags_and_non_loopback_urls_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    for extra in [
        vec!["--os-tier", "strong", "status"],
        vec!["--attestation-ok", "true", "status"],
        vec!["--base-url", "http://192.168.1.5:8080", "pending"],
    ] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_aegis-device-sim"))
            .arg("--state-dir")
            .arg(&state)
            .args(&extra)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{extra:?} must fail");
        let text = String::from_utf8_lossy(&out.stdout).to_string()
            + &String::from_utf8_lossy(&out.stderr);
        assert!(
            text.contains("unknown flag") || text.contains("loopback") || text.contains("enroll"),
            "{extra:?}: {text}"
        );
    }
}
