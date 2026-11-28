//! Console API tests. Each test boots the real backend `AppContext` in-process from an
//! `init_dev` configuration in a fresh temporary directory, and the real console router on
//! a loopback port. The device side is the test-only software-key helper in
//! `tests/support/device.rs`. Synthetic credentials only.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use aegis_demo_backend::config::{init_dev, LoadedConfig, PartnerFixture};
use aegis_demo_backend::{AppContext, AppContextConfig, AssuranceProfile};
use aegis_partner_console::{
    router, ConsoleConfig, Secret, DECISION_APPROVE_DEMO, DECISION_DECLINE, DECISION_REJECT,
    DECISION_STEP_UP,
};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HOST, ORIGIN};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use support::device::{self, Fixture, SimDevice};

const ISSUER: &str = "aegis-console-test";

/// A loopback proxy between the console and the real backend. It forwards every request
/// unchanged unless a rewrite is set. It can rewrite the challenge request body (the
/// console then receives a challenge over an intent it did not ask for), and it can swap
/// the assertion returned for a challenge. It records the last issued challenge id and the
/// last assertion it saw. The device helper talks to the backend directly.
#[derive(Default)]
struct Tamper {
    rewrite_request: Option<fn(&mut Value)>,
    swap_assertion: Option<String>,
    last_issued_challenge: Option<String>,
    last_assertion: Option<String>,
}

type TamperCell = Arc<Mutex<Tamper>>;
type Rewrite = fn(&mut Value);
type ProxyResponse = (
    StatusCode,
    [(reqwest::header::HeaderName, &'static str); 1],
    Vec<u8>,
);

#[derive(Clone)]
struct ProxyState {
    http: reqwest::Client,
    upstream: String,
    tamper: TamperCell,
}

async fn proxy(
    State(p): State<ProxyState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> ProxyResponse {
    let path = uri.path().to_string();
    let pq = uri.path_and_query().map(|x| x.as_str()).unwrap_or("/");
    let mut body = body.to_vec();
    let rewrite = p.tamper.lock().unwrap().rewrite_request;
    if let (true, Some(f)) = (path == "/v1/challenges/request", rewrite) {
        let mut v: Value = serde_json::from_slice(&body).unwrap();
        f(&mut v);
        body = serde_json::to_vec(&v).unwrap();
    }
    let mut rb = p
        .http
        .request(method, format!("{}{pq}", p.upstream))
        .body(body);
    for h in [AUTHORIZATION, CONTENT_TYPE] {
        if let Some(v) = headers.get(&h) {
            rb = rb.header(h, v);
        }
    }
    let r = rb.send().await.unwrap();
    let status = StatusCode::from_u16(r.status().as_u16()).unwrap();
    let mut out = r.bytes().await.unwrap().to_vec();
    if status == StatusCode::OK {
        let mut t = p.tamper.lock().unwrap();
        if let Ok(mut v) = serde_json::from_slice::<Value>(&out) {
            if path == "/v1/challenges/request" {
                t.last_issued_challenge = v["challenge_id_hex"].as_str().map(String::from);
            }
            if path.ends_with("/assertion") {
                if let Some(swap) = t.swap_assertion.clone() {
                    v["assertion_jws"] = json!(swap);
                    out = serde_json::to_vec(&v).unwrap();
                } else {
                    t.last_assertion = v["assertion_jws"].as_str().map(String::from);
                }
            }
        }
    }
    (status, [(CONTENT_TYPE, "application/json")], out)
}

async fn start_proxy(upstream: String, tamper: TamperCell) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let app = axum::Router::new().fallback(proxy).with_state(ProxyState {
        http: reqwest::Client::new(),
        upstream,
        tamper,
    });
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    url
}

struct Env {
    _tmp: tempfile::TempDir,
    state_dir: std::path::PathBuf,
    backend: String,
    console: String,
    console_addr: SocketAddr,
    partners: Vec<PartnerFixture>,
    admin: String,
    http: reqwest::Client,
    bodies: Mutex<Vec<String>>,
    tamper: TamperCell,
}

#[derive(Default)]
struct Opts {
    accept: Vec<&'static str>,
    wrong_kid: bool,
    wrong_key: bool,
    bad_admin_token: bool,
}

async fn boot(profile: AssuranceProfile, opts: Opts) -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    init_dev(&cfg_dir, ISSUER).unwrap();
    let loaded = LoadedConfig::load(&cfg_dir).unwrap();
    let db = format!(
        "sqlite://{}?mode=rwc",
        tmp.path().join("aegis.db").to_string_lossy()
    );
    let ctx = AppContext::start(AppContextConfig::from_loaded(
        &loaded,
        db,
        ISSUER.into(),
        profile,
    ))
    .await
    .unwrap();
    let bl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = format!("http://{}", bl.local_addr().unwrap());
    let app = aegis_demo_backend::build_app(ctx);
    tokio::spawn(async move { axum::serve(bl, app).await.unwrap() });

    let accept = if opts.accept.is_empty() {
        vec!["strict".to_string()]
    } else {
        opts.accept.iter().map(|s| s.to_string()).collect()
    };
    let state_dir = tmp.path().join("console-state");
    // The console reaches the backend through the (by default transparent) proxy.
    let tamper = TamperCell::default();
    let via = start_proxy(backend.clone(), tamper.clone()).await;
    let mut cfg = ConsoleConfig::load(&cfg_dir, &via, accept, state_dir.clone(), None).unwrap();
    if opts.wrong_kid {
        cfg.pin.kid = "aegis-dev-0000000000000000".into();
    }
    if opts.wrong_key {
        cfg.pin.key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]).verifying_key();
    }
    if opts.bad_admin_token {
        cfg.admin_token = Secret::new("not-the-admin-token");
    }
    let cl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let console_addr = cl.local_addr().unwrap();
    let app = router(cfg, console_addr).unwrap();
    tokio::spawn(async move { axum::serve(cl, app).await.unwrap() });
    Env {
        _tmp: tmp,
        state_dir,
        backend,
        console: format!("http://{console_addr}"),
        console_addr,
        partners: loaded.partners.clone(),
        admin: loaded.admin_token.clone(),
        http: reqwest::Client::new(),
        bodies: Mutex::new(Vec::new()),
        tamper,
    }
}

impl Env {
    async fn raw(&self, rb: reqwest::RequestBuilder) -> (u16, Value) {
        let r = rb.send().await.unwrap();
        let st = r.status().as_u16();
        let text = r.text().await.unwrap();
        self.bodies.lock().unwrap().push(text.clone());
        (st, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    async fn get(&self, path: &str) -> (u16, Value) {
        self.raw(
            self.http
                .get(format!("{}{path}", self.console))
                .header("X-AEGIS-Console", "1"),
        )
        .await
    }

    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        self.raw(
            self.http
                .post(format!("{}{path}", self.console))
                .header("X-AEGIS-Console", "1")
                .header(ORIGIN, format!("http://{}", self.console_addr))
                .json(&body),
        )
        .await
    }

    /// No response body ever contains a partner or admin token.
    fn assert_no_tokens(&self) {
        let bodies = self.bodies.lock().unwrap();
        assert!(!bodies.is_empty());
        for b in bodies.iter() {
            assert!(!b.contains(&self.admin), "admin token leaked: {b}");
            for p in &self.partners {
                assert!(!b.contains(&p.token), "partner token leaked: {b}");
            }
        }
    }

    async fn enroll_device(&self, partner: &str, user: &str) -> SimDevice {
        let (st, v) = self
            .post(
                "/api/enrollments",
                json!({ "partner": partner, "user_id_hex": user }),
            )
            .await;
        assert_eq!(st, 200, "{v}");
        let code = v["enrollment_code"].as_str().unwrap();
        device::enroll(&self.http, &self.backend, code, user)
            .await
            .unwrap()
    }

    async fn challenge(&self, partner: &str, d: &SimDevice) -> (u16, Value) {
        self.post(
            "/api/challenges",
            json!({
                "partner": partner,
                "user_id_hex": d.user_hex,
                "device_id_hex": d.device_hex,
                "intent_type": "payment",
                "amount_minor_units": 2500,
                "currency": "USD",
                "party": "Synthetic Coffee Shop",
            }),
        )
        .await
    }

    /// Challenge, check pending, approve on the device, return the console result.
    async fn run_flow(&self, partner: &str, d: &SimDevice, fx: Fixture) -> Value {
        let (st, c) = self.challenge(partner, d).await;
        assert_eq!(st, 200, "{c}");
        assert_eq!(c["state"], "pending");
        assert!(c["intent"]["title"].as_str().is_some());
        let cid = c["challenge_id_hex"].as_str().unwrap().to_string();
        let (st, p) = self
            .get(&format!("/api/challenges/{cid}?partner={partner}"))
            .await;
        assert_eq!(st, 200, "{p}");
        assert_eq!(p["state"], "pending");
        let (st, _) = device::approve(&self.http, &self.backend, d, &cid, fx)
            .await
            .unwrap();
        assert_eq!(st, 200);
        let (st, r) = self
            .get(&format!("/api/challenges/{cid}?partner={partner}"))
            .await;
        assert_eq!(st, 200, "{r}");
        assert_eq!(r["state"], "decided");
        r
    }
}

fn user(n: u8) -> String {
    format!("{:030x}{n:02x}", 0xabcdu32)
}

fn ev(r: &Value) -> &Value {
    &r["evaluation"]
}

fn status(r: &Value, k: &str) -> String {
    ev(r)[k]["status"].as_str().unwrap().to_string()
}

// =========================================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csrf_and_origin_checks_reject_and_have_no_side_effect() {
    let e = boot(AssuranceProfile::Strict, Opts::default()).await;
    let url = format!("{}/api/enrollments", e.console);
    let body = json!({ "partner": "partner-a", "user_id_hex": user(1) });
    let audit_count = || async {
        let v: Value = e
            .http
            .get(format!("{}/v1/admin/audit/tail?limit=1000", e.backend))
            .bearer_auth(&e.admin)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        v["records"].as_array().unwrap().len()
    };
    let before = audit_count().await;

    // Missing CSRF header.
    let (st, v) = e.raw(e.http.post(&url).json(&body)).await;
    assert_eq!(
        (st, v["error"]["code"].as_str()),
        (403, Some("csrf_header_missing"))
    );
    // Wrong header value.
    let (st, _) = e
        .raw(
            e.http
                .post(&url)
                .header("X-AEGIS-Console", "yes")
                .json(&body),
        )
        .await;
    assert_eq!(st, 403);
    // Cross-site Origin.
    for origin in [
        "http://evil.example",
        "null",
        "http://127.0.0.1:1",
        "https://127.0.0.1",
    ] {
        let (st, v) = e
            .raw(
                e.http
                    .post(&url)
                    .header("X-AEGIS-Console", "1")
                    .header(ORIGIN, origin)
                    .json(&body),
            )
            .await;
        assert_eq!(st, 403, "{origin}");
        assert_eq!(v["error"]["code"], "origin_rejected");
    }
    // DNS rebinding: Host is not the console's loopback origin.
    let port = e.console_addr.port();
    for host in [format!("evil.example:{port}"), "127.0.0.1".to_string()] {
        let (st, v) = e
            .raw(
                e.http
                    .post(&url)
                    .header("X-AEGIS-Console", "1")
                    .header(HOST, host.clone())
                    .json(&body),
            )
            .await;
        assert_eq!(st, 403, "{host}");
        assert_eq!(v["error"]["code"], "host_rejected");
        let (st, _) = e
            .raw(e.http.get(format!("{}/", e.console)).header(HOST, host))
            .await;
        assert_eq!(st, 403);
    }
    // Sec-Fetch-Site cross-site.
    let (st, _) = e
        .raw(
            e.http
                .post(&url)
                .header("X-AEGIS-Console", "1")
                .header("Sec-Fetch-Site", "cross-site")
                .json(&body),
        )
        .await;
    assert_eq!(st, 403);
    // Simple-form content type.
    let (st, v) = e
        .raw(
            e.http
                .post(&url)
                .header("X-AEGIS-Console", "1")
                .header(CONTENT_TYPE, "text/plain")
                .body(body.to_string()),
        )
        .await;
    assert_eq!(
        (st, v["error"]["code"].as_str()),
        (415, Some("json_required"))
    );
    // Reads also need the header.
    let (st, _) = e.raw(e.http.get(format!("{}/api/config", e.console))).await;
    assert_eq!(st, 403);

    // Nothing reached the backend.
    assert_eq!(audit_count().await, before);

    // The console's own origin, and localhost, are accepted.
    let (st, v) = e.post("/api/enrollments", body.clone()).await;
    assert_eq!(st, 200, "{v}");
    let (st, _) = e
        .raw(
            e.http
                .post(&url)
                .header("X-AEGIS-Console", "1")
                .header(HOST, format!("localhost:{port}"))
                .header(ORIGIN, format!("http://localhost:{port}"))
                .json(&body),
        )
        .await;
    assert_eq!(st, 200);
    e.assert_no_tokens();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn static_assets_and_config_are_safe() {
    let e = boot(AssuranceProfile::Strict, Opts::default()).await;
    let r = e.http.get(format!("{}/", e.console)).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let csp = r.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(csp.contains("default-src 'none'") && csp.contains("script-src 'self'"));
    assert_eq!(r.headers()["x-frame-options"], "DENY");
    let html = r.text().await.unwrap();
    assert!(html.contains("Local demo operator"));
    assert!(!html.contains("http://") && !html.contains("https://"));
    for p in ["/static/app.js", "/static/app.css"] {
        let t = e
            .http
            .get(format!("{}{p}", e.console))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!t.contains("https://"), "{p} references an external URL");
    }
    let (st, v) = e.get("/api/config").await;
    assert_eq!(st, 200);
    assert_eq!(v["accepted_profiles"], json!(["strict"]));
    assert_eq!(v["demo_profile_accepted"], false);
    assert_eq!(v["partners"].as_array().unwrap().len(), 2);
    e.assert_no_tokens();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strict_step_up_labels() {
    let e = boot(AssuranceProfile::Strict, Opts::default()).await;
    let d = e.enroll_device("partner-a", &user(2)).await;
    let r = e.run_flow("partner-a", &d, Fixture::Honest).await;
    for k in [
        "signature_verification",
        "contextual_verification",
        "intent_verification",
    ] {
        assert_eq!(status(&r, k), "pass", "{k}: {r}");
    }
    assert_eq!(status(&r, "enrollment_authorization"), "authorized");
    let s = &ev(&r)["signed"];
    assert_eq!(s["policy_outcome"], "step_up_required");
    assert!(!s["outcome_reason"].as_str().unwrap().is_empty());
    assert_eq!(s["hardware_assurance"], "unverified");
    assert_eq!(s["user_verification_assurance"], "os_gated_unverified");
    assert_eq!(s["demonstration_profile"], "strict");
    assert_eq!(ev(&r)["demo_banner"], false);
    assert_eq!(ev(&r)["payload_trusted"], true);
    assert_eq!(ev(&r)["partner_decision"], DECISION_STEP_UP);
    e.assert_no_tokens();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn demo_verified_with_banner_when_explicitly_accepted() {
    let e = boot(
        AssuranceProfile::PortfolioDemoV1,
        Opts {
            accept: vec!["strict", "portfolio-demo-v1"],
            ..Opts::default()
        },
    )
    .await;
    let (_, cfg) = e.get("/api/config").await;
    assert_eq!(cfg["demo_profile_accepted"], true);
    let d = e.enroll_device("partner-a", &user(3)).await;
    let r = e.run_flow("partner-a", &d, Fixture::Honest).await;
    assert_eq!(status(&r, "signature_verification"), "pass");
    assert_eq!(status(&r, "contextual_verification"), "pass");
    assert_eq!(status(&r, "intent_verification"), "pass");
    let s = &ev(&r)["signed"];
    assert_eq!(s["policy_outcome"], "verified");
    assert_eq!(s["outcome_reason"], "ok_demo_profile_software_key");
    assert_eq!(s["hardware_assurance"], "unverified");
    assert_eq!(s["demonstration_profile"], "portfolio-demo-v1");
    assert_eq!(ev(&r)["demo_banner"], true);
    assert_eq!(ev(&r)["partner_decision"], DECISION_APPROVE_DEMO);
    e.assert_no_tokens();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strict_console_rejects_demo_assertion() {
    let e = boot(AssuranceProfile::PortfolioDemoV1, Opts::default()).await;
    let d = e.enroll_device("partner-a", &user(4)).await;
    let r = e.run_flow("partner-a", &d, Fixture::Honest).await;
    assert_eq!(status(&r, "signature_verification"), "pass");
    assert_eq!(status(&r, "contextual_verification"), "fail");
    assert!(ev(&r)["contextual_verification"]["detail"]
        .as_str()
        .unwrap()
        .contains("assurance profile not accepted"));
    // The signed payload is visible for inspection, flagged untrusted, with the banner.
    assert_eq!(ev(&r)["signed"]["policy_outcome"], "verified");
    assert_eq!(ev(&r)["payload_trusted"], false);
    assert_eq!(ev(&r)["demo_banner"], true);
    assert_eq!(ev(&r)["partner_decision"], DECISION_REJECT);
    e.assert_no_tokens();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn denied_outcomes_from_negative_fixtures() {
    let e = boot(AssuranceProfile::Strict, Opts::default()).await;
    let d = e.enroll_device("partner-a", &user(5)).await;

    let r = e.run_flow("partner-a", &d, Fixture::RootedClaim).await;
    assert_eq!(status(&r, "contextual_verification"), "pass");
    assert_eq!(ev(&r)["signed"]["policy_outcome"], "denied");
    assert_eq!(ev(&r)["partner_decision"], DECISION_DECLINE);

    let r = e.run_flow("partner-a", &d, Fixture::WrongKey).await;
    assert_eq!(status(&r, "contextual_verification"), "pass");
    assert_eq!(ev(&r)["signed"]["policy_outcome"], "denied");
    assert_eq!(ev(&r)["signed"]["outcome_reason"], "signature_invalid");
    assert_eq!(ev(&r)["partner_decision"], DECISION_DECLINE);
    e.assert_no_tokens();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verification_failure_with_wrong_pinned_kid_or_key() {
    for opts in [
        Opts {
            wrong_kid: true,
            ..Opts::default()
        },
        Opts {
            wrong_key: true,
            ..Opts::default()
        },
    ] {
        let e = boot(AssuranceProfile::Strict, opts).await;
        let d = e.enroll_device("partner-a", &user(6)).await;
        let r = e.run_flow("partner-a", &d, Fixture::Honest).await;
        assert_eq!(status(&r, "signature_verification"), "fail", "{r}");
        assert_eq!(status(&r, "contextual_verification"), "fail");
        assert_eq!(status(&r, "intent_verification"), "fail");
        // No unsigned or unverified payload value is presented.
        assert_eq!(ev(&r)["signed"], Value::Null);
        assert_eq!(ev(&r)["demo_banner"], false);
        assert_eq!(ev(&r)["payload_trusted"], false);
        assert_eq!(ev(&r)["partner_decision"], DECISION_REJECT);
        e.assert_no_tokens();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_partner_isolation() {
    let e = boot(AssuranceProfile::Strict, Opts::default()).await;
    let d = e.enroll_device("partner-a", &user(7)).await;
    let (st, c) = e.challenge("partner-a", &d).await;
    assert_eq!(st, 200);
    let cid = c["challenge_id_hex"].as_str().unwrap();

    // partner-b cannot fetch partner-a's challenge, and the backend agrees.
    let (st, v) = e
        .get(&format!("/api/challenges/{cid}?partner=partner-b"))
        .await;
    assert_eq!(st, 404, "{v}");
    assert_eq!(v["error"]["code"], "not_found");
    assert_eq!(v["error"]["backend_http_status"], 404);
    assert!(v.get("evaluation").is_none());

    // partner-b cannot challenge or suspend a device enrolled with partner-a.
    let (st, v) = e.challenge("partner-b", &d).await;
    assert_eq!(st, 404);
    assert_eq!(v["error"]["code"], "challenge_refused");
    let (st, _) = e
        .post(
            "/api/links/suspend",
            json!({ "partner": "partner-b", "device_id_hex": d.device_hex }),
        )
        .await;
    assert_eq!(st, 404);

    // partner-a still sees its own pending challenge.
    let (st, v) = e
        .get(&format!("/api/challenges/{cid}?partner=partner-a"))
        .await;
    assert_eq!((st, v["state"].as_str()), (200, Some("pending")));

    // partner-a suspends its own link, after which its challenges are refused.
    let (st, _) = e
        .post(
            "/api/links/suspend",
            json!({ "partner": "partner-a", "device_id_hex": d.device_hex }),
        )
        .await;
    assert_eq!(st, 200);
    let (st, v) = e.challenge("partner-a", &d).await;
    assert_eq!(
        (st, v["error"]["code"].as_str()),
        (404, Some("challenge_refused"))
    );

    // Unknown partner names are refused by the console.
    let (st, _) = e
        .get(&format!("/api/challenges/{cid}?partner=partner-z"))
        .await;
    assert_eq!(st, 400);
    e.assert_no_tokens();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operator_revocation_audit_and_checkpoints() {
    let e = boot(AssuranceProfile::Strict, Opts::default()).await;
    let d = e.enroll_device("partner-a", &user(8)).await;

    let (st, s) = e
        .get(&format!("/api/operator/devices/{}", d.device_hex))
        .await;
    assert_eq!(st, 200, "{s}");
    assert_eq!(s["lifecycle_state"], "active");
    assert_eq!(s["links"][0]["partner"], "partner-a");
    assert_eq!(s["links"][0]["status"], "active");

    // Checkpoint retained in the console state directory, 0600, then compared.
    let (st, cp) = e.post("/api/operator/checkpoints", json!({})).await;
    assert_eq!(st, 200, "{cp}");
    assert_eq!(cp["signature"], "pass");
    let file = e.state_dir.join(cp["retained_as"].as_str().unwrap());
    assert!(file.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(m, 0o600);
        let dm = std::fs::metadata(&e.state_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dm, 0o700);
    }

    // Revoke through the operator section. Lifecycle state, not a trust outcome.
    let (st, v) = e
        .post(
            &format!("/api/operator/devices/{}/revoke", d.device_hex),
            json!({ "reason": "operator demonstration" }),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["lifecycle_state"], "revoked");
    let (_, s) = e
        .get(&format!("/api/operator/devices/{}", d.device_hex))
        .await;
    assert_eq!(s["lifecycle_state"], "revoked");
    assert!(s["revoked_at_ms"].as_i64().unwrap() > 0);
    assert_eq!(s["revocation_reason"], "operator demonstration");
    // Revoking again is refused.
    let (st, _) = e
        .post(
            &format!("/api/operator/devices/{}/revoke", d.device_hex),
            json!({ "reason": "again" }),
        )
        .await;
    assert_eq!(st, 404);

    // A challenge after revocation is refused.
    let (st, v) = e.challenge("partner-a", &d).await;
    assert_eq!(st, 404);
    assert_eq!(v["error"]["code"], "challenge_refused");

    let (st, v) = e.get("/api/operator/audit/verify").await;
    assert_eq!(st, 200);
    assert_eq!(v["valid"], true);

    let (st, v) = e.get("/api/operator/checkpoints").await;
    assert_eq!(st, 200, "{v}");
    let c = &v["checkpoints"][0];
    assert_eq!(c["signature"], "pass");
    assert_eq!(c["comparison"], "match");

    let (st, v) = e.get("/api/operator/audit/tail?limit=5").await;
    assert_eq!(st, 200);
    let recs = v["records"].as_array().unwrap();
    assert!(!recs.is_empty() && recs.len() <= 5);
    assert!(recs.iter().any(|r| r["event_type"] == "device_revoked"));
    e.assert_no_tokens();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operator_endpoints_require_the_admin_token() {
    let e = boot(
        AssuranceProfile::Strict,
        Opts {
            bad_admin_token: true,
            ..Opts::default()
        },
    )
    .await;
    let d = e.enroll_device("partner-a", &user(9)).await;
    for path in [
        format!("/api/operator/devices/{}", d.device_hex),
        "/api/operator/audit/verify".to_string(),
        "/api/operator/audit/tail".to_string(),
    ] {
        let (st, v) = e.get(&path).await;
        assert_eq!(st, 502, "{path} {v}");
        assert_eq!(v["error"]["backend_http_status"], 401, "{path}");
    }
    let (st, v) = e
        .post(
            &format!("/api/operator/devices/{}/revoke", d.device_hex),
            json!({ "reason": "x" }),
        )
        .await;
    assert_eq!(
        (st, v["error"]["backend_http_status"].as_u64()),
        (502, Some(401))
    );
    let (st, v) = e.post("/api/operator/checkpoints", json!({})).await;
    assert_eq!(
        (st, v["error"]["backend_http_status"].as_u64()),
        (502, Some(401))
    );

    // A partner token is refused on the new backend admin routes too.
    for p in [
        format!("/v1/admin/devices/{}", d.device_hex),
        "/v1/admin/audit/entry/0".to_string(),
    ] {
        let st = e
            .http
            .get(format!("{}{p}", e.backend))
            .bearer_auth(&e.partners[0].token)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16();
        assert_eq!(st, 401, "{p}");
    }
    e.assert_no_tokens();
}

#[tokio::test]
async fn binary_refuses_non_loopback_bind() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    init_dev(&cfg_dir, ISSUER).unwrap();
    for (flag, value) in [
        ("--bind", "0.0.0.0:0"),
        ("--bind", "192.0.2.1:8090"),
        ("--base-url", "http://192.0.2.1:8080"),
        ("--accept-profiles", "hardware"),
    ] {
        let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_aegis-partner-console"))
            .env("AEGIS_CONFIG_DIR", &cfg_dir)
            .env_remove("AEGIS_CONSOLE_BIND")
            .env_remove("AEGIS_BASE_URL")
            .args([flag, value])
            .output()
            .await
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{flag} {value}");
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let admin = std::fs::read_to_string(cfg_dir.join("admin-token")).unwrap();
        assert!(!all.contains(admin.trim()));
    }
}

#[tokio::test]
async fn router_refuses_non_loopback_address() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    init_dev(&cfg_dir, ISSUER).unwrap();
    let cfg = ConsoleConfig::load(
        &cfg_dir,
        "http://127.0.0.1:8080",
        vec!["strict".into()],
        tmp.path().join("s"),
        None,
    )
    .unwrap();
    assert!(router(cfg, "0.0.0.0:8090".parse().unwrap()).is_err());
}

// =========================================================================================
// request matching: a backend challenge over a rewritten intent is refused and never retained.

fn demo_env_opts() -> Opts {
    Opts {
        accept: vec!["strict", "portfolio-demo-v1"],
        ..Opts::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rewritten_challenge_request_is_refused_and_not_retained() {
    let e = boot(AssuranceProfile::PortfolioDemoV1, demo_env_opts()).await;
    let d = e.enroll_device("partner-a", &user(10)).await;

    // Positive control through the same (transparent) proxy: demo approval.
    let r = e.run_flow("partner-a", &d, Fixture::Honest).await;
    assert_eq!(status(&r, "intent_verification"), "pass");
    assert_eq!(ev(&r)["payload_trusted"], true);
    assert_eq!(ev(&r)["partner_decision"], DECISION_APPROVE_DEMO);
    assert_eq!(r["intent"]["party"], "Synthetic Coffee Shop");
    assert_eq!(r["intent"]["amount"]["value_minor_units"], 2500);

    let rewrites: [(&str, Rewrite); 6] = [
        ("amount value", |v| {
            v["amount"]["value_minor_units"] = json!(9_999_999)
        }),
        ("currency", |v| v["amount"]["currency"] = json!("EUR")),
        ("party", |v| v["party"] = json!("Attacker Ltd")),
        ("intent type", |v| {
            v["intent_type"] = json!("atm_withdrawal")
        }),
        ("intent type without amount", |v| {
            v["intent_type"] = json!("card_unlock");
            v.as_object_mut().unwrap().remove("amount");
        }),
        ("large amount to unrelated payee", |v| {
            v["amount"]["value_minor_units"] = json!(9_999_999);
            v["party"] = json!("Attacker Ltd");
        }),
    ];
    for (what, f) in rewrites {
        {
            let mut t = e.tamper.lock().unwrap();
            t.rewrite_request = Some(f);
            t.last_issued_challenge = None;
        }
        let (st, v) = e.challenge("partner-a", &d).await;
        assert_eq!(st, 502, "{what}: {v}");
        assert_eq!(
            v["error"]["code"], "backend_challenge_inconsistent",
            "{what}"
        );
        let msg = v["error"]["message"].as_str().unwrap();
        assert!(
            !msg.contains("Attacker") && !msg.contains("9999999"),
            "{msg}"
        );
        assert!(v.get("challenge_id_hex").is_none() && v.get("intent").is_none());

        // The backend did issue a challenge over the rewritten intent. The device can even
        // approve it, but the console retained nothing, so no labels and no decision exist.
        let cid = e.tamper.lock().unwrap().last_issued_challenge.clone();
        let cid = cid.unwrap_or_else(|| panic!("{what}: backend did not issue"));
        let (st, _) = device::approve(&e.http, &e.backend, &d, &cid, Fixture::Honest)
            .await
            .unwrap();
        assert_eq!(st, 200, "{what}");
        let (st, v) = e
            .get(&format!("/api/challenges/{cid}?partner=partner-a"))
            .await;
        assert_eq!(st, 404, "{what}: {v}");
        assert_eq!(v["error"]["code"], "not_found");
        assert!(v.get("evaluation").is_none());
        assert!(!v.to_string().contains(DECISION_APPROVE_DEMO));
    }

    // Removing the rewrite restores normal operation (second positive control).
    e.tamper.lock().unwrap().rewrite_request = None;
    let r = e.run_flow("partner-a", &d, Fixture::Honest).await;
    assert_eq!(ev(&r)["partner_decision"], DECISION_APPROVE_DEMO);
    e.assert_no_tokens();
}

// =========================================================================================
// untrusted rendering: an assertion swapped from another challenge verifies its signature but is not
// trusted. assertion expiry: decided results carry the signed assertion expiry.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn swapped_assertion_is_untrusted_and_expiry_is_shown() {
    let e = boot(AssuranceProfile::PortfolioDemoV1, demo_env_opts()).await;
    let d = e.enroll_device("partner-a", &user(11)).await;

    let r = e.run_flow("partner-a", &d, Fixture::Honest).await;
    assert_eq!(ev(&r)["payload_trusted"], true);
    let exp = ev(&r)["signed"]["expires_at"].as_u64().unwrap();
    assert_eq!(r["assertion_expires_at_ms"], exp);
    assert_eq!(r["assertion_expired"], false);
    assert_eq!(r["decision_currency"], "current");
    assert!(r["now_ms"].as_u64().unwrap() < exp);

    let first = e.tamper.lock().unwrap().last_assertion.clone().unwrap();
    e.tamper.lock().unwrap().swap_assertion = Some(first);
    let r = e.run_flow("partner-a", &d, Fixture::Honest).await;
    assert_eq!(status(&r, "signature_verification"), "pass", "{r}");
    assert_eq!(status(&r, "contextual_verification"), "fail");
    // The signed payload is present for inspection only, flagged untrusted.
    assert_eq!(ev(&r)["signed"]["policy_outcome"], "verified");
    assert_eq!(ev(&r)["payload_trusted"], false);
    assert_eq!(ev(&r)["partner_decision"], DECISION_REJECT);
    e.assert_no_tokens();
}

/// Local boundary hardening: loose credential files are refused, a loose existing state
/// directory is tightened, and base URLs with user information are refused.
#[test]
fn local_boundary_permissions_and_base_url() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    aegis_demo_backend::config::init_dev(&cfg_dir, ISSUER).unwrap();
    let state = tmp.path().join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o777)).unwrap();
    aegis_partner_console::create_private_dir(&state).unwrap();
    assert_eq!(
        std::fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o700
    );
    std::fs::set_permissions(
        cfg_dir.join("admin-token"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let r = aegis_partner_console::ConsoleConfig::load(
        &cfg_dir,
        "http://127.0.0.1:8080",
        vec!["strict".into()],
        state.clone(),
        None,
    );
    assert!(r.is_err(), "a group-readable admin-token must be refused");
    assert!(aegis_partner_console::check_base_url("http://u:p@127.0.0.1:8080").is_err());
    assert!(aegis_partner_console::check_base_url("http://127.0.0.1:8080").is_ok());
}
