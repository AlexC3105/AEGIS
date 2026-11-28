//! `aegis-partner-console`: a loopback-only browser console for the local AEGIS
//! demonstration (see docs/assurance-model.md).
//!
//! Architecture:
//!
//! * The console server holds every credential (partner tokens, admin token) and the pinned
//!   backend public key, read from `AEGIS_CONFIG_DIR`. The browser never sees a token. It
//!   talks only to JSON endpoints under `/api/` on the console's own loopback origin.
//! * Every `/api/` request must carry `X-AEGIS-Console: 1` and a `Host` equal to the
//!   console's own loopback address. When the browser sends `Origin`, it must equal the
//!   console origin. State-changing requests must also be `application/json`. The custom
//!   header forces a CORS preflight that this server never answers, which blocks cross-site
//!   requests, and the `Host` check blocks DNS rebinding.
//! * Challenge canonical bytes are retained in memory, keyed by partner and challenge id.
//!   The assurance labels (section 1) are computed by the console with the shared Rust
//!   verifier (`verify_signature_only`, `verify_compact`, `Challenge::decode`,
//!   `Intent::check_display`) from the assertion and those retained bytes. Unsigned backend
//!   fields are never shown as authoritative.
//! * The local demo operator section uses the admin token server side, and retains signed
//!   audit checkpoints in a console state directory outside the repository.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use aegis_crypto_core::audit::{
    verify_checkpoint_signature as verify_checkpoint, SignedCheckpoint,
};
use aegis_crypto_core::{
    b64u, format_money, verify_compact, verify_signature_only, AssertionExpectations, Challenge,
    HashChain, Intent, IntentType, Money, TrustOutcome, TrustedKey, PROFILE_DEMO, PROFILE_STRICT,
};
use anyhow::{anyhow, bail, Context};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path as AxPath, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64ct::{Base64, Encoding};
use ed25519_dalek::VerifyingKey;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const DEFAULT_BIND: &str = "127.0.0.1:8090";
pub const DEFAULT_BASE_URL: &str = "http://127.0.0.1:8080";
pub const CSRF_HEADER: &str = "x-aegis-console";
pub const MAX_BODY_BYTES: usize = 16 * 1024;
/// Upper bound on retained challenges (oldest evicted first).
pub const MAX_RETAINED_CHALLENGES: usize = 512;
/// Allowed clock skew for assertion `issued_at`.
pub const MAX_SKEW_MS: u64 = 5_000;

const INDEX_HTML: &str = include_str!("../static/index.html");
const APP_JS: &str = include_str!("../static/app.js");
const APP_CSS: &str = include_str!("../static/app.css");

// =========================================================================================
// Configuration
// =========================================================================================

/// A credential that is never printed or serialized.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
    fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

#[derive(Clone, Debug)]
pub struct PartnerCred {
    pub name: String,
    pub partner_id_hex: String,
    pub token: Secret,
}

/// The backend assertion key, key id and issuer, pinned out of band.
#[derive(Clone, Debug)]
pub struct Pin {
    pub key: VerifyingKey,
    pub kid: String,
    pub issuer: String,
}

#[derive(Clone, Debug)]
pub struct ConsoleConfig {
    pub base_url: String,
    pub partners: Vec<PartnerCred>,
    pub admin_token: Secret,
    pub pin: Pin,
    pub accepted_profiles: Vec<String>,
    pub state_dir: PathBuf,
}

#[derive(Deserialize)]
struct PartnerFile {
    name: String,
    partner_id_hex: String,
    token: String,
}

#[derive(Deserialize)]
struct PublicFile {
    public_key_hex: String,
    kid: String,
    issuer: String,
}

impl ConsoleConfig {
    /// Load partners, admin token and the public pin from a configuration directory made
    /// by `aegis-demo-backend init-dev`. `issuer_override` replaces the pinned issuer.
    pub fn load(
        config_dir: &Path,
        base_url: &str,
        accepted_profiles: Vec<String>,
        state_dir: PathBuf,
        issuer_override: Option<String>,
    ) -> anyhow::Result<Self> {
        // Credential files must be owner-only, the same rule the backend enforces.
        for f in ["partners.json", "admin-token"] {
            check_owner_only(&config_dir.join(f))?;
        }
        let partners: Vec<PartnerFile> = serde_json::from_slice(
            &std::fs::read(config_dir.join("partners.json"))
                .context("cannot read partners.json")?,
        )
        .context("partners.json is malformed")?;
        if partners.is_empty() {
            bail!("partners.json is empty");
        }
        let admin = std::fs::read_to_string(config_dir.join("admin-token"))
            .context("cannot read admin-token")?;
        let public: PublicFile = serde_json::from_slice(
            &std::fs::read(config_dir.join("backend-public.json"))
                .context("cannot read backend-public.json")?,
        )
        .context("backend-public.json is malformed")?;
        let pk: [u8; 32] = hex::decode(&public.public_key_hex)
            .context("pinned public key is not hex")?
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("pinned public key must be 32 bytes"))?;
        Ok(Self {
            base_url: check_base_url(base_url)?,
            partners: partners
                .into_iter()
                .map(|p| PartnerCred {
                    name: p.name,
                    partner_id_hex: p.partner_id_hex.to_lowercase(),
                    token: Secret::new(p.token),
                })
                .collect(),
            admin_token: Secret::new(admin.trim()),
            pin: Pin {
                key: VerifyingKey::from_bytes(&pk).context("pinned public key is invalid")?,
                kid: public.kid,
                issuer: issuer_override.unwrap_or(public.issuer),
            },
            accepted_profiles,
            state_dir,
        })
    }
}

/// Parse an accepted-profile list. Only `strict` and `portfolio-demo-v1` are known.
pub fn parse_profiles(s: &str) -> anyhow::Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for p in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        if p != PROFILE_STRICT && p != PROFILE_DEMO {
            bail!("unknown assurance profile {p}");
        }
        if !out.iter().any(|q| q == p) {
            out.push(p.to_string());
        }
    }
    if out.is_empty() {
        bail!("at least one accepted profile is required");
    }
    Ok(out)
}

/// The console binds loopback addresses only.
pub fn check_loopback(addr: &SocketAddr) -> anyhow::Result<()> {
    if !addr.ip().is_loopback() {
        bail!("refusing to bind non-loopback address {addr}. The console is loopback only");
    }
    Ok(())
}

/// Tokens are sent to the backend, so the backend URL must be plain HTTP on loopback.
pub fn check_base_url(s: &str) -> anyhow::Result<String> {
    let u = reqwest::Url::parse(s).context("AEGIS_BASE_URL is not a URL")?;
    let h = u.host_str().unwrap_or("");
    let inner = h.trim_start_matches('[').trim_end_matches(']');
    let loopback = h.eq_ignore_ascii_case("localhost")
        || inner
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    if u.scheme() != "http" || !loopback || u.path() != "/" || u.query().is_some() {
        bail!("AEGIS_BASE_URL must be http on a loopback host with no path");
    }
    if !u.username().is_empty() || u.password().is_some() {
        bail!("AEGIS_BASE_URL must not contain user information");
    }
    Ok(s.trim_end_matches('/').to_string())
}

pub fn create_private_dir(d: &Path) -> anyhow::Result<()> {
    if !d.exists() {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(d)
            .with_context(|| format!("cannot create {}", d.display()))?;
    }
    // An existing directory must be owner-only. Retained checkpoints live here, and other
    // local users must not be able to delete or replace them.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(d).with_context(|| format!("cannot read {}", d.display()))?;
        if !meta.is_dir() {
            bail!("{} is not a directory", d.display());
        }
        if meta.permissions().mode() & 0o077 != 0 {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))
                .with_context(|| format!("cannot restrict {} to owner-only", d.display()))?;
        }
    }
    Ok(())
}

/// Refuse credential files that group or others can read.
pub fn check_owner_only(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("cannot read {}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            bail!("{} must not be readable by group or others", path.display());
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

// =========================================================================================
// Assurance labels (docs/assurance-model.md)
// =========================================================================================

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Check {
    /// `pass` or `fail` (enrollment authorization: `authorized` or `refused`).
    pub status: &'static str,
    pub detail: String,
}

impl Check {
    fn pass(detail: impl Into<String>) -> Self {
        Self {
            status: "pass",
            detail: detail.into(),
        }
    }
    fn fail(detail: impl Into<String>) -> Self {
        Self {
            status: "fail",
            detail: detail.into(),
        }
    }
}

/// Values taken from the assertion payload. Present only when the signature over the
/// received bytes verified with the pinned key and kid.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct SignedFields {
    pub assertion_id: String,
    pub hardware_assurance: String,
    pub user_verification_assurance: String,
    pub policy_outcome: String,
    pub outcome_reason: String,
    pub demonstration_profile: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Evaluation {
    pub signature_verification: Check,
    pub contextual_verification: Check,
    pub enrollment_authorization: Check,
    pub intent_verification: Check,
    /// `None` when the signature did not verify. The UI then shows no payload value.
    pub signed: Option<SignedFields>,
    /// True only when contextual and intent verification both passed.
    pub payload_trusted: bool,
    /// True whenever the signed payload profile is `portfolio-demo-v1`.
    pub demo_banner: bool,
    pub partner_decision: String,
    pub evaluated_at_ms: u64,
}

pub const DECISION_APPROVE_STRICT: &str = "Approve";
pub const DECISION_APPROVE_DEMO: &str = "Approve (demonstration only, hardware not verified)";
pub const DECISION_STEP_UP: &str = "Step-up needed";
pub const DECISION_DECLINE: &str = "Decline";
pub const DECISION_REJECT: &str = "Reject, assertion not trusted";

/// Compute every section 1 label from the received assertion and the console's own
/// retained canonical challenge bytes.
pub fn evaluate(
    jws: &str,
    canonical: &[u8],
    partner_id_hex: &str,
    challenge_id_hex: &str,
    pin: &Pin,
    accepted: &[String],
    now_ms: u64,
) -> Evaluation {
    let trusted = [TrustedKey {
        kid: &pin.kid,
        key: &pin.key,
    }];
    let sig = verify_signature_only(jws, &trusted);
    let decoded = Challenge::decode(canonical);
    let digest = b64u(&Sha256::digest(canonical));

    let contextual = match &decoded {
        Ok(ch) => {
            let nonce = b64u(&ch.nonce);
            let profiles: Vec<&str> = accepted.iter().map(String::as_str).collect();
            let exp = AssertionExpectations {
                issuer: &pin.issuer,
                partner_id_hex,
                challenge_id_hex,
                nonce_b64u: &nonce,
                intent_digest_b64u: Some(&digest),
                now_ms,
                max_skew_ms: MAX_SKEW_MS,
                allowed_profiles: &profiles,
            };
            verify_compact(jws, &trusted, &exp).map_err(|e| e.to_string())
        }
        Err(e) => Err(format!("retained canonical challenge invalid: {e}")),
    };

    let signature_verification = match &sig {
        Ok(_) => Check::pass(format!(
            "Ed25519 over the received bytes with pinned kid {}",
            pin.kid
        )),
        Err(e) => Check::fail(e.to_string()),
    };
    let contextual_verification = match &contextual {
        Ok(_) => Check::pass(format!(
            "issuer, partner, challenge, nonce, intent digest, time and accepted profiles ({})",
            accepted.join(", ")
        )),
        Err(e) => Check::fail(e.clone()),
    };
    let display_check = match &decoded {
        Ok(ch) => ch.intent.check_display().map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    let intent_verification = match (&sig, &display_check) {
        (_, Err(e)) => Check::fail(format!("display check failed: {e}")),
        (Err(_), Ok(())) => Check::fail("no verified signed digest to compare"),
        (Ok(p), Ok(())) if p.intent_digest == digest => Check::pass(
            "SHA-256 of the retained canonical bytes equals the signed intent digest, and the display matches the signed fields",
        ),
        (Ok(_), Ok(())) => Check::fail("signed intent digest differs from the retained canonical bytes"),
    };
    let signed = sig.as_ref().ok().map(|p| SignedFields {
        assertion_id: p.assertion_id.clone(),
        hardware_assurance: p.assurance.hardware.clone(),
        user_verification_assurance: p.assurance.user_verification.clone(),
        policy_outcome: p.outcome.as_str().to_string(),
        outcome_reason: p.outcome_reason.clone(),
        demonstration_profile: p.assurance.profile.clone(),
        issued_at: p.issued_at,
        expires_at: p.expires_at,
    });
    let demo_banner = signed
        .as_ref()
        .map(|s| s.demonstration_profile == PROFILE_DEMO)
        .unwrap_or(false);
    let payload_trusted = contextual.is_ok() && intent_verification.status == "pass";
    let partner_decision = match (&contextual, payload_trusted) {
        (Ok(p), true) => match (p.outcome, p.assurance.profile.as_str()) {
            (TrustOutcome::Verified, PROFILE_DEMO) => DECISION_APPROVE_DEMO,
            (TrustOutcome::Verified, _) => DECISION_APPROVE_STRICT,
            (TrustOutcome::StepUpRequired, _) => DECISION_STEP_UP,
            (TrustOutcome::Denied, _) => DECISION_DECLINE,
        },
        _ => DECISION_REJECT,
    }
    .to_string();
    Evaluation {
        signature_verification,
        contextual_verification,
        enrollment_authorization: Check {
            status: "authorized",
            detail: "challenge issuance succeeded for this partner, user and device".into(),
        },
        intent_verification,
        signed,
        payload_trusted,
        demo_banner,
        partner_decision,
        evaluated_at_ms: now_ms,
    }
}

// =========================================================================================
// Errors
// =========================================================================================

#[derive(Debug)]
pub struct ConsoleError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub backend_http_status: Option<u16>,
}

impl ConsoleError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            backend_http_status: None,
        }
    }
    fn with_backend(mut self, s: u16) -> Self {
        self.backend_http_status = Some(s);
        self
    }
    fn bad(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", message)
    }
    fn forbidden(code: &'static str, message: &str) -> Self {
        Self::new(StatusCode::FORBIDDEN, code, message)
    }
    fn backend(s: u16, v: &Value) -> Self {
        let code = v["error"]["code"].as_str().unwrap_or("unknown");
        Self::new(
            StatusCode::BAD_GATEWAY,
            "backend_error",
            format!("Backend answered HTTP {s} ({code})"),
        )
        .with_backend(s)
    }
}

impl IntoResponse for ConsoleError {
    fn into_response(self) -> Response {
        let mut body = json!({ "error": { "code": self.code, "message": self.message } });
        if let Some(s) = self.backend_http_status {
            body["error"]["backend_http_status"] = json!(s);
        }
        (self.status, Json(body)).into_response()
    }
}

type ApiResult = Result<Json<Value>, ConsoleError>;

// =========================================================================================
// Server state and router
// =========================================================================================

struct Retained {
    partner: String,
    canonical: Vec<u8>,
    user_id_hex: String,
    device_id_hex: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
    intent: Value,
    evaluation: Option<Evaluation>,
}

#[derive(Clone)]
struct AppState {
    cfg: Arc<ConsoleConfig>,
    http: reqwest::Client,
    allowed_hosts: Arc<Vec<String>>,
    allowed_origins: Arc<Vec<String>>,
    challenges: Arc<Mutex<HashMap<(String, String), Retained>>>,
}

/// Build the console router for a listener bound at `bound` (used for Host and Origin
/// checks). Creates the state directory (0700).
pub fn router(cfg: ConsoleConfig, bound: SocketAddr) -> anyhow::Result<Router> {
    check_loopback(&bound)?;
    create_private_dir(&cfg.state_dir)?;
    let port = bound.port();
    let ip_host = match bound {
        SocketAddr::V4(a) => format!("{}:{port}", a.ip()),
        SocketAddr::V6(a) => format!("[{}]:{port}", a.ip()),
    };
    let mut hosts = vec![ip_host];
    if bound.ip().is_loopback() {
        hosts.push(format!("localhost:{port}"));
    }
    let origins = hosts.iter().map(|h| format!("http://{h}")).collect();
    let state = AppState {
        cfg: Arc::new(cfg),
        http: reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()?,
        allowed_hosts: Arc::new(hosts),
        allowed_origins: Arc::new(origins),
        challenges: Arc::new(Mutex::new(HashMap::new())),
    };

    let api = Router::new()
        .route("/api/config", get(api_config))
        .route("/api/enrollments", post(api_enrollment))
        .route("/api/challenges", post(api_challenge))
        .route("/api/challenges/:id", get(api_challenge_result))
        .route("/api/links/suspend", post(api_suspend))
        .route("/api/operator/devices/:id", get(op_device))
        .route("/api/operator/devices/:id/revoke", post(op_revoke))
        .route("/api/operator/audit/verify", get(op_audit_verify))
        .route("/api/operator/audit/tail", get(op_audit_tail))
        .route(
            "/api/operator/checkpoints",
            get(op_checkpoints).post(op_checkpoint_new),
        )
        .fallback(|| async {
            ConsoleError::new(StatusCode::NOT_FOUND, "not_found", "Unknown endpoint")
        })
        .route_layer(middleware::from_fn_with_state(state.clone(), guard));

    Ok(Router::new()
        .route(
            "/",
            get(|| async { asset(INDEX_HTML, "text/html; charset=utf-8") }),
        )
        .route(
            "/static/app.js",
            get(|| async { asset(APP_JS, "text/javascript; charset=utf-8") }),
        )
        .route(
            "/static/app.css",
            get(|| async { asset(APP_CSS, "text/css; charset=utf-8") }),
        )
        .merge(api)
        .layer(middleware::from_fn_with_state(state.clone(), host_guard))
        .layer(middleware::from_fn(security_headers))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state))
}

/// Bind and serve until the process exits.
pub async fn serve(cfg: ConsoleConfig, bind: SocketAddr) -> anyhow::Result<()> {
    check_loopback(&bind)?;
    let listener = tokio::net::TcpListener::bind(bind).await?;
    let bound = listener.local_addr()?;
    let app = router(cfg, bound)?;
    println!("aegis-partner-console listening on http://{bound}");
    axum::serve(listener, app).await?;
    Ok(())
}

fn asset(body: &'static str, ctype: &'static str) -> Response {
    ([(header::CONTENT_TYPE, ctype)], body).into_response()
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
             connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    res
}

/// Every request, including static assets: the Host must be the console's own loopback
/// address (DNS rebinding defense).
async fn host_guard(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let host_ok = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|h| st.allowed_hosts.iter().any(|a| a.eq_ignore_ascii_case(h)))
        .unwrap_or(false);
    if !host_ok {
        return ConsoleError::forbidden("host_rejected", "Host is not the console origin")
            .into_response();
    }
    next.run(req).await
}

/// `/api/` requests: CSRF header, Origin and Sec-Fetch-Site checks, JSON content type on
/// state-changing requests.
async fn guard(State(st): State<AppState>, req: Request, next: Next) -> Response {
    if let Err(e) = check_api_request(&st, req.method(), req.headers()) {
        return e.into_response();
    }
    next.run(req).await
}

fn check_api_request(st: &AppState, method: &Method, h: &HeaderMap) -> Result<(), ConsoleError> {
    if h.get(CSRF_HEADER).and_then(|v| v.to_str().ok()) != Some("1") {
        return Err(ConsoleError::forbidden(
            "csrf_header_missing",
            "The X-AEGIS-Console header is required",
        ));
    }
    if let Some(origin) = h.get(header::ORIGIN) {
        let ok = origin
            .to_str()
            .map(|o| st.allowed_origins.iter().any(|a| a.eq_ignore_ascii_case(o)))
            .unwrap_or(false);
        if !ok {
            return Err(ConsoleError::forbidden(
                "origin_rejected",
                "Origin is not the console origin",
            ));
        }
    }
    if let Some(site) = h.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        if site != "same-origin" && site != "none" {
            return Err(ConsoleError::forbidden(
                "origin_rejected",
                "Cross-site request refused",
            ));
        }
    }
    if method != Method::GET && method != Method::HEAD {
        let json_ct = h
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|c| c.starts_with("application/json"))
            .unwrap_or(false);
        if !json_ct {
            return Err(ConsoleError::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "json_required",
                "State-changing requests must be application/json",
            ));
        }
    }
    Ok(())
}

// =========================================================================================
// Helpers
// =========================================================================================

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn parse<T: DeserializeOwned>(b: &Bytes) -> Result<T, ConsoleError> {
    serde_json::from_slice(b).map_err(|_| ConsoleError::bad("Malformed request body"))
}

fn hex16(s: &str, what: &str) -> Result<String, ConsoleError> {
    let ok = s.len() == 32 && s.chars().all(|c| c.is_ascii_hexdigit());
    if !ok {
        return Err(ConsoleError::bad(format!(
            "{what} must be 32 hexadecimal characters"
        )));
    }
    Ok(s.to_lowercase())
}

impl AppState {
    fn partner(&self, name: &str) -> Result<&PartnerCred, ConsoleError> {
        self.cfg
            .partners
            .iter()
            .find(|p| p.name == name)
            .ok_or_else(|| ConsoleError::bad("Unknown synthetic partner"))
    }

    fn partner_name(&self, id_hex: &str) -> Option<String> {
        self.cfg
            .partners
            .iter()
            .find(|p| p.partner_id_hex == id_hex)
            .map(|p| p.name.clone())
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        token: &Secret,
        body: Option<Value>,
    ) -> Result<(u16, Value), ConsoleError> {
        let mut rb = self
            .http
            .request(method, format!("{}{}", self.cfg.base_url, path))
            .bearer_auth(token.expose());
        if let Some(b) = body {
            rb = rb.json(&b);
        }
        let r = rb.send().await.map_err(|_| {
            ConsoleError::new(
                StatusCode::BAD_GATEWAY,
                "backend_unreachable",
                "The backend did not answer",
            )
        })?;
        let s = r.status().as_u16();
        Ok((s, r.json::<Value>().await.unwrap_or(Value::Null)))
    }

    async fn admin(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<(u16, Value), ConsoleError> {
        let token = self.cfg.admin_token.clone();
        self.call(method, path, &token, body).await
    }
}

// =========================================================================================
// Partner endpoints
// =========================================================================================

async fn api_config(State(st): State<AppState>) -> ApiResult {
    Ok(Json(json!({
        "accepted_profiles": st.cfg.accepted_profiles,
        "demo_profile_accepted": st.cfg.accepted_profiles.iter().any(|p| p == PROFILE_DEMO),
        "partners": st.cfg.partners.iter().map(|p| json!({
            "name": p.name, "partner_id_hex": p.partner_id_hex,
        })).collect::<Vec<_>>(),
        "pinned_kid": st.cfg.pin.kid,
        "issuer": st.cfg.pin.issuer,
        "backend_base_url": st.cfg.base_url,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollReq {
    partner: String,
    user_id_hex: String,
}

async fn api_enrollment(State(st): State<AppState>, body: Bytes) -> ApiResult {
    let r: EnrollReq = parse(&body)?;
    let user = hex16(&r.user_id_hex, "User id")?;
    let p = st.partner(&r.partner)?.clone();
    let (s, v) = st
        .call(
            reqwest::Method::POST,
            "/v1/enrollments",
            &p.token,
            Some(json!({ "user_id_hex": user })),
        )
        .await?;
    if s != 200 {
        return Err(ConsoleError::backend(s, &v));
    }
    Ok(Json(json!({
        "partner": p.name,
        "user_id_hex": user,
        "enrollment_code": v["enrollment_code"],
        "expires_at_ms": v["expires_at_ms"],
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeReq {
    partner: String,
    user_id_hex: String,
    device_id_hex: String,
    intent_type: String,
    party: String,
    #[serde(default)]
    amount_minor_units: Option<i64>,
    #[serde(default)]
    currency: Option<String>,
}

async fn api_challenge(State(st): State<AppState>, body: Bytes) -> ApiResult {
    let r: ChallengeReq = parse(&body)?;
    let user = hex16(&r.user_id_hex, "User id")?;
    let device = hex16(&r.device_id_hex, "Device id")?;
    let p = st.partner(&r.partner)?.clone();
    let mut req = json!({
        "user_id_hex": user,
        "device_id_hex": device,
        "intent_type": r.intent_type,
        "party": r.party,
    });
    let requested_amount = match (r.amount_minor_units, r.currency) {
        (None, None) => None,
        (Some(a), Some(c)) => {
            req["amount"] = json!({ "currency": c, "value_minor_units": a });
            Some(Money {
                currency: c,
                value_minor_units: a,
            })
        }
        _ => return Err(ConsoleError::bad("Amount and currency go together")),
    };
    let (s, v) = st
        .call(
            reqwest::Method::POST,
            "/v1/challenges/request",
            &p.token,
            Some(req),
        )
        .await?;
    match s {
        200 => {}
        404 => {
            return Err(ConsoleError::new(
                StatusCode::NOT_FOUND,
                "challenge_refused",
                "Enrollment authorization refused. The backend has no active link for this partner, user and device. A revoked device, a suspended link and an unknown device all give the same answer.",
            )
            .with_backend(s))
        }
        400 => {
            return Err(ConsoleError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "The backend rejected the intent fields",
            )
            .with_backend(s))
        }
        _ => return Err(ConsoleError::backend(s, &v)),
    }
    // Independent checks on the canonical bytes. The backend display field is ignored.
    let canonical = v["canonical_b64"]
        .as_str()
        .and_then(|c| Base64::decode_vec(c).ok())
        .ok_or_else(|| inconsistent("canonical bytes missing"))?;
    let ch = Challenge::decode(&canonical).map_err(|_| inconsistent("canonical bytes invalid"))?;
    ch.intent
        .check_display()
        .map_err(|_| inconsistent("display contradicts signed fields"))?;
    let cid = hex::encode(ch.challenge_id.0);
    if Some(cid.as_str()) != v["challenge_id_hex"].as_str()
        || hex::encode(ch.partner_id.0) != p.partner_id_hex
        || hex::encode(ch.user_id.0) != user
        || hex::encode(ch.device_id.0) != device
    {
        return Err(inconsistent(
            "canonical bytes do not match this partner, user and device",
        ));
    }
    // The decoded intent must be exactly what this console requested: intent type, amount
    // (value and currency), party, no extra scope, and the display derived from those
    // requested fields. A proxy or backend that rewrote the request is refused here, before
    // anything is retained, so no assertion over the rewritten intent can ever be shown as
    // a decision.
    if !intent_matches_request(&ch.intent, &r.intent_type, requested_amount, &r.party) {
        return Err(inconsistent(
            "the backend challenge does not match the requested intent",
        ));
    }
    let amount = match &ch.intent.amount {
        Some(m) => json!({
            "currency": m.currency,
            "value_minor_units": m.value_minor_units,
            "formatted": format_money(m).unwrap_or_default(),
        }),
        None => Value::Null,
    };
    let intent = json!({
        "intent_type": ch.intent.intent_type.as_str(),
        "title": ch.intent.display.title,
        "body": ch.intent.display.body,
        "party": ch.intent.party,
        "amount": amount,
    });
    let out = json!({
        "state": "pending",
        "partner": p.name,
        "challenge_id_hex": cid,
        "user_id_hex": user,
        "device_id_hex": device,
        "issued_at_ms": ch.issued_at,
        "expires_at_ms": ch.expires_at,
        "intent": intent,
        "enrollment_authorization": "authorized",
        "source": "decoded by the console from the canonical challenge bytes",
    });
    let mut map = st.challenges.lock().map_err(|_| {
        ConsoleError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "State lock")
    })?;
    if map.len() >= MAX_RETAINED_CHALLENGES {
        if let Some(oldest) = map
            .iter()
            .min_by_key(|(_, r)| r.issued_at_ms)
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
    }
    map.insert(
        (p.name.clone(), cid),
        Retained {
            partner: p.name.clone(),
            canonical,
            user_id_hex: user,
            device_id_hex: device,
            issued_at_ms: ch.issued_at,
            expires_at_ms: ch.expires_at,
            intent,
            evaluation: None,
        },
    );
    Ok(Json(out))
}

/// True only when `got` equals the intent built from the requested fields with
/// `Intent::derived` (which uses `derive_display`). Any derivation failure is a mismatch.
pub fn intent_matches_request(
    got: &Intent,
    intent_type: &str,
    amount: Option<Money>,
    party: &str,
) -> bool {
    match Intent::derived(
        IntentType(intent_type.to_string()),
        amount,
        Some(party.to_string()),
    ) {
        Ok(want) => want == *got,
        Err(_) => false,
    }
}

fn inconsistent(why: &str) -> ConsoleError {
    ConsoleError::new(
        StatusCode::BAD_GATEWAY,
        "backend_challenge_inconsistent",
        format!("Challenge not retained: {why}"),
    )
}

#[derive(Deserialize)]
struct PartnerQuery {
    partner: String,
}

async fn api_challenge_result(
    State(st): State<AppState>,
    AxPath(id): AxPath<String>,
    Query(q): Query<PartnerQuery>,
) -> ApiResult {
    let cid = hex16(&id, "Challenge id")?;
    let p = st.partner(&q.partner)?.clone();
    let key = (p.name.clone(), cid.clone());

    let retained = {
        let map = st.challenges.lock().map_err(|_| {
            ConsoleError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "State lock")
        })?;
        map.get(&key).map(|r| {
            (
                r.canonical.clone(),
                r.expires_at_ms,
                r.evaluation.clone(),
                r.intent.clone(),
                r.user_id_hex.clone(),
                r.device_id_hex.clone(),
                r.issued_at_ms,
            )
        })
    };
    let path = format!("/v1/challenges/{cid}/assertion");
    let Some((canonical, expires_at_ms, cached, intent, user, device, issued)) = retained else {
        // Not issued by this partner through this console. Ask the backend with this
        // partner's own token anyway, to show its isolation answer. No labels are computed
        // because the console holds no canonical bytes for this partner and challenge.
        let (s, _) = st.call(reqwest::Method::GET, &path, &p.token, None).await?;
        return Err(ConsoleError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!(
                "No challenge with this id for {}. The backend answered HTTP {s} for this partner.",
                p.name
            ),
        )
        .with_backend(s));
    };
    let base = json!({
        "partner": p.name,
        "challenge_id_hex": cid,
        "user_id_hex": user,
        "device_id_hex": device,
        "issued_at_ms": issued,
        "expires_at_ms": expires_at_ms,
        "intent": intent,
        "accepted_profiles": st.cfg.accepted_profiles,
    });
    if let Some(ev) = cached {
        return Ok(Json(decided(base, &ev, now_ms())));
    }
    let (s, v) = st.call(reqwest::Method::GET, &path, &p.token, None).await?;
    match s {
        200 => {}
        409 => {
            let now = now_ms();
            let mut out = base;
            out["state"] = json!(if now >= expires_at_ms {
                "expired_undecided"
            } else {
                "pending"
            });
            out["now_ms"] = json!(now);
            return Ok(Json(out));
        }
        404 => {
            return Err(ConsoleError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "The backend no longer returns this challenge for this partner",
            )
            .with_backend(s))
        }
        _ => return Err(ConsoleError::backend(s, &v)),
    }
    let jws = v["assertion_jws"]
        .as_str()
        .ok_or_else(|| ConsoleError::backend(s, &v))?;
    let now = now_ms();
    let ev = evaluate(
        jws,
        &canonical,
        &p.partner_id_hex,
        &cid,
        &st.cfg.pin,
        &st.cfg.accepted_profiles,
        now,
    );
    if let Ok(mut map) = st.challenges.lock() {
        if let Some(r) = map.get_mut(&key) {
            if r.partner == p.name {
                r.evaluation = Some(ev.clone());
            }
        }
    }
    Ok(Json(decided(base, &ev, now)))
}

pub const DECISION_EXPIRED_NOTE: &str = "assertion expired, decision no longer current";

/// A decided result. A cached evaluation is never re-labelled: the cryptographic results
/// stay as they were computed. The signed assertion expiry is shown next to them, and once
/// `now_ms >= expires_at` the decision is marked as no longer current.
pub fn decided(mut base: Value, ev: &Evaluation, now_ms: u64) -> Value {
    base["state"] = json!("decided");
    base["evaluation"] = serde_json::to_value(ev).unwrap_or(Value::Null);
    base["now_ms"] = json!(now_ms);
    match &ev.signed {
        Some(s) => {
            let expired = now_ms >= s.expires_at;
            base["assertion_expires_at_ms"] = json!(s.expires_at);
            base["assertion_expired"] = json!(expired);
            base["decision_currency"] = json!(if expired {
                DECISION_EXPIRED_NOTE
            } else {
                "current"
            });
        }
        None => {
            base["assertion_expires_at_ms"] = Value::Null;
            base["assertion_expired"] = Value::Null;
            base["decision_currency"] = Value::Null;
        }
    }
    base
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SuspendReq {
    partner: String,
    device_id_hex: String,
}

async fn api_suspend(State(st): State<AppState>, body: Bytes) -> ApiResult {
    let r: SuspendReq = parse(&body)?;
    let device = hex16(&r.device_id_hex, "Device id")?;
    let p = st.partner(&r.partner)?.clone();
    let (s, v) = st
        .call(
            reqwest::Method::POST,
            &format!("/v1/links/{device}/suspend"),
            &p.token,
            None,
        )
        .await?;
    match s {
        200 => Ok(Json(json!({
            "partner": p.name, "device_id_hex": device, "link_status": "suspended",
        }))),
        404 => Err(ConsoleError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "This partner has no active link to that device",
        )
        .with_backend(s)),
        _ => Err(ConsoleError::backend(s, &v)),
    }
}

// =========================================================================================
// Local demo operator endpoints (admin token, server side only)
// =========================================================================================

#[derive(Deserialize)]
struct AdminLink {
    partner_id_hex: String,
    status: String,
    updated_at_ms: i64,
}

#[derive(Deserialize)]
struct AdminDevice {
    device_id_hex: String,
    user_id_hex: String,
    status: String,
    enrolled_at_ms: i64,
    revoked_at_ms: Option<i64>,
    revocation_reason: Option<String>,
    hardware_assurance: String,
    links: Vec<AdminLink>,
}

async fn op_device(State(st): State<AppState>, AxPath(id): AxPath<String>) -> ApiResult {
    let did = hex16(&id, "Device id")?;
    let (s, v) = st
        .admin(
            reqwest::Method::GET,
            &format!("/v1/admin/devices/{did}"),
            None,
        )
        .await?;
    match s {
        200 => {}
        404 => {
            return Err(ConsoleError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "No device with this id",
            )
            .with_backend(s))
        }
        _ => return Err(ConsoleError::backend(s, &v)),
    }
    let d: AdminDevice = serde_json::from_value(v).map_err(|_| {
        ConsoleError::new(
            StatusCode::BAD_GATEWAY,
            "backend_error",
            "Unexpected device status shape",
        )
    })?;
    Ok(Json(json!({
        "device_id_hex": d.device_id_hex,
        "user_id_hex": d.user_id_hex,
        "lifecycle_state": d.status,
        "enrolled_at_ms": d.enrolled_at_ms,
        "revoked_at_ms": d.revoked_at_ms,
        "revocation_reason": d.revocation_reason,
        "hardware_assurance": d.hardware_assurance,
        "links": d.links.iter().map(|l| json!({
            "partner": st.partner_name(&l.partner_id_hex),
            "partner_id_hex": l.partner_id_hex,
            "status": l.status,
            "updated_at_ms": l.updated_at_ms,
        })).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeReq {
    reason: String,
}

async fn op_revoke(
    State(st): State<AppState>,
    AxPath(id): AxPath<String>,
    body: Bytes,
) -> ApiResult {
    let did = hex16(&id, "Device id")?;
    let r: RevokeReq = parse(&body)?;
    let reason = r.reason.trim().to_string();
    if reason.is_empty() || reason.chars().count() > 64 || reason.chars().any(char::is_control) {
        return Err(ConsoleError::bad(
            "Reason must be 1 to 64 printable characters",
        ));
    }
    let (s, v) = st
        .admin(
            reqwest::Method::POST,
            &format!("/v1/admin/devices/{did}/revoke"),
            Some(json!({ "reason": reason })),
        )
        .await?;
    match s {
        200 => Ok(Json(json!({
            "device_id_hex": did,
            "lifecycle_state": "revoked",
            "revoked_at_ms": v["revoked_at_ms"],
        }))),
        404 => Err(ConsoleError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "Unknown or already revoked device",
        )
        .with_backend(s)),
        _ => Err(ConsoleError::backend(s, &v)),
    }
}

async fn op_audit_verify(State(st): State<AppState>) -> ApiResult {
    let (s, v) = st
        .admin(reqwest::Method::GET, "/v1/admin/audit/verify", None)
        .await?;
    if s != 200 {
        return Err(ConsoleError::backend(s, &v));
    }
    Ok(Json(json!({
        "valid": v["valid"],
        "entries": v["entries"],
        "head_hex": v["head_hex"],
        "first_invalid_index": v["first_invalid_index"],
        "problem": v["problem"],
        "note": "Chain recomputed by the backend from genesis. Truncation of the tail is only detectable against a retained checkpoint.",
    })))
}

#[derive(Deserialize)]
struct TailQuery {
    limit: Option<u32>,
}

async fn op_audit_tail(State(st): State<AppState>, Query(q): Query<TailQuery>) -> ApiResult {
    let limit = q.limit.unwrap_or(10).clamp(1, 50);
    let (s, v) = st
        .admin(
            reqwest::Method::GET,
            &format!("/v1/admin/audit/tail?limit={limit}"),
            None,
        )
        .await?;
    if s != 200 {
        return Err(ConsoleError::backend(s, &v));
    }
    let records: Vec<Value> = v["records"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|r| {
                    let event = r["event_b64"]
                        .as_str()
                        .and_then(|e| Base64::decode_vec(e).ok())
                        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                        .unwrap_or(Value::Null);
                    json!({
                        "idx": r["idx"],
                        "event_type": r["event_type"],
                        "recorded_at_ms": r["recorded_at_ms"],
                        "chain_head_hex": r["chain_head_hex"],
                        "event": event,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Json(json!({
        "current_chain_head_hex": v["current_chain_head_hex"],
        "records": records,
    })))
}

async fn op_checkpoint_new(State(st): State<AppState>, _body: Bytes) -> ApiResult {
    let (s, v) = st
        .admin(reqwest::Method::GET, "/v1/admin/audit/checkpoint", None)
        .await?;
    if s != 200 {
        return Err(ConsoleError::backend(s, &v));
    }
    let cp: SignedCheckpoint = serde_json::from_value(v).map_err(|_| {
        ConsoleError::new(
            StatusCode::BAD_GATEWAY,
            "backend_error",
            "Unexpected checkpoint shape",
        )
    })?;
    if let Err(why) = verify_checkpoint(&cp, &st.cfg.pin.key, &st.cfg.pin.kid) {
        return Err(ConsoleError::new(
            StatusCode::BAD_GATEWAY,
            "checkpoint_untrusted",
            format!("Checkpoint not retained: {why}"),
        ));
    }
    let name = format!("checkpoint-{:010}-{}.json", cp.index, cp.time_ms);
    let path = st.cfg.state_dir.join(&name);
    write_private(&path, &serde_json::to_vec_pretty(&cp).unwrap_or_default()).map_err(|_| {
        ConsoleError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "state_write_failed",
            "Could not write the checkpoint to the console state directory",
        )
    })?;
    Ok(Json(json!({
        "retained_as": name,
        "index": cp.index,
        "head_hex": cp.head_hex,
        "time_ms": cp.time_ms,
        "kid": cp.kid,
        "signature": "pass",
    })))
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

async fn op_checkpoints(State(st): State<AppState>) -> ApiResult {
    let mut files: Vec<(String, PathBuf)> = std::fs::read_dir(&st.cfg.state_dir)
        .map(|rd| {
            rd.filter_map(Result::ok)
                .filter_map(|e| {
                    let n = e.file_name().to_string_lossy().to_string();
                    (n.starts_with("checkpoint-") && n.ends_with(".json")).then(|| (n, e.path()))
                })
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files.reverse();
    files.truncate(20);
    let mut out = Vec::new();
    for (name, path) in files {
        let cp: Option<SignedCheckpoint> = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        let Some(cp) = cp else {
            out.push(
                json!({ "retained_as": name, "signature": "fail", "comparison": "unreadable" }),
            );
            continue;
        };
        let sig = verify_checkpoint(&cp, &st.cfg.pin.key, &st.cfg.pin.kid);
        let (comparison, current_head) = if sig.is_err() {
            ("not_compared", Value::Null)
        } else if cp.index == 0 {
            let g = hex::encode(HashChain::genesis_head());
            (
                if g == cp.head_hex {
                    "match"
                } else {
                    "mismatch"
                },
                json!(g),
            )
        } else {
            let (s, v) = st
                .admin(
                    reqwest::Method::GET,
                    &format!("/v1/admin/audit/entry/{}", cp.index - 1),
                    None,
                )
                .await?;
            match s {
                200 if v["chain_head_hex"] == json!(cp.head_hex) => {
                    ("match", v["chain_head_hex"].clone())
                }
                200 => ("mismatch", v["chain_head_hex"].clone()),
                404 => ("missing_entry", Value::Null),
                _ => return Err(ConsoleError::backend(s, &v)),
            }
        };
        out.push(json!({
            "retained_as": name,
            "index": cp.index,
            "time_ms": cp.time_ms,
            "head_hex": cp.head_hex,
            "signature": if sig.is_ok() { "pass" } else { "fail" },
            "signature_problem": sig.err(),
            "comparison": comparison,
            "current_head_at_index_hex": current_head,
        }));
    }
    Ok(Json(json!({ "checkpoints": out })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_parse_strictly() {
        assert_eq!(parse_profiles("strict").unwrap(), vec!["strict"]);
        assert_eq!(
            parse_profiles("strict, portfolio-demo-v1").unwrap(),
            vec!["strict", "portfolio-demo-v1"]
        );
        assert!(parse_profiles("").is_err());
        assert!(parse_profiles("strict,hardware").is_err());
    }

    #[test]
    fn loopback_only() {
        assert!(check_loopback(&"127.0.0.1:8090".parse().unwrap()).is_ok());
        assert!(check_loopback(&"[::1]:8090".parse().unwrap()).is_ok());
        assert!(check_loopback(&"0.0.0.0:8090".parse().unwrap()).is_err());
        assert!(check_loopback(&"192.168.1.10:8090".parse().unwrap()).is_err());
    }

    #[test]
    fn base_url_loopback_only() {
        assert!(check_base_url("http://127.0.0.1:8080").is_ok());
        assert!(check_base_url("http://localhost:8080/").is_ok());
        assert!(check_base_url("http://[::1]:8080").is_ok());
        assert!(check_base_url("http://example.com:8080").is_err());
        assert!(check_base_url("https://127.0.0.1:8080").is_err());
        assert!(check_base_url("http://10.0.0.1:8080").is_err());
        assert!(check_base_url("http://127.0.0.1:8080/x").is_err());
    }

    #[test]
    fn secret_debug_is_redacted() {
        assert_eq!(format!("{:?}", Secret::new("tok")), "[redacted]");
    }

    fn usd(v: i64) -> Option<Money> {
        Some(Money {
            currency: "USD".into(),
            value_minor_units: v,
        })
    }

    #[test]
    fn intent_must_equal_the_request_exactly() {
        let req = Intent::derived(
            IntentType::payment(),
            usd(2500),
            Some("Synthetic Coffee Shop".into()),
        )
        .unwrap();
        assert!(intent_matches_request(
            &req,
            "payment",
            usd(2500),
            "Synthetic Coffee Shop"
        ));
        let rewritten = [
            Intent::derived(
                IntentType::payment(),
                usd(9_999_999),
                Some("Synthetic Coffee Shop".into()),
            ),
            Intent::derived(
                IntentType::payment(),
                Some(Money {
                    currency: "EUR".into(),
                    value_minor_units: 2500,
                }),
                Some("Synthetic Coffee Shop".into()),
            ),
            Intent::derived(
                IntentType::payment(),
                usd(2500),
                Some("Attacker Ltd".into()),
            ),
            Intent::derived(
                IntentType::atm_withdrawal(),
                usd(2500),
                Some("Synthetic Coffee Shop".into()),
            ),
            Intent::derived(
                IntentType::card_unlock(),
                None,
                Some("Synthetic Coffee Shop".into()),
            ),
        ];
        for got in rewritten {
            let got = got.unwrap();
            assert!(
                !intent_matches_request(&got, "payment", usd(2500), "Synthetic Coffee Shop"),
                "{got:?}"
            );
        }
        // Same structured fields but a display that is not the derivation.
        let mut odd = req.clone();
        odd.display.body = "25.00 USD at Synthetic Coffee Shop ".into();
        assert!(!intent_matches_request(
            &odd,
            "payment",
            usd(2500),
            "Synthetic Coffee Shop"
        ));
        // Extra scope is never accepted.
        let mut extra = req.clone();
        extra.scope_extra = Some(vec![1]);
        assert!(!intent_matches_request(
            &extra,
            "payment",
            usd(2500),
            "Synthetic Coffee Shop"
        ));
        // A request that cannot be derived never matches anything.
        assert!(!intent_matches_request(
            &req,
            "payment",
            None,
            "Synthetic Coffee Shop"
        ));
    }

    fn sample_evaluation(signed: bool) -> Evaluation {
        Evaluation {
            signature_verification: Check::pass("sig"),
            contextual_verification: Check::pass("ctx"),
            enrollment_authorization: Check {
                status: "authorized",
                detail: "ok".into(),
            },
            intent_verification: Check::pass("intent"),
            signed: signed.then(|| SignedFields {
                assertion_id: "a".into(),
                hardware_assurance: "unverified".into(),
                user_verification_assurance: "os_gated_unverified".into(),
                policy_outcome: "verified".into(),
                outcome_reason: "ok_demo_profile_software_key".into(),
                demonstration_profile: PROFILE_DEMO.into(),
                issued_at: 1_000,
                expires_at: 31_000,
            }),
            payload_trusted: signed,
            demo_banner: signed,
            partner_decision: DECISION_APPROVE_DEMO.into(),
            evaluated_at_ms: 2_000,
        }
    }

    #[test]
    fn cached_decision_shows_signed_expiry_and_marks_expired() {
        let ev = sample_evaluation(true);
        let before = decided(json!({}), &ev, 30_999);
        assert_eq!(before["assertion_expires_at_ms"], 31_000);
        assert_eq!(before["assertion_expired"], false);
        assert_eq!(before["decision_currency"], "current");
        for now in [31_000, 99_000] {
            let after = decided(json!({}), &ev, now);
            assert_eq!(after["assertion_expired"], true);
            assert_eq!(after["decision_currency"], DECISION_EXPIRED_NOTE);
            assert_eq!(after["now_ms"], now);
            // The cryptographic results and the decision are not re-labelled.
            let e = &after["evaluation"];
            assert_eq!(e["signature_verification"]["status"], "pass");
            assert_eq!(e["contextual_verification"]["status"], "pass");
            assert_eq!(e["intent_verification"]["status"], "pass");
            assert_eq!(e["partner_decision"], DECISION_APPROVE_DEMO);
            assert_eq!(e["evaluated_at_ms"], 2_000);
        }
        // Without a verified signature there is no signed expiry to show.
        let none = decided(json!({}), &sample_evaluation(false), 99_000);
        assert_eq!(none["assertion_expires_at_ms"], Value::Null);
        assert_eq!(none["assertion_expired"], Value::Null);
    }

    #[test]
    fn static_text_has_no_em_dash_or_semicolon_in_ui_copy() {
        assert!(!INDEX_HTML.contains('\u{2014}'));
        assert!(!APP_JS.contains('\u{2014}'));
        // HTML text content and attributes are written without semicolons.
        assert!(!INDEX_HTML.contains(';'));
    }
}
