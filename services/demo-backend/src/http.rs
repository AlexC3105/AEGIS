//! HTTP surface: the routes of the documented wire contract and nothing more.
//!
//! Every error body is `{"error":{"code":"..."}}` without internal detail. Unknown,
//! unlinked, revoked and other-party resources share one generic 404. Bodies are capped at
//! 16 KiB and unknown JSON fields are rejected. Bearer tokens are compared as SHA-256
//! digests and never logged. Each state-changing operation runs in its own task, so a
//! client disconnect cannot cancel it between its state change and its COMMIT.

use crate::engine::{parse_tier, Caller, ChallengeReq, Engine, EnrollFields};
use crate::store::{id16, tail_records, Limiter, OpError};
use aegis_crypto_core::audit::{verify_records, AuditRecord};
use aegis_crypto_core::{DeviceState, HashChain, Money, TrustTier};
use axum::extract::{DefaultBodyLimit, FromRequest, Path, RawQuery, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{async_trait, body::Bytes, Extension, Json, Router};
use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const MAX_BODY_BYTES: usize = 16 * 1024;
/// At most this many failed-authentication audit rows per minute. Further failures are
/// counted and reported in the next row.
pub const MAX_AUTH_FAILURE_ROWS_PER_MIN: u32 = 3;

#[derive(Clone)]
pub(crate) struct AppState {
    pub engine: Arc<Engine>,
    /// (SHA-256 of token, partner id). Tokens themselves are not kept.
    pub partners: Arc<Vec<([u8; 32], [u8; 16])>>,
    pub admin_hash: [u8; 32],
    pub limiter: Arc<Mutex<Limiter>>,
    pub auth_failures: Arc<Mutex<(Instant, u32, u64)>>,
}

impl AppState {
    fn allow(&self, key: String, max: u32) -> bool {
        self.limiter
            .lock()
            .map(|mut l| l.allow(&key, max, Duration::from_secs(60)))
            .unwrap_or(false)
    }
}

// ---- errors -------------------------------------------------------------------------

pub(crate) struct ApiError(StatusCode, &'static str);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": {"code": self.1}}))).into_response()
    }
}

const BAD_REQUEST: ApiError = ApiError(StatusCode::BAD_REQUEST, "bad_request");
const UNAUTHORIZED: ApiError = ApiError(StatusCode::UNAUTHORIZED, "unauthorized");
const NOT_FOUND: ApiError = ApiError(StatusCode::NOT_FOUND, "not_found");
const RATE_LIMITED: ApiError = ApiError(StatusCode::TOO_MANY_REQUESTS, "rate_limited");

impl From<OpError> for ApiError {
    fn from(e: OpError) -> Self {
        match e {
            OpError::NotFound => NOT_FOUND,
            OpError::Unauthorized => UNAUTHORIZED,
            OpError::Invalid => ApiError(StatusCode::BAD_REQUEST, "invalid_request"),
            OpError::RateLimited => RATE_LIMITED,
            OpError::Pending => ApiError(StatusCode::CONFLICT, "pending"),
            OpError::LimitExceeded => ApiError(StatusCode::CONFLICT, "limit_exceeded"),
            OpError::Unavailable => ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            OpError::Internal(detail) => {
                tracing::error!(detail = %detail, "internal error");
                ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal")
            }
        }
    }
}

type ApiResult = Result<Json<Value>, ApiError>;

/// Run an operation to completion in its own task, independent of the client connection.
async fn run<T: Send + 'static>(
    fut: impl Future<Output = Result<T, OpError>> + Send + 'static,
) -> Result<T, ApiError> {
    match tokio::spawn(fut).await {
        Ok(r) => r.map_err(ApiError::from),
        Err(_) => Err(OpError::Internal("task failed".into()).into()),
    }
}

// ---- body extraction ----------------------------------------------------------------

pub(crate) struct Body(Bytes);

#[async_trait]
impl<S: Send + Sync> FromRequest<S> for Body {
    type Rejection = ApiError;
    async fn from_request(req: Request, state: &S) -> Result<Self, ApiError> {
        Bytes::from_request(req, state)
            .await
            .map(Body)
            .map_err(|r| {
                if r.status() == StatusCode::PAYLOAD_TOO_LARGE {
                    ApiError(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large")
                } else {
                    BAD_REQUEST
                }
            })
    }
}

fn parse<T: DeserializeOwned>(b: &Body) -> Result<T, ApiError> {
    serde_json::from_slice(&b.0).map_err(|_| BAD_REQUEST)
}

fn id(s: &str) -> Option<[u8; 16]> {
    hex::decode(s).ok()?.as_slice().try_into().ok()
}

fn body_id(s: &str) -> Result<[u8; 16], ApiError> {
    id(s).ok_or(BAD_REQUEST)
}

fn path_id(s: &str) -> Result<[u8; 16], ApiError> {
    id(s).ok_or(NOT_FOUND)
}

fn b64(s: &str) -> Option<Vec<u8>> {
    Base64::decode_vec(s)
        .or_else(|_| Base64UrlUnpadded::decode_vec(s))
        .ok()
}

/// Non-empty, at most `max` characters, no control characters.
fn bounded(s: &str, max: usize) -> Option<String> {
    let n = s.chars().count();
    (n > 0 && n <= max && !s.chars().any(char::is_control)).then(|| s.to_string())
}

fn hash32(s: &str) -> Option<[u8; 32]> {
    hex::decode(s).ok()?.as_slice().try_into().ok()
}

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

// ---- router -------------------------------------------------------------------------

pub(crate) fn router(state: AppState) -> Router {
    let partner = Router::new()
        .route("/v1/enrollments", post(issue_code))
        .route("/v1/challenges/request", post(request_challenge))
        .route("/v1/assertions/verify", post(partner_verify))
        .route("/v1/challenges/:id/assertion", get(get_assertion))
        .route("/v1/links/:device/suspend", post(suspend_link))
        .route_layer(middleware::from_fn_with_state(state.clone(), partner_auth));
    let device = Router::new()
        .route("/v1/device/challenges/pending", get(device_pending))
        .route("/v1/device/assertions", post(device_assertion))
        .route("/v1/device/revoke", post(device_revoke))
        .route_layer(middleware::from_fn_with_state(state.clone(), device_auth));
    let admin = Router::new()
        .route("/v1/admin/devices/:id/revoke", post(admin_revoke))
        .route("/v1/admin/links", post(admin_link))
        .route("/v1/admin/devices/:id", get(admin_device))
        .route("/v1/admin/audit/tail", get(audit_tail))
        .route("/v1/admin/audit/verify", get(audit_verify))
        .route("/v1/admin/audit/checkpoint", get(audit_checkpoint))
        .route("/v1/admin/audit/entry/:idx", get(audit_entry))
        .route_layer(middleware::from_fn_with_state(state.clone(), admin_auth));
    Router::new()
        .route(
            "/health",
            get(|| async { Json(json!({"status": "ok", "version": env!("CARGO_PKG_VERSION")})) }),
        )
        .route("/v1/devices/enroll", post(enroll))
        .merge(partner)
        .merge(device)
        .merge(admin)
        .fallback(|| async { NOT_FOUND })
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

// ---- authentication (runs before the body is read) ----------------------------------

#[derive(Clone, Copy)]
struct PartnerAuth([u8; 16]);
#[derive(Clone, Copy)]
struct DeviceAuth([u8; 16]);

fn bearer(h: &HeaderMap) -> Result<&str, ApiError> {
    h.get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .filter(|t| !t.is_empty() && t.len() <= 512)
        .ok_or(UNAUTHORIZED)
}

/// Bounded failed-authentication audit: at most a few rows per minute.
async fn auth_failed(st: &AppState, event: &'static str) -> ApiError {
    let write = st
        .auth_failures
        .lock()
        .map(|mut w| {
            if w.0.elapsed() >= Duration::from_secs(60) {
                *w = (Instant::now(), 0, w.2);
            }
            if w.1 < MAX_AUTH_FAILURE_ROWS_PER_MIN {
                w.1 += 1;
                Some(std::mem::take(&mut w.2))
            } else {
                w.2 += 1;
                None
            }
        })
        .unwrap_or(None);
    if let Some(suppressed) = write {
        let engine = st.engine.clone();
        let ev = json!({"reason": "invalid_credentials", "suppressed_since_last_row": suppressed});
        if run(async move { engine.audit_event(event, ev).await })
            .await
            .is_err()
        {
            tracing::warn!("failed-auth audit write failed");
        }
    }
    UNAUTHORIZED
}

async fn partner_auth(
    State(st): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let h = sha(bearer(req.headers())?.as_bytes());
    let mut found = None;
    for (th, pid) in st.partners.iter() {
        if ct_eq(th, &h) {
            found = Some(*pid);
        }
    }
    let Some(pid) = found else {
        return Err(auth_failed(&st, "partner_auth_failed").await);
    };
    req.extensions_mut().insert(PartnerAuth(pid));
    Ok(next.run(req).await)
}

async fn device_auth(
    State(st): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let token = bearer(req.headers())?;
    let Some(did) = st.engine.device_for_token(token).await? else {
        return Err(auth_failed(&st, "device_auth_failed").await);
    };
    req.extensions_mut().insert(DeviceAuth(did));
    Ok(next.run(req).await)
}

async fn admin_auth(
    State(st): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    if !ct_eq(&st.admin_hash, &sha(bearer(req.headers())?.as_bytes())) {
        return Err(auth_failed(&st, "admin_auth_failed").await);
    }
    Ok(next.run(req).await)
}

// ---- enrollment ---------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserBody {
    user_id_hex: String,
}

async fn issue_code(
    State(st): State<AppState>,
    Extension(PartnerAuth(pid)): Extension<PartnerAuth>,
    body: Body,
) -> ApiResult {
    let b: UserBody = parse(&body)?;
    let user = body_id(&b.user_id_hex)?;
    if !st.allow(format!("code:{}", hex::encode(pid)), 60) {
        return Err(RATE_LIMITED);
    }
    let e = st.engine.clone();
    let (code, exp) = run(async move { e.issue_enrollment_code(pid, user).await }).await?;
    Ok(Json(
        json!({"enrollment_code": code, "user_id_hex": hex::encode(user), "expires_at_ms": exp}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollBody {
    #[allow(dead_code)]
    enrollment_code: String,
    user_id_hex: String,
    public_key_b64: String,
    pop_signature_der_b64: String,
    claimed: ClaimedBody,
    #[serde(default)]
    attestation_evidence_b64: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimedBody {
    os_tier: String,
    attestation_ok: bool,
    rooted_jailbroken_flag: bool,
    app_version: String,
    app_build_hash_hex: String,
}

fn enroll_fields(raw: Value) -> Option<EnrollFields> {
    let b: EnrollBody = serde_json::from_value(raw).ok()?;
    // Attestation evidence is accepted for wire compatibility, bounded, and not evaluated.
    if let Some(a) = &b.attestation_evidence_b64 {
        if b64(a)?.len() > 8192 {
            return None;
        }
    }
    hash32(&b.claimed.app_build_hash_hex)?;
    Some(EnrollFields {
        user: id(&b.user_id_hex)?,
        public_key: b64(&b.public_key_b64)?,
        pop_der: b64(&b.pop_signature_der_b64)?,
        os_tier: parse_tier(&b.claimed.os_tier)?,
        secure_hw: b.claimed.attestation_ok,
        rooted: b.claimed.rooted_jailbroken_flag,
        app_version: bounded(&b.claimed.app_version, 64)?,
    })
}

/// No bearer: the code authorizes. Every failure is a generic 401. Any request naming a
/// valid unused code burns it, even when the rest of the body is invalid.
async fn enroll(State(st): State<AppState>, body: Body) -> ApiResult {
    let raw: Value = serde_json::from_slice(&body.0).map_err(|_| UNAUTHORIZED)?;
    let code = raw
        .get("enrollment_code")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty() && c.len() <= 128)
        .ok_or(UNAUTHORIZED)?
        .to_string();
    let fields = enroll_fields(raw).ok_or("malformed");
    let e = st.engine.clone();
    let (device, user, token, at) = run(async move { e.enroll(&code, fields).await }).await?;
    Ok(Json(json!({
        "device_id_hex": hex::encode(device), "user_id_hex": hex::encode(user),
        "device_token": token, "hardware_assurance": "unverified",
        "trust_tier_at_enroll": "unverified", "enrolled_at_ms": at,
    })))
}

// ---- challenges ---------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MoneyBody {
    currency: String,
    value_minor_units: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeBody {
    user_id_hex: String,
    device_id_hex: String,
    intent_type: String,
    #[serde(default)]
    amount: Option<MoneyBody>,
    party: String,
}

async fn request_challenge(
    State(st): State<AppState>,
    Extension(PartnerAuth(pid)): Extension<PartnerAuth>,
    body: Body,
) -> ApiResult {
    let b: ChallengeBody = parse(&body)?;
    if !st.allow(format!("challenge:{}", hex::encode(pid)), 60) {
        return Err(RATE_LIMITED);
    }
    let req = ChallengeReq {
        user: body_id(&b.user_id_hex)?,
        device: body_id(&b.device_id_hex)?,
        intent_type: b.intent_type,
        amount: b.amount.map(|m| Money {
            currency: m.currency,
            value_minor_units: m.value_minor_units,
        }),
        party: b.party,
    };
    let e = st.engine.clone();
    let i = run(async move { e.issue_challenge(pid, req).await }).await?;
    let c = &i.challenge;
    Ok(Json(json!({
        "challenge_id_hex": hex::encode(c.challenge_id.0),
        "partner_id_hex": hex::encode(c.partner_id.0),
        "canonical_b64": Base64::encode_string(&i.canonical),
        "transcript_digest_hex": hex::encode(c.transcript_digest()),
        "nonce_b64u": Base64UrlUnpadded::encode_string(&c.nonce),
        "issued_at_ms": c.issued_at,
        "expires_at_ms": c.expires_at,
        "display": {"title": c.intent.display.title, "body": c.intent.display.body},
    })))
}

async fn get_assertion(
    State(st): State<AppState>,
    Extension(PartnerAuth(pid)): Extension<PartnerAuth>,
    Path(cid): Path<String>,
) -> ApiResult {
    let jws = st.engine.assertion_for(pid, path_id(&cid)?).await?;
    Ok(Json(json!({"assertion_jws": jws})))
}

async fn suspend_link(
    State(st): State<AppState>,
    Extension(PartnerAuth(pid)): Extension<PartnerAuth>,
    Path(did): Path<String>,
) -> ApiResult {
    let did = path_id(&did)?;
    let e = st.engine.clone();
    run(async move { e.suspend_link(pid, did).await }).await?;
    Ok(Json(
        json!({"partner_id_hex": hex::encode(pid), "device_id_hex": hex::encode(did), "status": "suspended"}),
    ))
}

// ---- verification -------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StateBody {
    os_tier: String,
    attestation_ok: bool,
    rooted_jailbroken_flag: bool,
    app_version: String,
    app_build_hash_hex: String,
    trust_tier_at_enroll: String,
}

impl StateBody {
    fn into_state(self) -> Result<DeviceState, ApiError> {
        Ok(DeviceState {
            os_tier: parse_tier(&self.os_tier).ok_or(BAD_REQUEST)?,
            attestation_ok: self.attestation_ok,
            rooted_jailbroken_flag: self.rooted_jailbroken_flag,
            app_version: bounded(&self.app_version, 64).ok_or(BAD_REQUEST)?,
            app_build_hash: hash32(&self.app_build_hash_hex).ok_or(BAD_REQUEST)?,
            trust_tier_at_enroll: TrustTier(
                bounded(&self.trust_tier_at_enroll, 32).ok_or(BAD_REQUEST)?,
            ),
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyBody {
    challenge_id_hex: String,
    signature_der_b64: String,
    device_state: StateBody,
    /// Accepted for wire compatibility. Attestation is not evaluated in this edition.
    #[serde(default)]
    attestation_b64: Option<String>,
}

async fn verify(
    st: &AppState,
    caller: Caller,
    b: VerifyBody,
) -> Result<aegis_crypto_core::TrustAssertion, ApiError> {
    let cid = body_id(&b.challenge_id_hex)?;
    let sig = b64(&b.signature_der_b64).ok_or(BAD_REQUEST)?;
    if let Some(a) = &b.attestation_b64 {
        b64(a).ok_or(BAD_REQUEST)?;
    }
    let ds = b.device_state.into_state()?;
    let key = match caller {
        Caller::Partner(p) => format!("verify:p:{}", hex::encode(p)),
        Caller::Device(d) => format!("verify:d:{}", hex::encode(d)),
    };
    if !st.allow(key, 600) {
        return Err(RATE_LIMITED);
    }
    let e = st.engine.clone();
    run(async move { e.verify(caller, cid, &sig, &ds).await }).await
}

async fn partner_verify(
    State(st): State<AppState>,
    Extension(PartnerAuth(pid)): Extension<PartnerAuth>,
    body: Body,
) -> ApiResult {
    let a = verify(&st, Caller::Partner(pid), parse(&body)?).await?;
    Ok(Json(json!({
        "assertion_jws": a.compact,
        "outcome": a.payload.outcome.as_str(),
        "outcome_reason": a.payload.outcome_reason,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceAssertionBody {
    challenge_id_hex: String,
    signature_der_b64: String,
    device_state: StateBody,
}

async fn device_assertion(
    State(st): State<AppState>,
    Extension(DeviceAuth(did)): Extension<DeviceAuth>,
    body: Body,
) -> ApiResult {
    let b: DeviceAssertionBody = parse(&body)?;
    let vb = VerifyBody {
        challenge_id_hex: b.challenge_id_hex,
        signature_der_b64: b.signature_der_b64,
        device_state: b.device_state,
        attestation_b64: None,
    };
    let a = verify(&st, Caller::Device(did), vb).await?;
    Ok(Json(json!({"assertion_jws": a.compact})))
}

async fn device_pending(
    State(st): State<AppState>,
    Extension(DeviceAuth(did)): Extension<DeviceAuth>,
) -> ApiResult {
    let items: Vec<Value> = st
        .engine
        .pending(did)
        .await?
        .into_iter()
        .map(|(cid, pid, canonical, exp)| {
            json!({
                "challenge_id_hex": hex::encode(cid), "partner_id_hex": hex::encode(pid),
                "canonical_b64": Base64::encode_string(&canonical),
                "transcript_digest_hex": hex::encode(sha(&canonical)), "expires_at_ms": exp,
            })
        })
        .collect();
    Ok(Json(Value::Array(items)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceRevokeBody {
    issued_at_ms: u64,
    signature_der_b64: String,
}

async fn device_revoke(
    State(st): State<AppState>,
    Extension(DeviceAuth(did)): Extension<DeviceAuth>,
    body: Body,
) -> ApiResult {
    let b: DeviceRevokeBody = parse(&body)?;
    let sig = b64(&b.signature_der_b64).ok_or(UNAUTHORIZED)?;
    if !st.allow(format!("revoke:{}", hex::encode(did)), 10) {
        return Err(RATE_LIMITED);
    }
    let e = st.engine.clone();
    let at = run(async move { e.revoke_by_device(did, b.issued_at_ms, &sig).await }).await?;
    Ok(Json(json!({"revoked_at_ms": at})))
}

// ---- admin --------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeBody {
    reason: String,
}

async fn admin_revoke(
    State(st): State<AppState>,
    Path(did): Path<String>,
    body: Body,
) -> ApiResult {
    let did = path_id(&did)?;
    let b: RevokeBody = parse(&body)?;
    let reason = bounded(&b.reason, 64).ok_or(BAD_REQUEST)?;
    let e = st.engine.clone();
    let at = run(async move { e.revoke_by_admin(did, &reason).await }).await?;
    Ok(Json(
        json!({"device_id_hex": hex::encode(did), "revoked_at_ms": at}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkBody {
    partner_id_hex: String,
    device_id_hex: String,
}

async fn admin_link(State(st): State<AppState>, body: Body) -> ApiResult {
    let b: LinkBody = parse(&body)?;
    let (pid, did) = (body_id(&b.partner_id_hex)?, body_id(&b.device_id_hex)?);
    if !st.partners.iter().any(|(_, p)| *p == pid) {
        return Err(NOT_FOUND);
    }
    if !st.allow("admin-links".into(), 60) {
        return Err(RATE_LIMITED);
    }
    let e = st.engine.clone();
    run(async move { e.provision_link(pid, did).await }).await?;
    Ok(Json(
        json!({"partner_id_hex": hex::encode(pid), "device_id_hex": hex::encode(did), "status": "active"}),
    ))
}

async fn admin_device(State(st): State<AppState>, Path(did): Path<String>) -> ApiResult {
    let did = path_id(&did)?;
    let r = &st.engine.reader;
    #[allow(clippy::type_complexity)]
    let d: Option<(Vec<u8>, i64, Option<i64>, Option<String>, String)> = sqlx::query_as(
        "SELECT user_id, enrolled_at_ms, revoked_at_ms, revocation_reason, hardware_assurance
         FROM devices WHERE device_id = ?",
    )
    .bind(did.as_slice())
    .fetch_optional(r)
    .await
    .map_err(OpError::from)?;
    let (user, enrolled, revoked, reason, hw) = d.ok_or(NOT_FOUND)?;
    let links: Vec<(Vec<u8>, String, i64, i64)> = sqlx::query_as(
        "SELECT partner_id, status, created_at_ms, updated_at_ms FROM partner_links
         WHERE device_id = ? ORDER BY created_at_ms, partner_id LIMIT 64",
    )
    .bind(did.as_slice())
    .fetch_all(r)
    .await
    .map_err(OpError::from)?;
    Ok(Json(json!({
        "device_id_hex": hex::encode(did), "user_id_hex": hex::encode(id16(&user)?),
        "status": if revoked.is_some() { "revoked" } else { "active" },
        "enrolled_at_ms": enrolled, "revoked_at_ms": revoked, "revocation_reason": reason,
        "hardware_assurance": hw,
        "links": links.into_iter().map(|(p, s, c, u)| json!({
            "partner_id_hex": hex::encode(p), "status": s, "created_at_ms": c, "updated_at_ms": u,
        })).collect::<Vec<_>>(),
    })))
}

fn record_json(r: &AuditRecord) -> Value {
    json!({
        "idx": r.idx, "event_type": r.event_type,
        "event_b64": Base64::encode_string(&r.event_bytes),
        "event_hash_hex": hex::encode(&r.event_hash),
        "chain_head_hex": hex::encode(&r.chain_head), "recorded_at_ms": r.recorded_at_ms,
    })
}

async fn audit_tail(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let limit = q
        .as_deref()
        .unwrap_or("")
        .split('&')
        .find_map(|kv| kv.strip_prefix("limit="))
        .map(|v| v.parse::<i64>().map_err(|_| BAD_REQUEST))
        .transpose()?
        .unwrap_or(50)
        .clamp(1, 1000);
    let mut conn = st.engine.reader.acquire().await.map_err(OpError::from)?;
    let records = tail_records(&mut conn, limit).await?;
    // Same statement as the records, so the head matches them (newest first).
    let head = records
        .first()
        .map(|r| hex::encode(&r.chain_head))
        .unwrap_or_else(|| hex::encode(HashChain::genesis_head()));
    Ok(Json(json!({
        "current_chain_head_hex": head,
        "records": records.iter().map(record_json).collect::<Vec<_>>(),
    })))
}

async fn audit_verify(State(st): State<AppState>) -> ApiResult {
    let report = verify_records(&st.engine.audit_records().await?);
    if !report.valid {
        tracing::error!(problem = ?report.problem, "audit chain verification failed");
    }
    Ok(Json(json!(report)))
}

async fn audit_checkpoint(State(st): State<AppState>) -> ApiResult {
    let e = st.engine.clone();
    let cp = run(async move { e.checkpoint().await }).await?;
    Ok(Json(json!(cp)))
}

async fn audit_entry(State(st): State<AppState>, Path(idx): Path<String>) -> ApiResult {
    let idx: i64 = idx.parse().ok().filter(|i| *i >= 0).ok_or(NOT_FOUND)?;
    let mut conn = st.engine.reader.acquire().await.map_err(OpError::from)?;
    let r = crate::store::record_at(&mut conn, idx)
        .await?
        .ok_or(NOT_FOUND)?;
    Ok(Json(record_json(&r)))
}
