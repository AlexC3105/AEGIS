//! Shared helpers for the demo backend security suite. Every test boots the real
//! application in process on 127.0.0.1 from a fresh `init_dev` directory in a temporary
//! directory, and talks to it over HTTP. Synthetic credentials only.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::type_complexity
)]

use aegis_crypto_core::audit::AuditRecord;
use aegis_crypto_core::ceremony::{enrollment_code_hash, enrollment_pop_input};
use aegis_crypto_core::{
    signing_input, verify_compact, AssertionExpectations, Challenge, DeviceState, OsTier,
    TrustAssertionPayload, TrustTier, TrustedKey, UserId,
};
use aegis_demo_backend::config::{init_dev, LoadedConfig};
use aegis_demo_backend::{build_app, AppContext, AppContextConfig, AssuranceProfile};
use base64ct::{Base64, Encoding};
use ed25519_dalek::VerifyingKey;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use rand_core::OsRng;
use serde_json::{json, Value};
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{Connection, SqliteConnection};
use std::path::PathBuf;
use std::time::Duration;

pub const ISSUER: &str = "aegis-local-dev";
pub const USER: &str = "00112233445566778899aabbccddeeff";
pub const USER2: &str = "ffeeddccbbaa99887766554433221100";
pub const STRICT: &[&str] = &["strict"];
pub const BOTH: &[&str] = &["strict", "portfolio-demo-v1"];

pub struct Env {
    pub tmp: tempfile::TempDir,
    pub cfg_dir: PathBuf,
    pub db_path: PathBuf,
    pub base: String,
    pub http: reqwest::Client,
    pub cfg: LoadedConfig,
    pub vk: VerifyingKey,
    pub kid: String,
    pub profile: AssuranceProfile,
}

pub struct Device {
    pub id: String,
    pub user: String,
    pub token: String,
    pub sk: SigningKey,
}

#[derive(Clone)]
pub struct Claims {
    pub os_tier: &'static str,
    pub secure_hw: bool,
    pub rooted: bool,
}

pub const HONEST: Claims = Claims {
    os_tier: "software",
    secure_hw: false,
    rooted: false,
};

pub fn pk_sec1(sk: &SigningKey) -> Vec<u8> {
    sk.verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

pub fn der(sk: &SigningKey, input: &[u8; 32]) -> String {
    let s: Signature = sk.sign(input);
    Base64::encode_string(s.to_der().as_bytes())
}

pub fn state(os_tier: OsTier, secure_hw: bool, rooted: bool, tier_at_enroll: &str) -> DeviceState {
    DeviceState {
        os_tier,
        attestation_ok: secure_hw,
        rooted_jailbroken_flag: rooted,
        app_version: "1.0.0".into(),
        app_build_hash: [0u8; 32],
        trust_tier_at_enroll: TrustTier(tier_at_enroll.into()),
    }
}

pub fn honest_state() -> DeviceState {
    state(OsTier::Software, false, false, "unverified")
}

pub fn state_json(ds: &DeviceState) -> Value {
    json!({
        "os_tier": ds.os_tier.as_str(), "attestation_ok": ds.attestation_ok,
        "rooted_jailbroken_flag": ds.rooted_jailbroken_flag, "app_version": ds.app_version,
        "app_build_hash_hex": hex::encode(ds.app_build_hash),
        "trust_tier_at_enroll": ds.trust_tier_at_enroll.as_str(),
    })
}

/// Signature over `signing_input(transcript digest of the challenge, ds)`.
pub fn sign_challenge(sk: &SigningKey, ch: &Value, ds: &DeviceState) -> String {
    let digest: [u8; 32] = hex::decode(ch["transcript_digest_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    der(sk, &signing_input(&digest, ds))
}

pub fn assert_generic(v: &Value) {
    let obj = v.as_object().expect("error body is an object");
    assert_eq!(obj.len(), 1, "{v}");
    let e = v["error"].as_object().expect("error object");
    assert_eq!(e.len(), 1, "{v}");
    assert!(e["code"].is_string(), "{v}");
}

pub async fn boot(profile: AssuranceProfile) -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    init_dev(&cfg_dir, ISSUER).unwrap();
    let cfg = LoadedConfig::load(&cfg_dir).unwrap();
    let db_path = tmp.path().join("aegis.db");
    let url = format!("sqlite://{}?mode=rwc", db_path.to_string_lossy());
    let ctx = AppContext::start(AppContextConfig::from_loaded(
        &cfg,
        url,
        ISSUER.into(),
        profile,
    ))
    .await
    .unwrap();
    let (vk, kid) = (ctx.backend_verifying_key, ctx.kid.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, build_app(ctx)).await.unwrap() });
    Env {
        tmp,
        cfg_dir,
        db_path,
        base,
        http: reqwest::Client::builder()
            .pool_max_idle_per_host(64)
            .build()
            .unwrap(),
        cfg,
        vk,
        kid,
        profile,
    }
}

impl Env {
    pub fn partner(&self, i: usize) -> String {
        self.cfg.partners[i].token.clone()
    }
    pub fn partner_id(&self, i: usize) -> String {
        self.cfg.partners[i].partner_id_hex.clone()
    }
    pub fn admin(&self) -> String {
        self.cfg.admin_token.clone()
    }

    pub async fn call(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Value) {
        let m = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let mut rb = self.http.request(m, format!("{}{}", self.base, path));
        if let Some(t) = token {
            rb = rb.bearer_auth(t);
        }
        if let Some(b) = body {
            rb = rb.json(&b);
        }
        let r = rb.send().await.unwrap();
        let st = r.status().as_u16();
        let text = r.text().await.unwrap();
        (st, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    pub async fn get(&self, path: &str, token: &str) -> (u16, Value) {
        self.call("GET", path, Some(token), None).await
    }

    pub async fn post(&self, path: &str, token: Option<&str>, body: Value) -> (u16, Value) {
        self.call("POST", path, token, Some(body)).await
    }

    pub async fn code(&self, partner: usize, user: &str) -> String {
        let (st, v) = self
            .post(
                "/v1/enrollments",
                Some(&self.partner(partner)),
                json!({"user_id_hex": user}),
            )
            .await;
        assert_eq!(st, 200, "{v}");
        v["enrollment_code"].as_str().unwrap().to_string()
    }

    pub fn enroll_body(code: &str, user: &str, sk: &SigningKey, claims: &Claims) -> Value {
        let pk = pk_sec1(sk);
        let uid = UserId(hex::decode(user).unwrap().try_into().unwrap());
        let pop = der(
            sk,
            &enrollment_pop_input(&enrollment_code_hash(code), &uid, &pk),
        );
        json!({
            "enrollment_code": code, "user_id_hex": user,
            "public_key_b64": Base64::encode_string(&pk), "pop_signature_der_b64": pop,
            "claimed": {"os_tier": claims.os_tier, "attestation_ok": claims.secure_hw,
                        "rooted_jailbroken_flag": claims.rooted, "app_version": "1.0.0",
                        "app_build_hash_hex": hex::encode([0u8; 32])},
        })
    }

    pub async fn enroll_with(&self, partner: usize, user: &str, claims: &Claims) -> Device {
        let code = self.code(partner, user).await;
        let sk = SigningKey::random(&mut OsRng);
        let (st, v) = self
            .post(
                "/v1/devices/enroll",
                None,
                Self::enroll_body(&code, user, &sk, claims),
            )
            .await;
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["hardware_assurance"], "unverified");
        assert_eq!(v["trust_tier_at_enroll"], "unverified");
        Device {
            id: v["device_id_hex"].as_str().unwrap().into(),
            user: user.into(),
            token: v["device_token"].as_str().unwrap().into(),
            sk,
        }
    }

    pub async fn enroll(&self, partner: usize) -> Device {
        self.enroll_with(partner, USER, &HONEST).await
    }

    pub async fn try_challenge(&self, partner: usize, d: &Device, body: Value) -> (u16, Value) {
        let mut b = body;
        b["user_id_hex"] = json!(d.user);
        b["device_id_hex"] = json!(d.id);
        self.post("/v1/challenges/request", Some(&self.partner(partner)), b)
            .await
    }

    pub async fn challenge(&self, partner: usize, d: &Device) -> Value {
        let (st, v) = self
            .try_challenge(
                partner,
                d,
                json!({"intent_type": "payment", "amount": {"currency": "USD", "value_minor_units": 2500}, "party": "Synthetic Coffee"}),
            )
            .await;
        assert_eq!(st, 200, "{v}");
        v
    }

    pub async fn submit(
        &self,
        d: &Device,
        ch: &Value,
        ds: &DeviceState,
        sig: &str,
    ) -> (u16, Value) {
        self.post(
            "/v1/device/assertions",
            Some(&d.token),
            json!({"challenge_id_hex": ch["challenge_id_hex"], "signature_der_b64": sig,
                   "device_state": state_json(ds)}),
        )
        .await
    }

    /// Honest device submission. Returns (status, body).
    pub async fn approve(&self, d: &Device, ch: &Value) -> (u16, Value) {
        let ds = honest_state();
        let sig = sign_challenge(&d.sk, ch, &ds);
        self.submit(d, ch, &ds, &sig).await
    }

    pub fn check(
        &self,
        jws: &str,
        ch: &Value,
        profiles: &[&str],
    ) -> Result<TrustAssertionPayload, aegis_crypto_core::Error> {
        let keys = [TrustedKey {
            kid: &self.kid,
            key: &self.vk,
        }];
        verify_compact(
            jws,
            &keys,
            &AssertionExpectations {
                issuer: ISSUER,
                partner_id_hex: ch["partner_id_hex"].as_str().unwrap(),
                challenge_id_hex: ch["challenge_id_hex"].as_str().unwrap(),
                nonce_b64u: ch["nonce_b64u"].as_str().unwrap(),
                intent_digest_b64u: Some(&aegis_crypto_core::b64u(
                    &hex::decode(ch["transcript_digest_hex"].as_str().unwrap()).unwrap(),
                )),
                now_ms: aegis_demo_backend::now_ms(),
                max_skew_ms: 5_000,
                allowed_profiles: profiles,
            },
        )
    }

    /// Payload of a JWS without verification (only for reading fields in assertions).
    pub fn payload(&self, jws: &str) -> Value {
        let p = jws.split('.').nth(1).unwrap();
        serde_json::from_slice(&base64ct::Base64UrlUnpadded::decode_vec(p).unwrap()).unwrap()
    }

    pub fn decode(ch: &Value) -> Challenge {
        Challenge::decode(&Base64::decode_vec(ch["canonical_b64"].as_str().unwrap()).unwrap())
            .unwrap()
    }

    /// A separate read-write connection to the database file (out-of-band operator).
    pub async fn db(&self) -> SqliteConnection {
        let opts = SqliteConnectOptions::new()
            .filename(&self.db_path)
            .busy_timeout(Duration::from_secs(5));
        SqliteConnection::connect_with(&opts).await.unwrap()
    }

    pub async fn count(&self, sql: &str) -> i64 {
        let mut c = self.db().await;
        let (n,): (i64,) = sqlx::query_as(sql).fetch_one(&mut c).await.unwrap();
        n
    }

    pub async fn records(&self) -> Vec<AuditRecord> {
        let mut c = self.db().await;
        let rows: Vec<(i64, String, Vec<u8>, Vec<u8>, Vec<u8>, i64)> = sqlx::query_as(
            "SELECT idx, event_type, event_bytes, event_hash, chain_head, recorded_at_ms FROM audit_log ORDER BY idx",
        )
        .fetch_all(&mut c)
        .await
        .unwrap();
        rows.into_iter()
            .map(|r| AuditRecord {
                idx: r.0,
                event_type: r.1,
                event_bytes: r.2,
                event_hash: r.3,
                chain_head: r.4,
                recorded_at_ms: r.5,
            })
            .collect()
    }

    pub async fn chain_valid(&self) -> bool {
        let (st, v) = self.get("/v1/admin/audit/verify", &self.admin()).await;
        assert_eq!(st, 200, "{v}");
        v["valid"].as_bool().unwrap()
    }
}
