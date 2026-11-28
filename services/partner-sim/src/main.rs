//! `aegis-partner-sim`: minimal local partner harness (no visual UI, prints JSON).
//!
//! The partner role lives here so the Android app never holds a partner credential.
//!
//! Usage:
//!   aegis-partner-sim [--partner <NAME>] [--base-url <URL>] [--config-dir <DIR>] <command>
//!
//! Commands:
//!   enroll-code  --user <HEX>
//!   challenge    --user <HEX> --device <HEX> --type <TYPE> --party <TEXT>
//!                [--amount <MINOR_UNITS> --currency <CODE>]
//!   await-result --challenge <HEX> [--canonical-b64 <B64>] [--timeout-s <N>]
//!   suspend-link --device <HEX>
//!
//! The partner token is read from `partners.json` in the configuration directory
//! (`--config-dir`, else `AEGIS_CONFIG_DIR`), choosing the partner by name (default: the
//! first entry). `await-result` fetches the assertion and runs `verify_compact` with the
//! public key, key id and issuer pinned in `backend-public.json` (issuer overridable with
//! `AEGIS_ISSUER`). `challenge` stores the canonical bytes under
//! `<config dir>/partner-sim/` so `await-result` can check nonce and intent digest.
//! Tokens are never printed.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use aegis_crypto_core::{verify_compact, AssertionExpectations, Challenge, TrustedKey};
use anyhow::{anyhow, bail, Context};
use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use ed25519_dalek::VerifyingKey;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

const USAGE: &str = "usage: aegis-partner-sim [--partner <NAME>] [--base-url <URL>] [--config-dir <DIR>] \
(enroll-code --user <HEX> | challenge --user <HEX> --device <HEX> --type <TYPE> --party <TEXT> [--amount <MINOR_UNITS> --currency <CODE>] | \
await-result --challenge <HEX> [--canonical-b64 <B64>] [--timeout-s <N>] [--accept-profiles <LIST>] | suspend-link --device <HEX>)";

#[derive(Deserialize)]
struct PartnerFixture {
    name: String,
    partner_id_hex: String,
    token: String,
}

#[derive(Deserialize)]
struct BackendPublic {
    public_key_hex: String,
    kid: String,
    issuer: String,
}

struct Ctx {
    base: String,
    dir: PathBuf,
    partner: PartnerFixture,
    http: reqwest::Client,
}

fn parse_args() -> anyhow::Result<(String, HashMap<String, String>)> {
    let mut cmd = None;
    let mut flags = HashMap::new();
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        if let Some(name) = a.strip_prefix("--") {
            let v = it
                .next()
                .ok_or_else(|| anyhow!("missing value for --{name}"))?;
            flags.insert(name.to_string(), v);
        } else if cmd.is_none() {
            cmd = Some(a);
        } else {
            bail!("unexpected argument {a}");
        }
    }
    Ok((cmd.ok_or_else(|| anyhow!(USAGE))?, flags))
}

fn need<'a>(flags: &'a HashMap<String, String>, k: &str) -> anyhow::Result<&'a str> {
    flags
        .get(k)
        .map(String::as_str)
        .ok_or_else(|| anyhow!("missing --{k}. {USAGE}"))
}

fn load_ctx(flags: &HashMap<String, String>) -> anyhow::Result<Ctx> {
    let dir = match flags.get("config-dir") {
        Some(d) => PathBuf::from(d),
        None => PathBuf::from(
            std::env::var("AEGIS_CONFIG_DIR")
                .context("AEGIS_CONFIG_DIR or --config-dir is required")?,
        ),
    };
    let partners: Vec<PartnerFixture> = serde_json::from_slice(
        &std::fs::read(dir.join("partners.json")).context("cannot read partners.json")?,
    )
    .context("partners.json is malformed")?;
    let partner = match flags.get("partner") {
        Some(n) => partners
            .into_iter()
            .find(|p| &p.name == n)
            .ok_or_else(|| anyhow!("no partner named {n} in partners.json"))?,
        None => partners
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("partners.json is empty"))?,
    };
    let base = flags
        .get("base-url")
        .cloned()
        .or_else(|| std::env::var("AEGIS_BASE_URL").ok())
        .unwrap_or_else(|| "http://127.0.0.1:8080".into());
    Ok(Ctx {
        base: base.trim_end_matches('/').to_string(),
        dir,
        partner,
        http: reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()?,
    })
}

async fn call(
    ctx: &Ctx,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> anyhow::Result<(u16, Value)> {
    let mut rb = ctx
        .http
        .request(method, format!("{}{}", ctx.base, path))
        .bearer_auth(&ctx.partner.token);
    if let Some(b) = body {
        rb = rb.json(&b);
    }
    let r = rb.send().await.context("request failed")?;
    let status = r.status().as_u16();
    let v = r.json::<Value>().await.unwrap_or(Value::Null);
    Ok((status, v))
}

fn ok_or_fail(status: u16, v: Value) -> anyhow::Result<Value> {
    if status == 200 {
        Ok(v)
    } else {
        bail!(
            "http {status} {}",
            v["error"]["code"].as_str().unwrap_or("unknown")
        )
    }
}

fn state_dir(ctx: &Ctx) -> anyhow::Result<PathBuf> {
    let d = ctx.dir.join("partner-sim");
    if !d.exists() {
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(&d)?;
    }
    Ok(d)
}

fn hex16(s: &str, what: &str) -> anyhow::Result<String> {
    let b = hex::decode(s).map_err(|_| anyhow!("{what} must be hex"))?;
    if b.len() != 16 {
        bail!("{what} must be 16 bytes");
    }
    Ok(s.to_lowercase())
}

async fn enroll_code(ctx: &Ctx, flags: &HashMap<String, String>) -> anyhow::Result<Value> {
    let user = hex16(need(flags, "user")?, "--user")?;
    let (s, v) = call(
        ctx,
        reqwest::Method::POST,
        "/v1/enrollments",
        Some(json!({ "user_id_hex": user })),
    )
    .await?;
    let mut v = ok_or_fail(s, v)?;
    v["partner"] = json!(ctx.partner.name);
    Ok(v)
}

async fn challenge(ctx: &Ctx, flags: &HashMap<String, String>) -> anyhow::Result<Value> {
    let user = hex16(need(flags, "user")?, "--user")?;
    let device = hex16(need(flags, "device")?, "--device")?;
    let amount = match (flags.get("amount"), flags.get("currency")) {
        (None, None) => Value::Null,
        (Some(a), Some(c)) => json!({
            "currency": c,
            "value_minor_units": a.parse::<i64>().map_err(|_| anyhow!("--amount must be an integer in minor units"))?,
        }),
        _ => bail!("--amount and --currency must be given together"),
    };
    let mut body = json!({
        "user_id_hex": user,
        "device_id_hex": device,
        "intent_type": need(flags, "type")?,
        "party": need(flags, "party")?,
    });
    if !amount.is_null() {
        body["amount"] = amount;
    }
    let (s, v) = call(
        ctx,
        reqwest::Method::POST,
        "/v1/challenges/request",
        Some(body),
    )
    .await?;
    let v = ok_or_fail(s, v)?;
    let cid = v["challenge_id_hex"]
        .as_str()
        .ok_or_else(|| anyhow!("response lacks challenge_id_hex"))?;
    let path = state_dir(ctx)?.join(format!("{}.json", hex16(cid, "challenge id")?));
    std::fs::write(&path, serde_json::to_vec_pretty(&v)?)?;
    Ok(v)
}

fn load_pin(dir: &Path) -> anyhow::Result<(VerifyingKey, String, String)> {
    let p: BackendPublic = serde_json::from_slice(
        &std::fs::read(dir.join("backend-public.json"))
            .context("cannot read backend-public.json")?,
    )
    .context("backend-public.json is malformed")?;
    let pk: [u8; 32] = hex::decode(&p.public_key_hex)?
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("pinned public key must be 32 bytes"))?;
    let issuer = std::env::var("AEGIS_ISSUER").unwrap_or(p.issuer);
    Ok((VerifyingKey::from_bytes(&pk)?, p.kid, issuer))
}

async fn await_result(ctx: &Ctx, flags: &HashMap<String, String>) -> anyhow::Result<Value> {
    let cid = hex16(need(flags, "challenge")?, "--challenge")?;
    let canonical_b64 = match flags.get("canonical-b64") {
        Some(c) => c.clone(),
        None => {
            let saved: Value = serde_json::from_slice(
                &std::fs::read(state_dir(ctx)?.join(format!("{cid}.json")))
                    .context("no saved challenge, pass --canonical-b64")?,
            )?;
            saved["canonical_b64"]
                .as_str()
                .ok_or_else(|| anyhow!("saved challenge lacks canonical_b64"))?
                .to_string()
        }
    };
    let canonical =
        Base64::decode_vec(&canonical_b64).map_err(|_| anyhow!("canonical is not base64"))?;
    let ch =
        Challenge::decode(&canonical).map_err(|e| anyhow!("canonical challenge invalid: {e}"))?;
    if hex::encode(ch.challenge_id.0) != cid
        || hex::encode(ch.partner_id.0) != ctx.partner.partner_id_hex.to_lowercase()
    {
        bail!("canonical challenge does not belong to this partner and challenge id");
    }
    let timeout = flags
        .get("timeout-s")
        .map(|t| t.parse::<u64>())
        .transpose()
        .map_err(|_| anyhow!("--timeout-s must be an integer"))?
        .unwrap_or(120);
    let deadline = Instant::now() + Duration::from_secs(timeout);
    let jws = loop {
        let (s, v) = call(
            ctx,
            reqwest::Method::GET,
            &format!("/v1/challenges/{cid}/assertion"),
            None,
        )
        .await?;
        match s {
            200 => {
                break v["assertion_jws"]
                    .as_str()
                    .ok_or_else(|| anyhow!("response lacks assertion_jws"))?
                    .to_string()
            }
            409 if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(500)).await
            }
            409 => bail!("timed out waiting for a decision"),
            _ => bail!(
                "http {s} {}",
                v["error"]["code"].as_str().unwrap_or("unknown")
            ),
        }
    };
    let (vk, kid, issuer) = load_pin(&ctx.dir)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let digest = Base64UrlUnpadded::encode_string(&Sha256::digest(&canonical));
    let nonce = Base64UrlUnpadded::encode_string(&ch.nonce);
    let partner_hex = ctx.partner.partner_id_hex.to_lowercase();
    // Strict by default. A demonstration-profile assertion is accepted only when the
    // operator opts in explicitly with --accept-profiles strict,portfolio-demo-v1.
    let accepted = flags
        .get("accept-profiles")
        .cloned()
        .unwrap_or_else(|| "strict".to_string());
    let profiles: Vec<&str> = accepted
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let exp = AssertionExpectations {
        issuer: &issuer,
        partner_id_hex: &partner_hex,
        challenge_id_hex: &cid,
        nonce_b64u: &nonce,
        intent_digest_b64u: Some(&digest),
        now_ms: now,
        max_skew_ms: 5_000,
        allowed_profiles: &profiles,
    };
    match verify_compact(
        &jws,
        &[TrustedKey {
            kid: &kid,
            key: &vk,
        }],
        &exp,
    ) {
        Ok(p) => Ok(json!({ "verified": true, "kid": kid, "payload": p })),
        Err(e) => bail!("assertion rejected by verify_compact: {e}"),
    }
}

async fn suspend_link(ctx: &Ctx, flags: &HashMap<String, String>) -> anyhow::Result<Value> {
    let device = hex16(need(flags, "device")?, "--device")?;
    let (s, v) = call(
        ctx,
        reqwest::Method::POST,
        &format!("/v1/links/{device}/suspend"),
        None,
    )
    .await?;
    ok_or_fail(s, v)
}

async fn run() -> anyhow::Result<Value> {
    let (cmd, flags) = parse_args()?;
    if cmd == "help" {
        return Ok(json!({ "usage": USAGE }));
    }
    let ctx = load_ctx(&flags)?;
    match cmd.as_str() {
        "enroll-code" => enroll_code(&ctx, &flags).await,
        "challenge" => challenge(&ctx, &flags).await,
        "await-result" => await_result(&ctx, &flags).await,
        "suspend-link" => suspend_link(&ctx, &flags).await,
        other => bail!("unknown command {other}. {USAGE}"),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(v) => {
            println!("{v}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("{}", json!({ "ok": false, "error": e.to_string() }));
            ExitCode::from(1)
        }
    }
}
