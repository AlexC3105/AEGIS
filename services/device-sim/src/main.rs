//! `aegis-device-sim`: a SIMULATED device for local AEGIS demonstrations.
//!
//! It holds an ephemeral software P-256 key in a private state directory. The key is not
//! hardware-backed and no biometric or OS user verification takes place. It always sends
//! honest claims (`os_tier: software`, `attestation_ok: false`, rooted `false`). It exists
//! so the demonstration flows can run on a machine without the Android SDK.
//!
//! Usage:
//!   aegis-device-sim --state-dir <DIR> [--base-url <URL>] [--config-dir <DIR>] [--json] <command>
//!
//! Commands:
//!   enroll   --code <CODE> --user <HEX>        enroll with proof of possession
//!   pending                                    list pending challenges (decoded)
//!   show     --challenge <HEX>                 decode, display check, print the intent
//!   approve  --challenge <HEX> [--yes] [--accept-profiles <LIST>] [--fixture <NAME>]
//!   cancel   --challenge <HEX>                 decline locally, submits nothing
//!   revoke   [--yes]                           device-signed revocation
//!   status                                     local state and whether the server accepts the token
//!   verify   --challenge <HEX> [--accept-profiles <LIST>]   re-verify a stored assertion offline
//!   resubmit --challenge <HEX> [--accept-profiles <LIST>]   replay test: resend the stored signed body
//!
//! `approve` and `revoke` need confirmation: an interactive `y` on a terminal, or `--yes`
//! as an explicit non-interactive approval. Without either they refuse and submit nothing.
//!
//! Verification uses the public key, key id and issuer pinned in `backend-public.json` in
//! the configuration directory (`--config-dir`, else `AEGIS_CONFIG_DIR`). Only that public
//! file is read. Accepted profiles default to `strict`.
//!
//! Negative test fixtures (`--fixture rooted-claim`, `--fixture wrong-key`) are client side
//! only and can only lower an outcome. There is no flag that raises one.
//!
//! Exit status: 0 success, 1 error, 3 refused or declined (nothing submitted),
//! 4 assertion received but not trusted by local verification.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use aegis_crypto_core::ceremony::{
    device_revoke_input, enrollment_code_hash, enrollment_pop_input,
};
use aegis_crypto_core::{
    format_money, verify_compact, verify_signature_only, AssertionExpectations, Challenge,
    DeviceId, DeviceState, OsTier, SignedAssertion, TrustAssertionPayload, TrustTier, TrustedKey,
    UserId, PROFILE_DEMO,
};
use anyhow::{anyhow, bail, Context};
use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use ed25519_dalek::VerifyingKey;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const LABEL: &str =
    "SIMULATED DEVICE: software key, not hardware-backed, no biometric or OS user verification";

const USAGE: &str = "usage: aegis-device-sim --state-dir <DIR> [--base-url <URL>] [--config-dir <DIR>] [--json] \
(enroll --code <CODE> --user <HEX> | pending | show --challenge <HEX> | \
approve --challenge <HEX> [--yes] [--accept-profiles <LIST>] [--fixture rooted-claim|wrong-key] | \
cancel --challenge <HEX> | revoke [--yes] | status | \
verify --challenge <HEX> [--accept-profiles <LIST>] | resubmit --challenge <HEX> [--accept-profiles <LIST>])";

const APP_VERSION: &str = concat!("aegis-device-sim/", env!("CARGO_PKG_VERSION"));
const KEY_FILE: &str = "device-key.p256";
const ENROLLMENT_FILE: &str = "enrollment.json";
const SUBMISSIONS_DIR: &str = "submissions";

const EXIT_ERROR: u8 = 1;
const EXIT_REFUSED: u8 = 3;
const EXIT_UNTRUSTED: u8 = 4;

const BOOL_FLAGS: &[&str] = &["yes", "json"];
/// Every value flag the CLI understands. Anything else is an error, so a mistyped or
/// invented flag (for example a hardware claim) can never be silently ignored (review strict CLI flags.
const VALUE_FLAGS: &[&str] = &[
    "accept-profiles",
    "base-url",
    "challenge",
    "code",
    "config-dir",
    "fixture",
    "state-dir",
    "user",
];

// =========================================================================================
// Arguments and output
// =========================================================================================

struct Args {
    cmd: String,
    flags: HashMap<String, String>,
    bools: HashSet<String>,
}

impl Args {
    fn parse() -> anyhow::Result<Self> {
        let mut cmd = None;
        let mut flags = HashMap::new();
        let mut bools = HashSet::new();
        let mut it = std::env::args().skip(1);
        while let Some(a) = it.next() {
            if let Some(name) = a.strip_prefix("--") {
                if BOOL_FLAGS.contains(&name) {
                    bools.insert(name.to_string());
                    continue;
                }
                if !VALUE_FLAGS.contains(&name) {
                    bail!("unknown flag --{name}. {USAGE}");
                }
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
        Ok(Self {
            cmd: cmd.ok_or_else(|| anyhow!(USAGE))?,
            flags,
            bools,
        })
    }

    fn need(&self, k: &str) -> anyhow::Result<&str> {
        self.flags
            .get(k)
            .map(String::as_str)
            .ok_or_else(|| anyhow!("missing --{k}. {USAGE}"))
    }

    fn has(&self, k: &str) -> bool {
        self.bools.contains(k)
    }
}

/// Result of a command: exit code, JSON form and human form.
struct Out {
    code: u8,
    json: Value,
    text: String,
}

impl Out {
    fn ok(json: Value, text: String) -> Self {
        Self {
            code: 0,
            json,
            text,
        }
    }
}

// =========================================================================================
// State directory
// =========================================================================================

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    device_id_hex: String,
    user_id_hex: String,
    device_token: String,
    public_key_b64: String,
    trust_tier_at_enroll: String,
    hardware_assurance: String,
    enrolled_at_ms: i64,
    base_url: String,
    app_version: String,
    app_build_hash_hex: String,
    revoked_at_ms: Option<i64>,
}

/// What `approve` stored for one challenge: the exact signed body, the canonical bytes the
/// device decoded, and the assertion it received.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    challenge_id_hex: String,
    canonical_b64: String,
    fixture: Option<String>,
    body: Value,
    assertion_jws: Option<String>,
}

struct State {
    dir: PathBuf,
}

fn mode_of(path: &Path) -> anyhow::Result<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Ok(std::fs::metadata(path)?.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(0o600)
    }
}

fn inside_git_checkout(dir: &Path) -> bool {
    dir.ancestors().any(|a| a.join(".git").exists())
}

impl State {
    fn open(args: &Args) -> anyhow::Result<Self> {
        let raw = match args.flags.get("state-dir") {
            Some(d) => PathBuf::from(d),
            None => PathBuf::from(
                std::env::var("AEGIS_DEVICE_STATE_DIR")
                    .context("--state-dir or AEGIS_DEVICE_STATE_DIR is required")?,
            ),
        };
        if !raw.exists() {
            let mut b = std::fs::DirBuilder::new();
            b.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            b.create(&raw)
                .with_context(|| format!("cannot create state directory {}", raw.display()))?;
        }
        let dir = raw.canonicalize()?;
        if inside_git_checkout(&dir) {
            bail!(
                "refusing to keep a device key inside a git checkout ({}). Use a directory from mktemp -d",
                dir.display()
            );
        }
        let mode = mode_of(&dir)?;
        if mode & 0o077 != 0 {
            bail!(
                "state directory {} is accessible by group or others (mode {mode:o}), expected 0700",
                dir.display()
            );
        }
        Ok(Self { dir })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn write_private(&self, path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(path)
            .with_context(|| format!("cannot write {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    }

    fn read_private(&self, path: &Path) -> anyhow::Result<Vec<u8>> {
        let mode = mode_of(path).with_context(|| format!("cannot read {}", path.display()))?;
        if mode & 0o077 != 0 {
            bail!(
                "{} is accessible by group or others (mode {mode:o}), expected 0600",
                path.display()
            );
        }
        Ok(std::fs::read(path)?)
    }

    fn key(&self) -> anyhow::Result<SigningKey> {
        let raw = self.read_private(&self.path(KEY_FILE))?;
        SigningKey::from_slice(&raw).map_err(|_| anyhow!("device key file is malformed"))
    }

    fn enrollment(&self) -> anyhow::Result<Enrollment> {
        let p = self.path(ENROLLMENT_FILE);
        if !p.exists() {
            bail!("this simulated device is not enrolled yet (run enroll first)");
        }
        serde_json::from_slice(&self.read_private(&p)?).context("enrollment.json is malformed")
    }

    fn save_enrollment(&self, e: &Enrollment) -> anyhow::Result<()> {
        self.write_private(&self.path(ENROLLMENT_FILE), &serde_json::to_vec_pretty(e)?)
    }

    fn submissions_dir(&self) -> anyhow::Result<PathBuf> {
        let d = self.path(SUBMISSIONS_DIR);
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

    fn submission_path(&self, cid: &str) -> anyhow::Result<PathBuf> {
        Ok(self.submissions_dir()?.join(format!("{cid}.json")))
    }

    fn submission(&self, cid: &str) -> anyhow::Result<Submission> {
        let p = self.submission_path(cid)?;
        if !p.exists() {
            bail!("no stored submission for challenge {cid} (approve it first)");
        }
        serde_json::from_slice(&self.read_private(&p)?).context("stored submission is malformed")
    }

    fn save_submission(&self, s: &Submission) -> anyhow::Result<()> {
        let p = self.submission_path(&s.challenge_id_hex)?;
        self.write_private(&p, &serde_json::to_vec_pretty(s)?)
    }
}

// =========================================================================================
// HTTP
// =========================================================================================

struct Net {
    base: String,
    http: reqwest::Client,
}

impl Net {
    fn new(args: &Args, enrolled: Option<&Enrollment>) -> anyhow::Result<Self> {
        let base = args
            .flags
            .get("base-url")
            .cloned()
            .or_else(|| std::env::var("AEGIS_BASE_URL").ok())
            .or_else(|| enrolled.map(|e| e.base_url.clone()))
            .unwrap_or_else(|| "http://127.0.0.1:8080".into());
        // The device token is sent to this URL, so only a loopback http backend is accepted
        // (review strict CLI flags, matching the backend's own loopback-only bind.
        check_loopback_url(&base)?;
        Ok(Self {
            base: base.trim_end_matches('/').to_string(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()?,
        })
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        token: Option<&str>,
        body: Option<&Value>,
    ) -> anyhow::Result<(u16, Value)> {
        let mut rb = self.http.request(method, format!("{}{}", self.base, path));
        if let Some(t) = token {
            rb = rb.bearer_auth(t);
        }
        if let Some(b) = body {
            rb = rb.json(b);
        }
        let r = rb
            .send()
            .await
            .with_context(|| format!("request to {} failed", self.base))?;
        let status = r.status().as_u16();
        let v = r.json::<Value>().await.unwrap_or(Value::Null);
        Ok((status, v))
    }
}

fn http_fail(status: u16, v: &Value) -> anyhow::Error {
    anyhow!(
        "http {status} {}",
        v["error"]["code"].as_str().unwrap_or("unknown")
    )
}

#[derive(Deserialize, Clone)]
struct PendingItem {
    challenge_id_hex: String,
    partner_id_hex: String,
    canonical_b64: String,
    transcript_digest_hex: String,
    expires_at_ms: i64,
}

async fn fetch_pending(net: &Net, e: &Enrollment) -> anyhow::Result<Vec<PendingItem>> {
    let (s, v) = net
        .call(
            reqwest::Method::GET,
            "/v1/device/challenges/pending",
            Some(&e.device_token),
            None,
        )
        .await?;
    if s != 200 {
        return Err(http_fail(s, &v));
    }
    serde_json::from_value(v).context("pending response is malformed")
}

async fn find_pending(net: &Net, e: &Enrollment, cid: &str) -> anyhow::Result<PendingItem> {
    fetch_pending(net, e)
        .await?
        .into_iter()
        .find(|p| p.challenge_id_hex.eq_ignore_ascii_case(cid))
        .ok_or_else(|| {
            anyhow!("challenge {cid} is not pending for this device (unknown, decided or expired)")
        })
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

fn hex16(s: &str, what: &str) -> anyhow::Result<[u8; 16]> {
    let b = hex::decode(s).map_err(|_| anyhow!("{what} must be hex"))?;
    b.as_slice()
        .try_into()
        .map_err(|_| anyhow!("{what} must be 16 bytes"))
}

fn build_hash() -> [u8; 32] {
    // Not a real build measurement. A fixed value derived from the simulator version.
    Sha256::digest(APP_VERSION.as_bytes()).into()
}

fn pk_sec1(sk: &SigningKey) -> Vec<u8> {
    sk.verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

fn der(sig: Signature) -> Vec<u8> {
    sig.to_der().as_bytes().to_vec()
}

/// Ask for confirmation. `--yes` is an explicit non-interactive approval. Without it, a
/// terminal gets a y/N prompt and anything else is a refusal.
enum Confirm {
    Yes(&'static str),
    Declined,
    NoConfirmation,
}

fn confirm(args: &Args, question: &str) -> anyhow::Result<Confirm> {
    if args.has("yes") {
        return Ok(Confirm::Yes("explicit non-interactive approval (--yes)"));
    }
    if !std::io::stdin().is_terminal() {
        return Ok(Confirm::NoConfirmation);
    }
    let mut err = std::io::stderr();
    write!(err, "{question} [y/N] ")?;
    err.flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(match line.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Confirm::Yes("interactive confirmation on a terminal"),
        _ => Confirm::Declined,
    })
}

fn refused(command: &str, cid: Option<&str>, c: &Confirm) -> Out {
    let (status, why) = match c {
        Confirm::Declined => ("declined", "declined at the prompt"),
        _ => (
            "refused",
            "no confirmation: stdin is not a terminal and --yes was not given",
        ),
    };
    Out {
        code: EXIT_REFUSED,
        json: json!({
            "command": command,
            "challenge_id_hex": cid,
            "status": status,
            "reason": why,
            "submitted": false,
        }),
        text: format!("{command} {status}: {why}. Nothing was submitted.\n"),
    }
}

// =========================================================================================
// Challenge inspection
// =========================================================================================

struct Inspected {
    canonical: Vec<u8>,
    ch: Challenge,
    display_check: Result<(), String>,
}

fn decode_canonical(canonical_b64: &str) -> anyhow::Result<(Vec<u8>, Challenge)> {
    let canonical =
        Base64::decode_vec(canonical_b64).map_err(|_| anyhow!("canonical is not base64"))?;
    let ch =
        Challenge::decode(&canonical).map_err(|e| anyhow!("canonical challenge invalid: {e}"))?;
    Ok((canonical, ch))
}

fn inspect(e: &Enrollment, item: &PendingItem) -> anyhow::Result<Inspected> {
    let (canonical, ch) = decode_canonical(&item.canonical_b64)?;
    if !hex::encode(ch.challenge_id.0).eq_ignore_ascii_case(&item.challenge_id_hex)
        || !hex::encode(ch.partner_id.0).eq_ignore_ascii_case(&item.partner_id_hex)
    {
        bail!("canonical bytes do not match the listed challenge id or partner id");
    }
    if !hex::encode(ch.device_id.0).eq_ignore_ascii_case(&e.device_id_hex)
        || !hex::encode(ch.user_id.0).eq_ignore_ascii_case(&e.user_id_hex)
    {
        bail!("challenge is addressed to another device or user, refusing");
    }
    if !hex::encode(ch.transcript_digest()).eq_ignore_ascii_case(&item.transcript_digest_hex) {
        bail!("listed transcript digest does not match the canonical bytes");
    }
    let display_check = ch.intent.check_display().map_err(|e| e.to_string());
    Ok(Inspected {
        canonical,
        ch,
        display_check,
    })
}

fn intent_json(ch: &Challenge, display_check: &Result<(), String>) -> Value {
    let amount = ch.intent.amount.as_ref().map(|m| {
        json!({
            "currency": m.currency,
            "value_minor_units": m.value_minor_units,
            "formatted": format_money(m).ok(),
        })
    });
    let now = now_ms();
    json!({
        "challenge_id_hex": hex::encode(ch.challenge_id.0),
        "partner_id_hex": hex::encode(ch.partner_id.0),
        "intent_type": ch.intent.intent_type.as_str(),
        "amount": amount,
        "party": ch.intent.party,
        "display": {"title": ch.intent.display.title, "body": ch.intent.display.body},
        "display_check": match display_check { Ok(()) => "pass".to_string(), Err(e) => format!("fail: {e}") },
        "issued_at_ms": ch.issued_at,
        "expires_at_ms": ch.expires_at,
        "expires_in_s": ch.expires_at.saturating_sub(now) / 1000,
    })
}

fn intent_text(ch: &Challenge, display_check: &Result<(), String>) -> String {
    let mut t = String::new();
    let _ = writeln!(t, "Challenge {}", hex::encode(ch.challenge_id.0));
    let _ = writeln!(t, "  Partner id:      {}", hex::encode(ch.partner_id.0));
    let _ = writeln!(t, "  Intent type:     {}", ch.intent.intent_type.as_str());
    match &ch.intent.amount {
        Some(m) => {
            let _ = writeln!(
                t,
                "  Amount:          {} ({} {} minor units)",
                format_money(m).unwrap_or_else(|_| "invalid".into()),
                m.currency,
                m.value_minor_units
            );
        }
        None => {
            let _ = writeln!(t, "  Amount:          none");
        }
    }
    let _ = writeln!(
        t,
        "  Party:           {}",
        ch.intent.party.as_deref().unwrap_or("none")
    );
    let _ = writeln!(t, "  Display title:   {}", ch.intent.display.title);
    let _ = writeln!(t, "  Display body:    {}", ch.intent.display.body);
    let _ = writeln!(
        t,
        "  Display check:   {}",
        match display_check {
            Ok(()) => "pass (display text is derived from the signed fields)".to_string(),
            Err(e) => format!("FAIL ({e}), this request must not be approved"),
        }
    );
    let _ = writeln!(
        t,
        "  Expires in:      {} s",
        ch.expires_at.saturating_sub(now_ms()) / 1000
    );
    t
}

// =========================================================================================
// Assertion verification and section 1 labels
// =========================================================================================

struct Pin {
    key: VerifyingKey,
    kid: String,
    issuer: String,
}

fn load_pin(args: &Args) -> anyhow::Result<Pin> {
    #[derive(Deserialize)]
    struct BackendPublic {
        public_key_hex: String,
        kid: String,
        issuer: String,
    }
    let dir = match args.flags.get("config-dir") {
        Some(d) => PathBuf::from(d),
        None => PathBuf::from(std::env::var("AEGIS_CONFIG_DIR").context(
            "AEGIS_CONFIG_DIR or --config-dir is required to read the pinned backend-public.json",
        )?),
    };
    let p: BackendPublic = serde_json::from_slice(
        &std::fs::read(dir.join("backend-public.json"))
            .context("cannot read backend-public.json")?,
    )
    .context("backend-public.json is malformed")?;
    let pk: [u8; 32] = hex::decode(&p.public_key_hex)?
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("pinned public key must be 32 bytes"))?;
    Ok(Pin {
        key: VerifyingKey::from_bytes(&pk)?,
        kid: p.kid,
        issuer: std::env::var("AEGIS_ISSUER").unwrap_or(p.issuer),
    })
}

fn accepted_profiles(args: &Args) -> Vec<String> {
    args.flags
        .get("accept-profiles")
        .map(String::as_str)
        .unwrap_or("strict")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

struct Assessment {
    contextual_ok: bool,
    json: Value,
    text: String,
}

fn assess(
    jws: &str,
    canonical: &[u8],
    ch: &Challenge,
    pin: &Pin,
    profiles: &[String],
) -> Assessment {
    let keys = [TrustedKey {
        kid: &pin.kid,
        key: &pin.key,
    }];
    let sig = verify_signature_only(jws, &keys);
    let digest = Base64UrlUnpadded::encode_string(&Sha256::digest(canonical));
    let nonce = Base64UrlUnpadded::encode_string(&ch.nonce);
    let cid = hex::encode(ch.challenge_id.0);
    let partner = hex::encode(ch.partner_id.0);
    let profile_refs: Vec<&str> = profiles.iter().map(String::as_str).collect();
    let exp = AssertionExpectations {
        issuer: &pin.issuer,
        partner_id_hex: &partner,
        challenge_id_hex: &cid,
        nonce_b64u: &nonce,
        intent_digest_b64u: Some(&digest),
        now_ms: now_ms(),
        max_skew_ms: 5_000,
        allowed_profiles: &profile_refs,
    };
    let ctx = verify_compact(jws, &keys, &exp);
    let contextual_ok = ctx.is_ok();
    let payload: Option<TrustAssertionPayload> = sig.as_ref().ok().cloned();

    let sig_label = match &sig {
        Ok(_) => "pass".to_string(),
        Err(e) => format!("fail: {e}"),
    };
    let ctx_label = match &ctx {
        Ok(_) => "pass".to_string(),
        Err(e) => format!("fail: {e}"),
    };
    let display_ok = ch.intent.check_display().is_ok();
    let intent_label = match &payload {
        Some(p) if p.intent_digest == digest && display_ok => "pass".to_string(),
        Some(p) if p.intent_digest != digest => {
            "fail: assertion intent digest differs from the decoded canonical bytes".to_string()
        }
        Some(_) => "fail: display does not match the signed fields".to_string(),
        None => "fail: no signature-verified payload".to_string(),
    };
    let na = "not available (signature verification failed)".to_string();
    let hardware = payload
        .as_ref()
        .map(|p| p.assurance.hardware.clone())
        .unwrap_or_else(|| na.clone());
    let uv = payload
        .as_ref()
        .map(|p| p.assurance.user_verification.clone())
        .unwrap_or_else(|| na.clone());
    let profile = payload
        .as_ref()
        .map(|p| p.assurance.profile.clone())
        .unwrap_or_else(|| na.clone());
    let outcome = payload
        .as_ref()
        .map(|p| p.outcome.as_str().to_string())
        .unwrap_or_else(|| na.clone());
    let reason = payload
        .as_ref()
        .map(|p| p.outcome_reason.clone())
        .unwrap_or_default();
    let demo = profile == PROFILE_DEMO;
    let lifecycle = if reason == "device_revoked" {
        "revoked"
    } else {
        "active at decision time"
    };

    let json = json!({
        "signature_verification": sig_label,
        "contextual_verification": ctx_label,
        "contextual_ok": contextual_ok,
        "accepted_profiles": profiles,
        "enrollment_authorization": "authorized (the challenge was issued to this enrolled device over an active partner link)",
        "intent_verification": intent_label,
        "hardware_assurance": hardware,
        "user_verification_assurance": uv,
        "user_verification_performed": "none (simulated device)",
        "policy_outcome": outcome,
        "outcome_reason": reason,
        "demonstration_profile": profile,
        "demo_banner": demo,
        "device_lifecycle": lifecycle,
        "kid": pin.kid,
        "payload": payload,
    });

    let mut t = String::new();
    if demo {
        let bar = "=".repeat(78);
        let _ = writeln!(t, "{bar}");
        let _ = writeln!(
            t,
            "DEMONSTRATION PROFILE portfolio-demo-v1: demonstration only, hardware not verified"
        );
        let _ = writeln!(t, "{bar}");
    }
    let trusted_note = if contextual_ok {
        ""
    } else {
        " (NOT TRUSTED: contextual verification failed)"
    };
    let _ = writeln!(
        t,
        "Signature verification:       {sig_label} (pinned kid {})",
        pin.kid
    );
    let _ = writeln!(
        t,
        "Contextual verification:      {ctx_label} (accepted profiles: {})",
        profiles.join(",")
    );
    let _ = writeln!(
        t,
        "Enrollment authorization:     authorized (challenge issued to this device over an active link)"
    );
    let _ = writeln!(t, "Intent verification:          {intent_label}");
    let _ = writeln!(t, "Hardware assurance:           {hardware}");
    let _ = writeln!(
        t,
        "User-verification assurance:  {uv} (simulated device: no user verification performed)"
    );
    let _ = writeln!(
        t,
        "Policy outcome:               {outcome} ({reason}){trusted_note}"
    );
    let _ = writeln!(t, "Demonstration profile:        {profile}");
    let _ = writeln!(t, "Device lifecycle:             {lifecycle}");
    Assessment {
        contextual_ok,
        json,
        text: t,
    }
}

// =========================================================================================
// Commands
// =========================================================================================

async fn cmd_enroll(args: &Args, st: &State) -> anyhow::Result<Out> {
    if st.path(ENROLLMENT_FILE).exists() {
        bail!("this state directory already holds an enrollment. Use a new --state-dir");
    }
    let code = args.need("code")?;
    let user_hex = args.need("user")?.to_lowercase();
    let user = UserId(hex16(&user_hex, "--user")?);
    let net = Net::new(args, None)?;

    // Fresh ephemeral software key, written 0600 before it is used.
    let sk = SigningKey::random(&mut OsRng);
    st.write_private(&st.path(KEY_FILE), &sk.to_bytes())?;
    let pk = pk_sec1(&sk);
    let pop: Signature = sk.sign(&enrollment_pop_input(
        &enrollment_code_hash(code),
        &user,
        &pk,
    ));
    let app_build_hash_hex = hex::encode(build_hash());
    let body = json!({
        "enrollment_code": code,
        "user_id_hex": user_hex,
        "public_key_b64": Base64::encode_string(&pk),
        "pop_signature_der_b64": Base64::encode_string(&der(pop)),
        "claimed": {
            "os_tier": "software",
            "attestation_ok": false,
            "rooted_jailbroken_flag": false,
            "app_version": APP_VERSION,
            "app_build_hash_hex": app_build_hash_hex,
        },
    });
    let (s, v) = net
        .call(
            reqwest::Method::POST,
            "/v1/devices/enroll",
            None,
            Some(&body),
        )
        .await?;
    if s != 200 {
        return Err(http_fail(s, &v).context("enrollment refused"));
    }
    let field = |k: &str| -> anyhow::Result<String> {
        v[k].as_str()
            .map(String::from)
            .ok_or_else(|| anyhow!("enrollment response lacks {k}"))
    };
    let e = Enrollment {
        device_id_hex: field("device_id_hex")?,
        user_id_hex: field("user_id_hex")?,
        device_token: field("device_token")?,
        public_key_b64: Base64::encode_string(&pk),
        trust_tier_at_enroll: field("trust_tier_at_enroll")?,
        hardware_assurance: field("hardware_assurance")?,
        enrolled_at_ms: v["enrolled_at_ms"].as_i64().unwrap_or(0),
        base_url: net.base.clone(),
        app_version: APP_VERSION.into(),
        app_build_hash_hex,
        revoked_at_ms: None,
    };
    st.save_enrollment(&e)?;
    let json = json!({
        "command": "enroll",
        "device_id_hex": e.device_id_hex,
        "user_id_hex": e.user_id_hex,
        "hardware_assurance": e.hardware_assurance,
        "trust_tier_at_enroll": e.trust_tier_at_enroll,
        "enrolled_at_ms": e.enrolled_at_ms,
        "proof_of_possession": "signed with the new software key",
        "claims_sent": {"os_tier": "software", "attestation_ok": false, "rooted_jailbroken_flag": false},
        "state_dir": st.dir,
    });
    let text = format!(
        "Enrolled with proof of possession.\n  Device id:            {}\n  User id:              {}\n  Hardware assurance:   {}\n  Trust tier at enroll: {}\n  Claims sent:          os_tier software, secure-hardware key false, rooted false\n  State directory:      {} (device token and key stored here, never printed)\n",
        e.device_id_hex,
        e.user_id_hex,
        e.hardware_assurance,
        e.trust_tier_at_enroll,
        st.dir.display()
    );
    Ok(Out::ok(json, text))
}

async fn cmd_pending(args: &Args, st: &State) -> anyhow::Result<Out> {
    let e = st.enrollment()?;
    let net = Net::new(args, Some(&e))?;
    let items = fetch_pending(&net, &e).await?;
    let mut list = Vec::new();
    let mut text = format!("{} pending challenge(s)\n", items.len());
    for it in &items {
        match inspect(&e, it) {
            Ok(i) => {
                list.push(intent_json(&i.ch, &i.display_check));
                text.push_str(&intent_text(&i.ch, &i.display_check));
            }
            Err(err) => {
                list.push(
                    json!({"challenge_id_hex": it.challenge_id_hex, "error": err.to_string()}),
                );
                let _ = writeln!(text, "Challenge {}: rejected ({err})", it.challenge_id_hex);
            }
        }
    }
    Ok(Out::ok(
        json!({"command": "pending", "count": items.len(), "challenges": list}),
        text,
    ))
}

async fn cmd_show(args: &Args, st: &State) -> anyhow::Result<Out> {
    let e = st.enrollment()?;
    let cid = args.need("challenge")?.to_lowercase();
    let net = Net::new(args, Some(&e))?;
    let item = find_pending(&net, &e, &cid).await?;
    let i = inspect(&e, &item)?;
    let ok = i.display_check.is_ok();
    Ok(Out {
        code: if ok { 0 } else { EXIT_ERROR },
        json: json!({"command": "show", "intent": intent_json(&i.ch, &i.display_check), "expires_at_ms": item.expires_at_ms}),
        text: intent_text(&i.ch, &i.display_check),
    })
}

enum Fixture {
    RootedClaim,
    WrongKey,
}

fn fixture(args: &Args) -> anyhow::Result<Option<Fixture>> {
    match args.flags.get("fixture").map(String::as_str) {
        None => Ok(None),
        Some("rooted-claim") => Ok(Some(Fixture::RootedClaim)),
        Some("wrong-key") => Ok(Some(Fixture::WrongKey)),
        Some(other) => bail!("unknown fixture {other} (rooted-claim or wrong-key)"),
    }
}

async fn cmd_approve(args: &Args, st: &State) -> anyhow::Result<Out> {
    let e = st.enrollment()?;
    if e.revoked_at_ms.is_some() {
        bail!("this simulated device was revoked, it cannot approve");
    }
    let cid = args.need("challenge")?.to_lowercase();
    let fx = fixture(args)?;
    let pin = load_pin(args)?;
    let profiles = accepted_profiles(args);
    let net = Net::new(args, Some(&e))?;
    let item = find_pending(&net, &e, &cid).await?;
    let i = inspect(&e, &item)?;
    if let Err(err) = &i.display_check {
        bail!("display check failed ({err}), refusing to sign");
    }
    let mut preamble = intent_text(&i.ch, &i.display_check);
    let fixture_name = match fx {
        None => None,
        Some(Fixture::RootedClaim) => Some("rooted-claim"),
        Some(Fixture::WrongKey) => Some("wrong-key"),
    };
    if let Some(name) = fixture_name {
        let _ = writeln!(
            preamble,
            "TEST FIXTURE {name}: client-side negative test. It can only lower the outcome."
        );
    }
    let shown_early = !args.has("json") && !args.has("yes") && std::io::stdin().is_terminal();
    if shown_early {
        println!("{LABEL}");
        print!("{preamble}");
        preamble.clear();
    }
    let c = confirm(
        args,
        "Approve this request with the simulated software key?",
    )?;
    let how = match c {
        Confirm::Yes(how) => how,
        other => {
            let mut out = refused("approve", Some(&cid), &other);
            out.text = format!("{preamble}{}", out.text);
            return Ok(out);
        }
    };

    let sk = st.key()?;
    let signer = match fx {
        // Unrelated key, generated now and never stored.
        Some(Fixture::WrongKey) => SigningKey::random(&mut OsRng),
        _ => sk,
    };
    let rooted = matches!(fx, Some(Fixture::RootedClaim));
    let ds = DeviceState {
        os_tier: OsTier::Software,
        attestation_ok: false,
        rooted_jailbroken_flag: rooted,
        app_version: e.app_version.clone(),
        app_build_hash: build_hash(),
        trust_tier_at_enroll: TrustTier(e.trust_tier_at_enroll.clone()),
    };
    let signed = SignedAssertion::sign(
        i.ch.challenge_id,
        i.ch.transcript_digest(),
        ds,
        None,
        &signer,
    );
    let body = json!({
        "challenge_id_hex": cid,
        "signature_der_b64": Base64::encode_string(&signed.signature),
        "device_state": {
            "os_tier": "software",
            "attestation_ok": false,
            "rooted_jailbroken_flag": rooted,
            "app_version": e.app_version,
            "app_build_hash_hex": e.app_build_hash_hex,
            "trust_tier_at_enroll": e.trust_tier_at_enroll,
        },
    });
    let mut sub = Submission {
        challenge_id_hex: cid.clone(),
        canonical_b64: item.canonical_b64.clone(),
        fixture: fixture_name.map(String::from),
        body,
        assertion_jws: None,
    };
    st.save_submission(&sub)?;
    let (s, v) = net
        .call(
            reqwest::Method::POST,
            "/v1/device/assertions",
            Some(&e.device_token),
            Some(&sub.body),
        )
        .await?;
    if s != 200 {
        return Err(http_fail(s, &v).context("submission failed"));
    }
    let jws = v["assertion_jws"]
        .as_str()
        .ok_or_else(|| anyhow!("response lacks assertion_jws"))?
        .to_string();
    sub.assertion_jws = Some(jws.clone());
    st.save_submission(&sub)?;
    let a = assess(&jws, &i.canonical, &i.ch, &pin, &profiles);
    Ok(Out {
        code: if a.contextual_ok { 0 } else { EXIT_UNTRUSTED },
        json: json!({
            "command": "approve",
            "challenge_id_hex": cid,
            "approval": how,
            "fixture": fixture_name,
            "submitted": true,
            "intent": intent_json(&i.ch, &i.display_check),
            "assertion_jws": jws,
            "labels": a.json,
        }),
        text: format!(
            "{preamble}Approval: {how}\nSigned and submitted.\n{}",
            a.text
        ),
    })
}

async fn cmd_cancel(args: &Args, st: &State) -> anyhow::Result<Out> {
    let e = st.enrollment()?;
    let cid = args.need("challenge")?.to_lowercase();
    hex16(&cid, "--challenge")?;
    let net = Net::new(args, Some(&e))?;
    // A read of the pending list only, to show what is being declined. Nothing is sent.
    let shown = match find_pending(&net, &e, &cid).await {
        Ok(item) => inspect(&e, &item)
            .map(|i| intent_text(&i.ch, &i.display_check))
            .unwrap_or_default(),
        Err(_) => String::new(),
    };
    Ok(Out::ok(
        json!({"command": "cancel", "challenge_id_hex": cid, "submitted": false,
               "note": "declined locally. Nothing was signed or submitted. The challenge stays pending on the server until it expires"}),
        format!("{shown}Cancelled: declined locally. Nothing was signed or submitted.\nThe challenge stays pending on the server until it expires.\n"),
    ))
}

async fn cmd_revoke(args: &Args, st: &State) -> anyhow::Result<Out> {
    let mut e = st.enrollment()?;
    if let Some(at) = e.revoked_at_ms {
        bail!("this simulated device was already revoked at {at}");
    }
    let net = Net::new(args, Some(&e))?;
    let c = confirm(
        args,
        "Revoke this simulated device? It cannot approve anything afterwards.",
    )?;
    let how = match c {
        Confirm::Yes(how) => how,
        other => return Ok(refused("revoke", None, &other)),
    };
    let sk = st.key()?;
    let did = DeviceId(hex16(&e.device_id_hex, "device id")?);
    let issued_at_ms = now_ms();
    let sig: Signature = sk.sign(&device_revoke_input(&did, issued_at_ms));
    let body = json!({"issued_at_ms": issued_at_ms, "signature_der_b64": Base64::encode_string(&der(sig))});
    let (s, v) = net
        .call(
            reqwest::Method::POST,
            "/v1/device/revoke",
            Some(&e.device_token),
            Some(&body),
        )
        .await?;
    if s != 200 {
        return Err(http_fail(s, &v).context("revocation failed"));
    }
    let at = v["revoked_at_ms"].as_i64().unwrap_or(0);
    e.revoked_at_ms = Some(at);
    st.save_enrollment(&e)?;
    let note =
        "Assertions issued before the revocation stay valid until they expire (30 s lifetime)";
    Ok(Out::ok(
        json!({"command": "revoke", "approval": how, "device_id_hex": e.device_id_hex,
               "device_lifecycle": "revoked", "revoked_at_ms": at, "signed_by": "device key", "note": note}),
        format!(
            "Approval: {how}\nDevice-signed revocation accepted.\n  Device lifecycle: revoked at {at}\n  {note}.\n"
        ),
    ))
}

async fn cmd_status(args: &Args, st: &State) -> anyhow::Result<Out> {
    let dir_mode = mode_of(&st.dir)?;
    let key_mode = mode_of(&st.path(KEY_FILE)).ok();
    let e = match st.enrollment() {
        Ok(e) => e,
        Err(_) => {
            return Ok(Out::ok(
                json!({"command": "status", "enrolled": false, "state_dir": st.dir,
                       "state_dir_mode": format!("{dir_mode:o}")}),
                format!(
                    "Not enrolled.\n  State directory: {} (mode {dir_mode:o})\n",
                    st.dir.display()
                ),
            ))
        }
    };
    let net = Net::new(args, Some(&e))?;
    let server = match fetch_pending(&net, &e).await {
        Ok(items) => format!("device token accepted, {} pending", items.len()),
        Err(err) => format!("device token refused or unreachable ({err})"),
    };
    let lifecycle = match e.revoked_at_ms {
        Some(at) => format!("revoked at {at}"),
        None => "active (as far as this device knows)".into(),
    };
    let key_mode_s = key_mode
        .map(|m| format!("{m:o}"))
        .unwrap_or_else(|| "missing".into());
    Ok(Out::ok(
        json!({
            "command": "status",
            "enrolled": true,
            "device_id_hex": e.device_id_hex,
            "user_id_hex": e.user_id_hex,
            "enrolled_at_ms": e.enrolled_at_ms,
            "hardware_assurance": e.hardware_assurance,
            "trust_tier_at_enroll": e.trust_tier_at_enroll,
            "device_lifecycle": lifecycle,
            "server": server,
            "base_url": net.base,
            "state_dir": st.dir,
            "state_dir_mode": format!("{dir_mode:o}"),
            "key_file_mode": key_mode_s,
        }),
        format!(
            "  Device id:          {}\n  User id:            {}\n  Hardware assurance: {}\n  Device lifecycle:   {lifecycle}\n  Server:             {server}\n  Base URL:           {}\n  State directory:    {} (mode {dir_mode:o}, key file mode {key_mode_s})\n",
            e.device_id_hex,
            e.user_id_hex,
            e.hardware_assurance,
            net.base,
            st.dir.display()
        ),
    ))
}

async fn cmd_verify(args: &Args, st: &State) -> anyhow::Result<Out> {
    let cid = args.need("challenge")?.to_lowercase();
    let sub = st.submission(&cid)?;
    let jws = sub
        .assertion_jws
        .clone()
        .ok_or_else(|| anyhow!("no assertion stored for challenge {cid}"))?;
    let (canonical, ch) = decode_canonical(&sub.canonical_b64)?;
    let pin = load_pin(args)?;
    let a = assess(&jws, &canonical, &ch, &pin, &accepted_profiles(args));
    Ok(Out {
        code: if a.contextual_ok { 0 } else { EXIT_UNTRUSTED },
        json: json!({"command": "verify", "challenge_id_hex": cid, "labels": a.json}),
        text: format!(
            "Offline re-verification of the stored assertion for {cid}\n{}",
            a.text
        ),
    })
}

async fn cmd_resubmit(args: &Args, st: &State) -> anyhow::Result<Out> {
    let e = st.enrollment()?;
    let cid = args.need("challenge")?.to_lowercase();
    let sub = st.submission(&cid)?;
    let (canonical, ch) = decode_canonical(&sub.canonical_b64)?;
    let pin = load_pin(args)?;
    let net = Net::new(args, Some(&e))?;
    let (s, v) = net
        .call(
            reqwest::Method::POST,
            "/v1/device/assertions",
            Some(&e.device_token),
            Some(&sub.body),
        )
        .await?;
    if s != 200 {
        return Err(http_fail(s, &v).context("resubmission refused"));
    }
    let jws = v["assertion_jws"]
        .as_str()
        .ok_or_else(|| anyhow!("response lacks assertion_jws"))?
        .to_string();
    let a = assess(&jws, &canonical, &ch, &pin, &accepted_profiles(args));
    Ok(Out {
        code: if a.contextual_ok { 0 } else { EXIT_UNTRUSTED },
        json: json!({"command": "resubmit", "challenge_id_hex": cid, "replay_test": true,
                     "assertion_jws": jws, "labels": a.json}),
        text: format!(
            "REPLAY TEST: resubmitted the exact signed body already used for {cid}\n{}",
            a.text
        ),
    })
}

async fn run(args: &Args) -> anyhow::Result<Out> {
    if args.cmd == "help" {
        return Ok(Out::ok(json!({"usage": USAGE}), format!("{USAGE}\n")));
    }
    let st = State::open(args)?;
    match args.cmd.as_str() {
        "enroll" => cmd_enroll(args, &st).await,
        "pending" => cmd_pending(args, &st).await,
        "show" => cmd_show(args, &st).await,
        "approve" => cmd_approve(args, &st).await,
        "cancel" => cmd_cancel(args, &st).await,
        "revoke" => cmd_revoke(args, &st).await,
        "status" => cmd_status(args, &st).await,
        "verify" => cmd_verify(args, &st).await,
        "resubmit" => cmd_resubmit(args, &st).await,
        other => bail!("unknown command {other}. {USAGE}"),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args = match Args::parse() {
        Ok(a) => a,
        Err(e) => {
            println!("{LABEL}\n{e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let json_mode = args.has("json");
    let out = match run(&args).await {
        Ok(o) => o,
        Err(e) => Out {
            code: EXIT_ERROR,
            json: json!({"error": format!("{e:#}")}),
            text: format!("error: {e:#}\n"),
        },
    };
    if json_mode {
        let mut v = out.json;
        if let Value::Object(m) = &mut v {
            m.insert("label".into(), json!(LABEL));
            m.insert("ok".into(), json!(out.code == 0));
            m.insert("exit_code".into(), json!(out.code));
        }
        println!("{v}");
    } else {
        print!("{LABEL}\n{}", out.text);
    }
    ExitCode::from(out.code)
}

/// Accept only `http://127.0.0.1[:port]`, `http://localhost[:port]` or `http://[::1][:port]`.
fn check_loopback_url(url: &str) -> anyhow::Result<()> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| anyhow!("--base-url must be a loopback http URL"))?;
    let authority = rest.split('/').next().unwrap_or("");
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let port_ok = match authority.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || authority.starts_with('[') => {
            h.is_empty() || p.is_empty() || p.chars().all(|c| c.is_ascii_digit())
        }
        _ => true,
    };
    if !matches!(host, "127.0.0.1" | "localhost" | "::1") || !port_ok || authority.contains('@') {
        bail!("--base-url must be a loopback http URL (127.0.0.1, localhost or [::1])");
    }
    Ok(())
}

#[cfg(test)]
mod url_tests {
    use super::check_loopback_url;

    #[test]
    fn only_loopback_http_is_accepted() {
        for ok in [
            "http://127.0.0.1:8080",
            "http://localhost:9",
            "http://[::1]:8080",
            "http://127.0.0.1",
        ] {
            assert!(check_loopback_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "https://127.0.0.1:8080",
            "http://192.168.1.5:8080",
            "http://example.com",
            "http://127.0.0.1.evil.com:8080",
            "http://evil@127.0.0.1:8080",
            "http://localhost.evil:80",
            "ftp://127.0.0.1",
        ] {
            assert!(check_loopback_url(bad).is_err(), "{bad}");
        }
    }
}
