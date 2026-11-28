//! `aegis-demo-backend`: bounded demonstration backend for the AEGIS portfolio edition.
//! It is not the AEGIS trust engine.
//!
//! Subcommands:
//!   aegis-demo-backend init-dev --dir <DIR>    create a development configuration directory
//!   aegis-demo-backend serve                   run the HTTP server (default)
//!   aegis-demo-backend pubkey [--dir <DIR>]    print the public key, key id and issuer
//!   aegis-demo-backend audit-verify --db <PATH> [--checkpoint <FILE> (--config-dir <DIR> | --pubkey-hex <HEX> --kid <KID>)]
//!
//! Environment (serve):
//!   AEGIS_CONFIG_DIR          required, created by init-dev
//!   AEGIS_DATABASE_URL        default sqlite://<AEGIS_CONFIG_DIR>/aegis.db?mode=rwc
//!   AEGIS_ISSUER              default aegis-local-dev
//!   AEGIS_BIND_ADDR           default 127.0.0.1:8080, loopback only
//!   AEGIS_ASSURANCE_PROFILE   strict (default) or portfolio-demo-v1
//!
//! `audit-verify` prints one JSON object `{valid, chain, checkpoint}` and exits 0 when
//! valid, 1 when invalid and 2 on a usage or I/O error. Tokens and keys are never printed.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use aegis_crypto_core::audit::{
    verify_against_checkpoint, verify_records, FullReport, SignedCheckpoint,
};
use aegis_demo_backend::config::{init_dev, LoadedConfig, DEFAULT_ISSUER, PUBLIC_FILE};
use aegis_demo_backend::{
    build_app, read_audit_file, AppContext, AppContextConfig, AssuranceProfile,
};
use anyhow::{anyhow, bail, Context};
use ed25519_dalek::VerifyingKey;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage: aegis-demo-backend [serve | init-dev --dir <DIR> | pubkey [--dir <DIR>] | audit-verify --db <PATH> [--checkpoint <FILE> (--config-dir <DIR> | --pubkey-hex <HEX> --kid <KID>)]]";

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (cmd, rest) = match args.split_first() {
        None => ("serve", &[][..]),
        Some((c, r)) => (c.as_str(), r),
    };
    if cmd == "audit-verify" {
        return audit_verify(rest).await;
    }
    let result = match cmd {
        "serve" if rest.is_empty() => serve().await,
        "init-dev" => init(rest),
        "pubkey" => pubkey(rest),
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(anyhow!("{USAGE}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn dir_arg(rest: &[String]) -> anyhow::Result<Option<PathBuf>> {
    match rest {
        [] => Ok(None),
        [flag, dir] if flag == "--dir" => Ok(Some(PathBuf::from(dir))),
        _ => bail!("{USAGE}"),
    }
}

fn issuer() -> String {
    std::env::var("AEGIS_ISSUER").unwrap_or_else(|_| DEFAULT_ISSUER.to_string())
}

fn config_dir_env() -> anyhow::Result<PathBuf> {
    std::env::var("AEGIS_CONFIG_DIR")
        .map(PathBuf::from)
        .context(
        "AEGIS_CONFIG_DIR is required (create one with `aegis-demo-backend init-dev --dir <DIR>`)",
    )
}

fn init(rest: &[String]) -> anyhow::Result<()> {
    let dir = dir_arg(rest)?.ok_or_else(|| anyhow!("{USAGE}"))?;
    let report = init_dev(&dir, &issuer())?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn pubkey(rest: &[String]) -> anyhow::Result<()> {
    let dir = match dir_arg(rest)? {
        Some(d) => d,
        None => config_dir_env()?,
    };
    let cfg = LoadedConfig::load(&dir)?;
    println!("{}", serde_json::to_string_pretty(&cfg.public(&issuer()))?);
    Ok(())
}

async fn serve() -> anyhow::Result<()> {
    use tracing_subscriber::{fmt, EnvFilter};
    fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let dir = config_dir_env()?;
    let cfg = LoadedConfig::load(&dir)?;
    let bind: std::net::SocketAddr = std::env::var("AEGIS_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".into())
        .parse()
        .context("AEGIS_BIND_ADDR is not a socket address")?;
    if !bind.ip().is_loopback() {
        bail!("refusing non-loopback address {bind}: this demonstration build serves plain HTTP");
    }
    let profile = match std::env::var("AEGIS_ASSURANCE_PROFILE") {
        Err(_) => AssuranceProfile::Strict,
        Ok(s) => AssuranceProfile::parse(&s).ok_or_else(|| {
            anyhow!("AEGIS_ASSURANCE_PROFILE must be strict or portfolio-demo-v1")
        })?,
    };
    let db = std::env::var("AEGIS_DATABASE_URL").unwrap_or_else(|_| {
        format!(
            "sqlite://{}?mode=rwc",
            dir.join("aegis.db").to_string_lossy()
        )
    });
    precreate_private_db(&db)?;
    let ctx = AppContext::start(AppContextConfig::from_loaded(&cfg, db, issuer(), profile)).await?;
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(addr = %bind, profile = profile.as_str(), "listening");
    axum::serve(listener, build_app(ctx)).await?;
    Ok(())
}

#[derive(Default)]
struct VerifyArgs {
    db: Option<PathBuf>,
    checkpoint: Option<PathBuf>,
    config_dir: Option<PathBuf>,
    pubkey_hex: Option<String>,
    kid: Option<String>,
}

fn parse_verify_args(rest: &[String]) -> Result<VerifyArgs, String> {
    let mut a = VerifyArgs::default();
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let val = it
            .next()
            .cloned()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        match flag.as_str() {
            "--db" => a.db = Some(val.into()),
            "--checkpoint" => a.checkpoint = Some(val.into()),
            "--config-dir" => a.config_dir = Some(val.into()),
            "--pubkey-hex" => a.pubkey_hex = Some(val),
            "--kid" => a.kid = Some(val),
            other => return Err(format!("unknown argument {other}. {USAGE}")),
        }
    }
    if a.db.is_none() {
        return Err(USAGE.into());
    }
    Ok(a)
}

fn load_pin(a: &VerifyArgs) -> Result<(VerifyingKey, String), String> {
    let (pk, kid) = if let Some(dir) = &a.config_dir {
        let raw = std::fs::read(dir.join(PUBLIC_FILE))
            .map_err(|e| format!("cannot read {PUBLIC_FILE}: {e}"))?;
        let v: serde_json::Value =
            serde_json::from_slice(&raw).map_err(|_| format!("{PUBLIC_FILE} is not JSON"))?;
        match (v["public_key_hex"].as_str(), v["kid"].as_str()) {
            (Some(p), Some(k)) => (p.to_string(), k.to_string()),
            _ => return Err(format!("{PUBLIC_FILE} lacks public_key_hex or kid")),
        }
    } else {
        match (&a.pubkey_hex, &a.kid) {
            (Some(p), Some(k)) => (p.clone(), k.clone()),
            _ => return Err("a checkpoint needs --config-dir or --pubkey-hex and --kid".into()),
        }
    };
    let bytes: [u8; 32] = hex::decode(pk)
        .ok()
        .and_then(|b| b.as_slice().try_into().ok())
        .ok_or("public key must be 32 bytes of hex")?;
    let vk = VerifyingKey::from_bytes(&bytes).map_err(|_| "invalid Ed25519 public key")?;
    Ok((vk, kid))
}

async fn audit_verify(rest: &[String]) -> ExitCode {
    let run = async {
        let a = parse_verify_args(rest)?;
        let db = a.db.clone().ok_or(USAGE)?;
        let records = read_audit_file(&db).await.map_err(|e| format!("{e:#}"))?;
        let chain = verify_records(&records);
        let checkpoint = match &a.checkpoint {
            None => None,
            Some(path) => {
                let raw =
                    std::fs::read(path).map_err(|e| format!("cannot read checkpoint: {e}"))?;
                let cp: SignedCheckpoint =
                    serde_json::from_slice(&raw).map_err(|_| "checkpoint JSON is malformed")?;
                let (vk, kid) = load_pin(&a)?;
                Some(verify_against_checkpoint(&records, &cp, &vk, &kid))
            }
        };
        Ok::<_, String>(FullReport { chain, checkpoint })
    };
    match run.await {
        Ok(r) => {
            let valid = r.valid();
            println!(
                "{}",
                serde_json::json!({"valid": valid, "chain": r.chain, "checkpoint": r.checkpoint})
            );
            if valid {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}

/// Create the SQLite file owner-only before SQLite opens it. SQLite gives its `-wal` and
/// `-shm` companions the same permissions as the main file.
fn precreate_private_db(url: &str) -> anyhow::Result<()> {
    let Some(rest) = url.strip_prefix("sqlite://") else {
        return Ok(());
    };
    let path = rest.split('?').next().unwrap_or("");
    if path.is_empty() || path == ":memory:" {
        return Ok(());
    }
    let p = std::path::Path::new(path);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(p)
            .map_err(|e| anyhow!("cannot create database file {}: {e}", p.display()))?;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| anyhow!("cannot restrict database file {}: {e}", p.display()))?;
    }
    Ok(())
}
