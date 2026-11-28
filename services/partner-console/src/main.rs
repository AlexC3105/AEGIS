//! `aegis-partner-console`: loopback-only browser console for the local AEGIS demonstration.
//!
//! Usage:
//!   aegis-partner-console [--bind <ADDR>] [--config-dir <DIR>] [--base-url <URL>]
//!                         [--state-dir <DIR>] [--accept-profiles <LIST>]
//!
//! Settings (flag, then environment, then default):
//!   --bind              AEGIS_CONSOLE_BIND             127.0.0.1:8090, loopback only
//!   --config-dir        AEGIS_CONFIG_DIR               required (aegis-demo-backend init-dev)
//!   --base-url          AEGIS_BASE_URL                 http://127.0.0.1:8080, loopback only
//!   --state-dir         AEGIS_CONSOLE_STATE_DIR        <config dir>/partner-console
//!   --accept-profiles   AEGIS_CONSOLE_ACCEPT_PROFILES  strict
//!   (issuer override)   AEGIS_ISSUER                   pinned issuer from backend-public.json
//!
//! Demonstration-profile assertions are accepted only with an explicit
//! `--accept-profiles strict,portfolio-demo-v1`. Tokens are never printed.

use aegis_partner_console::{
    check_loopback, parse_profiles, serve, ConsoleConfig, DEFAULT_BASE_URL, DEFAULT_BIND,
};
use anyhow::{anyhow, bail, Context};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage: aegis-partner-console [--bind <ADDR>] [--config-dir <DIR>] \
[--base-url <URL>] [--state-dir <DIR>] [--accept-profiles strict|strict,portfolio-demo-v1]";

fn setting(flags: &HashMap<String, String>, flag: &str, env: &str) -> Option<String> {
    flags
        .get(flag)
        .cloned()
        .or_else(|| std::env::var(env).ok().filter(|v| !v.is_empty()))
}

async fn run() -> anyhow::Result<()> {
    let mut flags = HashMap::new();
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        if a == "--help" || a == "help" {
            println!("{USAGE}");
            return Ok(());
        }
        let name = a
            .strip_prefix("--")
            .ok_or_else(|| anyhow!("unexpected argument {a}. {USAGE}"))?;
        let v = it
            .next()
            .ok_or_else(|| anyhow!("missing value for --{name}"))?;
        if !matches!(
            name,
            "bind" | "config-dir" | "base-url" | "state-dir" | "accept-profiles"
        ) {
            bail!("unknown flag --{name}. {USAGE}");
        }
        flags.insert(name.to_string(), v);
    }
    let bind: std::net::SocketAddr = setting(&flags, "bind", "AEGIS_CONSOLE_BIND")
        .unwrap_or_else(|| DEFAULT_BIND.into())
        .parse()
        .context("bind address is not a socket address")?;
    check_loopback(&bind)?;
    let config_dir = PathBuf::from(
        setting(&flags, "config-dir", "AEGIS_CONFIG_DIR")
            .ok_or_else(|| anyhow!("AEGIS_CONFIG_DIR or --config-dir is required"))?,
    );
    let base_url =
        setting(&flags, "base-url", "AEGIS_BASE_URL").unwrap_or_else(|| DEFAULT_BASE_URL.into());
    let state_dir = setting(&flags, "state-dir", "AEGIS_CONSOLE_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| config_dir.join("partner-console"));
    let profiles = parse_profiles(
        &setting(&flags, "accept-profiles", "AEGIS_CONSOLE_ACCEPT_PROFILES")
            .unwrap_or_else(|| "strict".into()),
    )?;
    let cfg = ConsoleConfig::load(
        &config_dir,
        &base_url,
        profiles.clone(),
        state_dir.clone(),
        std::env::var("AEGIS_ISSUER").ok().filter(|v| !v.is_empty()),
    )?;
    println!(
        "aegis-partner-console: backend {base_url}, accepted profiles {}, pinned kid {}, state dir {}",
        profiles.join(","),
        cfg.pin.kid,
        state_dir.display()
    );
    serve(cfg, bind).await
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("aegis-partner-console: {e}");
            ExitCode::from(1)
        }
    }
}
