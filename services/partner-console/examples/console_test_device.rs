//! TEST ONLY simulated device helper for the console browser check
//! (`e2e/run-console-check.sh`). It is not the device CLI (`services/device-sim`).
//! SIMULATED DEVICE: software key, not hardware-backed, no biometric or OS user verification.
//!
//! Usage:
//!   console_test_device enroll  --base <URL> --state <FILE> --code <CODE> --user <HEX>
//!   console_test_device approve --base <URL> --state <FILE> --challenge <HEX>
//!                               [--fixture honest|rooted-claim|wrong-key]
//!
//! The state file holds a software key and a device token. Keep it in a mktemp directory.
//! Output is one JSON line without the token or key.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../tests/support/device.rs"]
mod device;

use anyhow::{anyhow, bail};
use serde_json::json;
use std::collections::HashMap;
use std::path::PathBuf;

async fn run() -> anyhow::Result<serde_json::Value> {
    let mut args = std::env::args().skip(1);
    let cmd = args.next().ok_or_else(|| anyhow!("missing command"))?;
    let mut f = HashMap::new();
    while let Some(a) = args.next() {
        let k = a
            .strip_prefix("--")
            .ok_or_else(|| anyhow!("unexpected {a}"))?
            .to_string();
        f.insert(k, args.next().ok_or_else(|| anyhow!("missing value"))?);
    }
    let get = |k: &str| f.get(k).cloned().ok_or_else(|| anyhow!("missing --{k}"));
    let base = get("base")?;
    let state = PathBuf::from(get("state")?);
    let http = reqwest::Client::new();
    match cmd.as_str() {
        "enroll" => {
            let dev = device::enroll(&http, &base, &get("code")?, &get("user")?).await?;
            device::save(&dev, &state)?;
            Ok(
                json!({ "label": device::LABEL, "device_id_hex": dev.device_hex, "user_id_hex": dev.user_hex }),
            )
        }
        "approve" => {
            let dev = device::load(&state)?;
            let fixture =
                device::Fixture::parse(f.get("fixture").map(String::as_str).unwrap_or("honest"))?;
            let (st, v) = device::approve(&http, &base, &dev, &get("challenge")?, fixture).await?;
            Ok(json!({
                "label": device::LABEL,
                "fixture": format!("{fixture:?}"),
                "backend_http_status": st,
                "submitted": st == 200,
                "error_code": v["error"]["code"],
            }))
        }
        other => bail!("unknown command {other}"),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(v) => {
            println!("{v}");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            println!("{}", json!({ "ok": false, "error": e.to_string() }));
            std::process::ExitCode::from(1)
        }
    }
}
