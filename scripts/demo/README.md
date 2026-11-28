# AEGIS demonstration harness

`run-demo.sh` runs the demonstration scenarios A to G end to end on one machine.
It needs no Android SDK, emulator or adb. The device role is played by `aegis-device-sim`,
a simulated device with a software key. The backend is `aegis-demo-backend`, the bounded
demonstration backend of the portfolio edition. It is not the AEGIS trust engine.

## Requirements

- A Rust toolchain (only when the script builds the binaries itself)
- bash, curl, sqlite3, awk, grep, sed and mktemp

## Run

```sh
scripts/demo/run-demo.sh                    # builds with cargo build --locked, then runs
scripts/demo/run-demo.sh --bin-dir DIR      # uses binaries that are already built
```

The script prints each check with the expected and the observed result. It exits with a
non-zero status when any check does not match.

## What it does

1. Creates a temporary directory with `mktemp -d` and runs `aegis-demo-backend init-dev` in it.
2. Starts the backend on 127.0.0.1 on a free port. It restarts the backend to switch between
   the `strict` and `portfolio-demo-v1` profiles. The signing key stays the same because it
   lives in the configuration directory.
3. Uses `aegis-partner-sim` for the partners, `aegis-device-sim` for the device and
   `aegis-demo-backend audit-verify` for the audit log.

| Scenario | Shows |
| --- | --- |
| A | Demo profile gives `verified` with reason `ok_demo_profile_software_key`, labelled demonstration only with hardware unverified. A strict partner rejects it. A partner that passes `--accept-profiles strict,portfolio-demo-v1` accepts it. |
| B | Strict profile gives `step_up_required`. Approval without a terminal and without `--yes` is refused. |
| C | The `rooted-claim` and `wrong-key` test fixtures give a real signed `denied`. |
| D | Resubmitting the same signed body gives `denied/challenge_replay`. The partner still holds only the first authorization. |
| E | Partner B can neither read nor consume a challenge of partner A. Partner A's challenge completes afterwards. |
| F | Device-signed revocation. New challenges are refused. An assertion issued before the revocation stays valid until it expires after 30 s. |
| G | A signed checkpoint is retained outside the database. Intact copy verifies. A modified record is detected. Tail truncation is detected against the checkpoint and is not detected without it. |

Scenario G works on copies of the database. It drops the append-only triggers on those
copies. This stands for an insider with write access to the database file, which the
triggers alone cannot stop.

## Simulated device

Every `aegis-device-sim` output starts with
"SIMULATED DEVICE: software key, not hardware-backed, no biometric or OS user verification".
It always claims `os_tier: software`, no secure-hardware key and not rooted. The test
fixtures can only lower an outcome.

## Secrets

Keys, tokens, databases and device state stay in the temporary directory. The script
prints its path at the start and at the end and does not delete it. Delete it yourself
when you are done. Nothing is written to the repository.
