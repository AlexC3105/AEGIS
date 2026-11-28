# Testing

Every suite below runs from a fresh clone. Keys, tokens and databases are created in `mktemp -d` directories, never
in the repository.

## Evidence categories

Results are reported in separate categories, so that nothing measured elsewhere is presented as reproducible here.

| Category | Reproducible from this repository | Where |
| --- | --- | --- |
| Bundled tests | Yes | Rust suites, demonstration harness, Android JVM tests and lint |
| Browser checks | Yes, with Chrome and a separately fetched axe-core | `services/partner-console/e2e/` |
| Review probes | No. AI-assisted reviews in separate sessions ran runtime probes against this edition. The probe scripts are not included. | Summarized in the README |
| Hosted CI | Yes, on GitHub-hosted Ubuntu runners | `.github/workflows/ci.yml` |

Results from the private implementation are not part of any category here. Where they are mentioned they are
labelled as private and not reproducible from this source.

## Rust workspace

Requirements: Rust 1.95.0.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

| Suite | Location | Covers |
| --- | --- | --- |
| crypto-core | `packages/crypto-core` | TLV encoding, pinned vectors for the transcript digest and signing input, display derivation, ceremony inputs, assertion verification, audit chain v2 and checkpoints |
| aegis-uniffi | `packages/aegis-uniffi` | Binding surface: decoding with the display check, contextual verification |
| Demo backend security suite | `services/demo-backend/tests/` | Enrollment authorization, code replay, proof of possession, wrong user or partner, false hardware claims, profile isolation, canonical intent, partner request matching, wrong key, expiry, single use, concurrent replay, unauthorized revocation, revocation and verification races, atomic audit under fault injection, assertion context, chain v2 integrity, checkpoint verification, generic errors, rate limits |
| Partner console | `services/partner-console/tests/` | CSRF and origin checks, no token leakage, labels for each outcome, strict rejection of demo assertions |
| Partner harness | `services/partner-sim` | Full flow with pinned verification |
| Simulated device | `services/device-sim` | Enroll, approve, cancel sends nothing, fixtures, strict rejection of demo assertions, revoke |

The concurrency tests print one-line summaries with measured counts. To see them:

```bash
cargo test --locked -p aegis-demo-backend -- --nocapture 2>&1 | grep '^DEMO|'
```

| Test | Shape | Recorded result |
| --- | --- | --- |
| Concurrent replay | 20 rounds of 16 simultaneous submissions of one signed body (320 submissions) | `20 decisions, 300 replay denials, 0 server errors` |
| Revocation and verification race, admin | 40 rounds | `0 inconsistent rounds, 0 server errors` |
| Revocation and verification race, device-signed | 40 rounds | `0 inconsistent rounds, 0 server errors` |

These are controlled correctness tests on one machine, not throughput benchmarks.

## Demonstration harness

```bash
scripts/demo/run-demo.sh                 # builds with cargo build --locked, then runs
scripts/demo/run-demo.sh --bin-dir DIR   # uses binaries that are already built
```

Requirements: bash, curl, sqlite3, awk, grep, sed and mktemp. It runs Scenarios A to G, prints the expected and the
observed result of each check and exits non-zero on any mismatch. Scenario G works on copies of the database and
drops the append-only triggers on those copies, to stand for an insider with write access to the file.

Recorded result: `32` checks, 0 mismatches.

## Browser check

```bash
services/partner-console/e2e/run-console-check.sh <path/to/axe.min.js> <evidence dir>
```

It builds the backend and the console, starts headless Chrome through the DevTools protocol, drives Scenarios A, B, C,
E and F in the console and runs axe-core in each state. Set `CHROME` to the browser binary if it is not at the macOS
default location. axe-core is not a dependency of the repository. Fetch it separately, for example:

```bash
dir="$(mktemp -d)"
(cd "$dir" && npm pack axe-core@4.14.1 --ignore-scripts)
tar -xzf "$dir/axe-core-4.14.1.tgz" -C "$dir" package/axe.min.js
```

Hosted CI verifies the tarball against a pinned sha512 integrity value before using it.

Recorded result: `92` checks, `0` serious or critical axe violations across
`13` states.

## Android

```bash
./apps/android-app/scripts/generate-kotlin-bindings.sh
./apps/android-app/scripts/build-uniffi-android.sh
cd apps/android-app
./gradlew :app:testDebugUnitTest :app:testReleaseUnitTest :app:lintDebug :app:assembleDebug :app:assembleRelease
```

The JVM tests include `FlowsTest`, `PresentersAndGatesTest`, `CeremonyRulesTest` and `HostUniffiTest`.
`PresentersAndGatesTest.buildConfigDrivesGatesAndReleaseFailsClosed` runs in both variants and checks that release
builds disable every debug allowance. `HostUniffiTest` is skipped unless a desktop `libjnidispatch` is supplied (see
[Android](android.md)).

Recorded result: `40 (each of debug and release)` tests, lint `0` errors.

## Hosted CI

`.github/workflows/ci.yml` runs on every push to `main` and every pull request, with a read-only token, no secrets
and every action pinned to a commit SHA.

| Job | Steps |
| --- | --- |
| `rust` | Rust 1.95.0, format check, clippy with warnings as errors, workspace tests, demonstration harness |
| `console` | Rust 1.95.0, axe-core 4.14.1 fetched and checked against a pinned integrity value, browser check with the runner's Chrome |
| `android` | Temurin 21, the runner's Android SDK, NDK 27.1.12297006, `cargo-ndk` 4.1.2, synthetic `local.properties` from a fresh `init-dev`, bindings, native libraries, unit tests in both variants, lint, debug and release builds, and a scan of the release dex for partner and admin routes or credential names |

Recorded hosted runs:

| Run | Commit | Result | Cause and action |
| --- | --- | --- | --- |
| 46194600399 | `b3dd50d` | failed | A harness check compared the sqlite3 exit code, which is 1 on macOS and 19 on Linux. The check now requires a non-zero exit, the trigger message and an unchanged row. |
| 46196051843 | `13ebea3` | passed | All three jobs |
| 46197367886 | `9d58bb5` | failed | The browser check gave Chrome only 10 s to publish its DevTools port on a cold runner. The wait is now up to 60 s with a clear error. Product code was unchanged. |
| 46198297739 | `3b850b3` | cancelled | Superseded automatically by the next push |
| 46198351368 | `c4c5c4f` | passed | All three jobs |

The badge in the README shows the result for the latest commit.