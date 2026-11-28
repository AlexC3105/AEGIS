# AEGIS

## Proprietary Software | Source Visible

**All rights reserved.**

This repository is provided solely for professional evaluation, technical review and portfolio demonstration.

Source visibility does not constitute an open-source license or grant general permission to reuse the software.

Copying, modification, redistribution, creation of derivative works, commercial use and deployment require prior written authorization from the copyright holder, except where permitted by applicable law, existing license rights or GitHub's Terms of Service.

Third-party components remain subject to their respective licenses.

See [LICENSE](LICENSE) for applicable terms.

[![CI](https://github.com/AlexC3105/AEGIS/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AlexC3105/AEGIS/actions/workflows/ci.yml?query=branch%3Amain)

**AEGIS: Authenticated Electronic Global Identity System**

## Overview

AEGIS is a local demonstration of cryptographic trust and financial intent verification. A synthetic partner, such
as a bank, asks AEGIS to confirm one specific action, for example a payment of $25.00 to a named recipient. The
user's enrolled device decodes that exact action, shows it, and signs it with a device-bound key after a local
approval. A bounded demonstration backend checks the signature and the enrollment, applies a labelled assurance
profile and returns an Ed25519-signed trust assertion. The partner then verifies that assertion on its own with a
pinned key and compares it with the request it actually sent.

> **Status:** a local portfolio demonstration. No money moves and no bank, card network, payment processor or other
> financial institution is integrated. It is not production software, it holds no certification or compliance
> status, and it has not been externally audited.

## What is kept separate

AEGIS reports each part of a decision on its own. None of them is inferred from another.

| Concern | What it answers in this edition |
| --- | --- |
| Authentication | Who is calling. Partners use a bearer token, devices use a device token issued at enrollment, the local operator uses an admin token. |
| Device assurance | Whether the key is proven to live in secure hardware. It is always `unverified` here, because platform attestation is not verified. |
| User verification | Whether a person approved on the device. The Android key needs an OS prompt per signature, which the server cannot prove, so it is reported as `os_gated_unverified`. |
| Intent verification | Whether the signed bytes describe exactly the action the partner requested. The device and the partner each check it independently. |
| Policy outcome | `verified`, `step_up_required` or `denied`, under an explicitly named assurance profile. |
| Financial authorization | Never performed by AEGIS. The synthetic partner makes its own synthetic decision, and nothing is paid. |

## Architecture

```
  Partner side (synthetic)               aegis-demo-backend (loopback only)       Device side
  ------------------------               ----------------------------------       -----------
  Partner console (browser UI)           axum HTTP API                            Android app (Kotlin, Compose)
    | same-origin JSON, CSRF header        partner routes  (partner bearer)         Keystore P-256 key
    v                                      device routes   (device token)           OS prompt per signature
  aegis-partner-console (Rust) --HTTP-->   admin routes    (admin token)            aegis-uniffi: decode, verify
    holds partner and admin tokens       bounded policy (strict, demo profile)     or
    keeps its own canonical bytes        SQLite, single writer, BEGIN IMMEDIATE    aegis-device-sim (Rust CLI)
    verifies with the pinned key         audit chain v2, signed checkpoints          software P-256 key, labelled
  aegis-partner-sim (Rust CLI)           Ed25519 development signing key             explicit approve or cancel

  Shared Rust core: crypto-core (TLV encoding, signing inputs, display derivation, assertion
  verification, audit chain and checkpoints). aegis-uniffi exposes it to Kotlin.
```

Trust anchors are distributed out of band. `aegis-demo-backend init-dev` writes the public key, key id and issuer,
and every relying party pins them. The backend never serves its key. See [architecture](docs/architecture.md).

## Trust ceremony

```
Partner                     Backend                          Device
   | enrollment code ------->|                                 |
   |<------ code (300 s) ----|                                 |
   |        (code given to the device operator)                |
   |                         |<--- enroll: code, key, PoP -----|
   |                         |---- device token, unverified -->|
   | challenge: type, amount, currency, party                  |
   |------------------------>|  derive display, store canonical bytes
   |<-- canonical bytes -----|                                 |
   |   (partner keeps its own copy and checks it matches its request)
   |                         |<--- pending (device token) -----|
   |                         |---- canonical bytes ----------->|
   |                         |        decode, check display, show intent, OS prompt or explicit approval
   |                         |<--- signature over signing input
   |                         |  one write transaction: consume, verify, decide, sign, audit, commit
   |                         |---- signed assertion ---------->|  device verifies with pinned key and context
   |<-- signed assertion ----|                                 |
   | verify: pinned key, kid, issuer, partner, challenge, nonce, intent digest, time, accepted profiles
   | partner makes its own synthetic decision (no money moves)
```

Step by step explanation: [trust ceremony](docs/trust-ceremony.md). HTTP routes and the assertion schema:
[wire contract](docs/wire-contract.md).

## Assurance labels

| Label | Meaning in this edition |
| --- | --- |
| Signature verification | The assertion's Ed25519 signature is valid over the exact received bytes for the pinned key id |
| Contextual verification | Issuer, partner, challenge, nonce, intent digest, time and accepted profile all match |
| Enrollment authorization | The device enrolled with this partner's single-use code and proof of possession, and the link is active |
| Intent verification | The relying party's own canonical bytes match its request and the assertion digest |
| Hardware assurance | Always `unverified`. Platform attestation is not verified. |
| User verification | `os_gated_unverified`. The Android key needs an OS prompt per use, which the server cannot prove. The simulated device has none, as its labels state. |
| Policy outcome | `verified`, `step_up_required` or `denied`. Revocation is a separate lifecycle state. |
| Demonstration profile | `strict` (default) or `portfolio-demo-v1` (explicit opt-in). Demo results carry a prominent banner and are rejected by strict relying parties. |

Under `strict` the best possible outcome is `step_up_required`, because this edition cannot produce verified hardware
evidence. Only `portfolio-demo-v1` can return `verified`, and every such assertion says `profile: portfolio-demo-v1,
hardware: unverified`. Details: [assurance model](docs/assurance-model.md).

## Technology stack

| Layer | Technology |
| --- | --- |
| Shared core | Rust 1.95.0, `crypto-core` (TLV, SHA-256, ECDSA P-256 with `p256`, Ed25519 with `ed25519-dalek`), UniFFI 0.28 in `aegis-uniffi` |
| Demonstration backend | `aegis-demo-backend`: axum 0.7, tokio, sqlx with SQLite in WAL mode |
| Partner side | `aegis-partner-console` (Rust server, plain HTML, CSS and JavaScript, no framework or CDN), `aegis-partner-sim` (Rust CLI) |
| Device side | Android app in Kotlin 2.0.20 with Jetpack Compose, Android Keystore, BiometricPrompt and Ktor 2.3.13. `aegis-device-sim` (Rust CLI) as a labelled simulated device. |
| Android build | Android Gradle Plugin 8.5.2, Gradle 8.9 (checksum pinned), compileSdk 34, minSdk 30, NDK 27.1.12297006, `cargo-ndk` |
| Tests | Rust integration suites, a bash demonstration harness, headless Chrome over the DevTools protocol with axe-core, JVM unit tests and Android lint |
| CI | GitHub Actions with actions pinned to commit SHAs and a read-only token |

## Screenshots

All screenshots use synthetic partners, users and recipients.

| Partner console overview | Canonical intent | Demo verified |
| --- | --- | --- |
| ![Partner console overview](docs/screenshots/partner-console-overview.png) | ![Canonical intent](docs/screenshots/canonical-intent.png) | ![Demo verified](docs/screenshots/demo-verified.png) |
| **Strict step-up** | **Denied** | **Revoked** |
| ![Strict step-up](docs/screenshots/strict-step-up.png) | ![Denied](docs/screenshots/denied.png) | ![Revoked](docs/screenshots/revoked.png) |
| **Audit verification** | **Android approval** | **Android result** |
| ![Audit verification](docs/screenshots/audit-verification.png) | ![Android approval](docs/screenshots/android-approval.png) | ![Android result](docs/screenshots/android-result.png) |

The Android screenshots come from an emulator. Approval there uses the device credential (PIN), not a biometric.

## Run the demonstration

Requirements: Rust 1.95.0, bash, curl, sqlite3, awk, grep, sed and mktemp. No Android SDK, emulator or adb is needed.

```bash
git clone https://github.com/AlexC3105/AEGIS.git
cd AEGIS
scripts/demo/run-demo.sh
```

The script builds the binaries with `cargo build --locked`, creates a temporary directory with `mktemp -d`, runs
`aegis-demo-backend init-dev` in it and plays Scenarios A to G with the backend, the partner harness, the simulated
device and the audit verifier. It prints the expected and the observed result of every check and exits non-zero on
any mismatch.

| Scenario | Shows |
| --- | --- |
| A | Demo profile gives a labelled `verified`. A strict partner rejects it. A partner that accepts the demo profile explicitly accepts it. |
| B | Strict profile gives `step_up_required`. Approval without a terminal and without `--yes` is refused. |
| C | The `rooted-claim` and `wrong-key` test fixtures give a real signed `denied`. No fixture can raise an outcome. |
| D | Resubmitting the same signed body gives `denied/challenge_replay`. The partner still holds only the first result. |
| E | Partner B can neither read nor consume a challenge of partner A. |
| F | Device-signed revocation. New challenges are refused. An earlier assertion stays valid until it expires after 30 s. |
| G | A signed checkpoint retained outside the database detects a modified record and tail truncation. Truncation without a checkpoint is not detected. |

Keys, tokens and databases stay in the temporary directory, which the script prints and does not delete.

### Partner console

```bash
cargo build --locked --bins
CFG="$(mktemp -d)/cfg"
target/debug/aegis-demo-backend init-dev --dir "$CFG"

# Terminal 1: backend on 127.0.0.1:8080 (strict is the default profile)
AEGIS_CONFIG_DIR="$CFG" AEGIS_ASSURANCE_PROFILE=portfolio-demo-v1 target/debug/aegis-demo-backend serve

# Terminal 2: console on http://127.0.0.1:8090
target/debug/aegis-partner-console --config-dir "$CFG" --accept-profiles strict,portfolio-demo-v1
```

Leave out `AEGIS_ASSURANCE_PROFILE` and `--accept-profiles` to see the strict behaviour. The device side can be played
by the simulated device in a third terminal, using the enrollment code and challenge id shown in the console:

```bash
DEV="$(mktemp -d)"
sim() { target/debug/aegis-device-sim --state-dir "$DEV" --config-dir "$CFG" --base-url http://127.0.0.1:8080 "$@"; }
sim enroll --code <ENROLLMENT_CODE> --user <USER_ID_HEX>
sim show --challenge <CHALLENGE_ID_HEX>
sim approve --challenge <CHALLENGE_ID_HEX> --accept-profiles strict,portfolio-demo-v1
```

Every simulated-device output starts with "SIMULATED DEVICE: software key, not hardware-backed, no biometric or OS
user verification".

## Android app

The Android app is the device client. It holds no partner or admin credential. Building it is optional and separate
from the fast path above.

- Android SDK 34, NDK 27.1.12297006 (pinned as `ndkVersion`), JDK 21
- Rust 1.95.0 with `aarch64-linux-android`, `armv7-linux-androideabi` and `x86_64-linux-android`
- `cargo-ndk` 4.1.2 and `ANDROID_NDK_HOME` set

`apps/android-app/local.properties` (gitignored):

```properties
sdk.dir=/path/to/Android/sdk
aegis.backend.url=http://10.0.2.2:8080         # optional, this is the default
aegis.backend.pubkey=<64 hex chars from aegis-demo-backend init-dev>
aegis.backend.kid=<kid from aegis-demo-backend init-dev>
aegis.issuer=aegis-local-dev                   # optional, this is the default
aegis.allowed.profiles=strict                  # strict,portfolio-demo-v1 for a labelled demo build
```

```bash
./apps/android-app/scripts/generate-kotlin-bindings.sh
./apps/android-app/scripts/build-uniffi-android.sh
cd apps/android-app
./gradlew :app:testDebugUnitTest :app:lintDebug :app:assembleDebug
```

The backend key is pinned at build time and never fetched from the server. Release builds carry empty values on
purpose and fail closed. On an emulator, approval is satisfied with the device credential (PIN, pattern or
password). The app labels that as device-credential approval, not biometric, and only debug builds allow it.
Details: [Android](docs/android.md).

## Validation evidence

The categories below are kept apart on purpose and are not added together. Everything except the review probes can be reproduced from this repository.

| Category | What it covers | Result |
| --- | --- | --- |
| Bundled tests in this edition | `cargo test --workspace --locked` across crypto-core, aegis-uniffi, the demo backend security suite, the console, partner-sim and device-sim | `105` tests passing |
| Bundled demonstration harness | `scripts/demo/run-demo.sh`, Scenarios A to G | `32` checks, 0 mismatches |
| Bundled Android tests | One JVM unit test suite of `40` tests, run in both the debug and release variants (the same tests, not separate coverage), plus Android lint | In hosted CI and a fresh clone, 38 run and pass and 2 host UniFFI tests are skipped because they need a desktop JNA dispatch library. With that library configured, all 40 pass. Lint `0` errors. |
| Browser checks | Headless Chrome drives Scenarios A, B, C, E and F in the partner console | `92` checks passing. axe-core 4.14.1 ran over `13` console page states and reported `0` violations at any impact level. This is an automated check, not a manual accessibility audit. |
| Review probes | One AI-assisted review in a separate session, with runtime probes against this edition. It is not an external professional audit. Probe scripts are not included. | No P0 or P1 findings. One P2 and four P3 findings were corrected or documented. |
| Hosted CI | `.github/workflows/ci.yml` on GitHub-hosted Ubuntu runners | The badge above shows the result for the latest commit. Recorded runs, including failed ones and their causes, are listed in [docs/testing.md](docs/testing.md). |

Concurrency tests in the demo backend suite print one-line `DEMO|...` summaries with measured counts, for example
concurrent replay of one challenge (20 rounds of 16 simultaneous submissions, 320 submissions in total: 20 decisions, 300 replay
denials, 0 server errors) and revocation racing verification (80 separate rounds, 40 with administrator revocation and 40 with
device-signed revocation: 0 verified after a committed revocation, 0 server errors).
See [testing](docs/testing.md).

## Security boundaries

- **Loopback only.** The backend and the console refuse non-loopback bind addresses.
- **Console access.** The partner console has no login. It is a single-operator demonstration on loopback. It checks
  `Origin` or `Host` and a custom header on every state-changing request, which blocks cross-site and DNS-rebinding
  requests, but any local process can drive it.
- **Trust boundary.** Local processes and the operator are inside the trust boundary. Someone with access to the
  configuration directory or the database file can read tokens or rewrite history.
- **Development signing key.** The Ed25519 key is a local file with restrictive permissions, not an HSM or KMS key,
  and it is not rotated.
- **No TLS.** Traffic is plain HTTP on loopback and on the emulator bridge.
- **Strict by default.** The backend and every relying party default to the `strict` profile. The demo profile needs
  an explicit setting on both sides.

See [security](docs/security.md) for the threat to control to test matrix.

## Known limitations

- **No verified hardware attestation.** Hardware assurance is always `unverified`.
- **No server-verifiable biometric.** The server cannot tell how the OS prompt was satisfied.
- **Replay responses.** A replayed or expired submission receives a freshly signed `denied` assertion that echoes the
  caller's self-reported claims without checking them.
- **Signature malleability.** Device ECDSA signatures are accepted in high-S form as well as low-S form. Single-use
  challenges bound the effect.
- **Rate-limit timing.** The per-device prompt budget is spent before commit, so a request that then fails still uses
  one slot.
- **Audit tail reads.** The admin audit tail reads the records and the chain head in separate statements.
- **Truncation.** Truncation after the latest retained checkpoint, or with no checkpoint at all, is not detectable.
- **Simulated device label.** Simulated-device assertions carry `os_gated_unverified` from the backend, although the
  simulated device has no OS user verification. Its own labels say so.
- **Recipient characters.** The recipient allowlist rejects legitimate non-Latin names. It is not appropriate for an
  international production identity or payment system.
- **Console login.** The partner console has no local login.

## Historical hardware evidence

On 2026-06-05 an earlier private prototype recorded a StrongBox-backed signature and a fingerprint-gated approval on a
physical phone. That record is historical. It was not re-run, it was not verified by the server, and it is not
reproducible from this edition.

## Relationship to the private implementation

This edition uses a bounded demonstration backend, `aegis-demo-backend`, written for the portfolio against the
documented wire contract. The private trust engine and partner API are not included. Concurrency and review results
obtained on the private implementation are reported as such where they are mentioned, and are not presented as
reproducible from this source.

## Licensing and AI-assistance attribution

This portfolio edition is proprietary software, source visible, all rights reserved. © 2026 Alexandr Climenco
(AlexC3105). See [LICENSE](LICENSE).

It is built on open-source crates and libraries under their own licences, listed in `Cargo.lock` and the Gradle build
files, including tokio, axum, sqlx, ed25519-dalek, p256, UniFFI, Jetpack Compose and Ktor. The browser check uses
[axe-core](https://github.com/dequelabs/axe-core), which is licensed under the Mozilla Public License 2.0. It is
fetched only during testing and is not part of this repository.

AEGIS was developed with substantial AI assistance (Anthropic Claude). Much of the code, tests and documentation was
generated with AI under the author's direction, then reviewed, tested and accepted by the author. No claim of exclusive
human authorship is made for AI-generated portions.
