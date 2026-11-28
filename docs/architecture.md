# Architecture

AEGIS in this edition is a set of Rust crates, a browser console and an Android app that together run one local
trust ceremony. Everything binds to loopback. Nothing talks to a real bank, card network or payment processor.

## Components

| Component | Path | Role |
| --- | --- | --- |
| `crypto-core` | `packages/crypto-core` | Shared cryptographic contract: TLV encoding of challenges and device state, transcript digest, domain-separated signing inputs, deterministic display derivation, ECDSA P-256 device signature checks, Ed25519 trust assertions with `verify_compact`, audit chain v2 and signed checkpoints |
| `aegis-uniffi` | `packages/aegis-uniffi` | UniFFI 0.28 binding of `crypto-core` for Kotlin. It exposes challenge decoding with the display check and full contextual assertion verification. |
| `aegis-demo-backend` | `services/demo-backend` | Bounded demonstration backend written for this edition. HTTP API, enrollment, challenges, policy, assertion signing, revocation, audit log and an `audit-verify` subcommand. It is not the AEGIS trust engine. |
| `aegis-partner-console` | `services/partner-console` | Browser console for a single local operator. It plays the synthetic partners and a clearly labelled local operator section. |
| `aegis-partner-sim` | `services/partner-sim` | Command line partner harness used by the demonstration script |
| `aegis-device-sim` | `services/device-sim` | Command line simulated device with a labelled software key and honest claims |
| Android app | `apps/android-app` | Device client with an Android Keystore P-256 key and an OS prompt per signature |
| Demonstration harness | `scripts/demo/run-demo.sh` | Scenarios A to G end to end, without Android tooling |

## Diagram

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

  Shared Rust core: crypto-core. aegis-uniffi exposes it to Kotlin.
```

The same `crypto-core` code builds the challenge on the backend, decodes it on the device (directly in the simulated
device, through UniFFI on Android) and verifies the assertion on the partner side and the device side. There is one
implementation of each byte format.

## Configuration and trust anchors

`aegis-demo-backend init-dev --dir <DIR>` creates the directory with mode 0700 and writes:

| File | Mode | Content |
| --- | --- | --- |
| `signing-key.ed25519` | 0600 | 32-byte Ed25519 seed, the development signing key |
| `admin-token` | 0600 | Local operator token |
| `partners.json` | 0600 | Two synthetic partners, each with a name, a partner id and a token |
| `backend-public.json` | | `{public_key_hex, kid, issuer}`, the public pin for relying parties |

The key id is `aegis-dev-` followed by the first 16 hex characters of SHA-256 of the public key. The issuer defaults
to `aegis-local-dev`. `init-dev` prints only public values and file paths. Tokens are never printed or logged.

`aegis-demo-backend serve` (the default subcommand) reads:

| Variable | Default | Notes |
| --- | --- | --- |
| `AEGIS_CONFIG_DIR` | required | Directory written by `init-dev` |
| `AEGIS_DATABASE_URL` | SQLite file in the configuration directory | |
| `AEGIS_BIND_ADDR` | `127.0.0.1:8080` | Non-loopback addresses are refused |
| `AEGIS_ASSURANCE_PROFILE` | `strict` | Or `portfolio-demo-v1` |
| `AEGIS_ISSUER` | `aegis-local-dev` | |

Relying parties pin the public key, key id and issuer through their own configuration. The console and the command
line tools read `backend-public.json`. The Android app takes them from `local.properties` at build time. `/health`
returns only `{status, version}`, and no route serves the key.

## Storage and transactions

The backend uses SQLite in WAL mode with one writer connection.

- Every security-relevant state change and its audit record run in one `BEGIN IMMEDIATE` transaction. This covers
  enrollment code issuance and burning, enrollment, challenge issuance, verification, revocation, link changes and
  checkpoints.
- Success is reported only after `COMMIT`. The commit is the linearization point, so a revocation and a verification
  are totally ordered.
- A busy database or an unknown commit outcome returns a generic `503`. Such operations are never retried
  automatically.
- Audit rows are append-only through SQL triggers. This is defense in depth only, because someone with write access
  to the database file can drop the triggers.

## Partner console

The console is a small Rust server with embedded static HTML, CSS and JavaScript. There is no framework, CDN,
external font or telemetry.

- It binds `127.0.0.1` only (default port 8090) and holds the partner and admin tokens server side. No response
  contains a token.
- State-changing browser requests need the header `X-AEGIS-Console: 1` and an `Origin` or `Host` equal to the
  console's loopback origin.
- It keeps each challenge's canonical bytes in memory, keyed by partner and challenge. Its intent verification uses
  these bytes, not the backend's later response, and it refuses a challenge whose intent differs from its request.
- It verifies assertions with the shared Rust verifier and the pinned key, and shows the assurance labels
  separately.
- The local operator section shows device status, revocation, audit chain verification, checkpoint retrieval (kept
  in the console's own state directory) and a short audit tail.

## Device clients

Both device clients send honest claims and can only lower an outcome through them.

- **Android app.** A Keystore P-256 key that requires OS user authentication for every signature. It decodes the
  canonical bytes through UniFFI, renders the intent only from the decoded record, signs after the OS prompt, then
  verifies the returned assertion with the pinned key and its own context. See [Android](android.md).
- **Simulated device.** A software P-256 key in a state directory outside the repository, labelled on every output.
  Approval is interactive or needs an explicit `--yes`. Negative test fixtures can only produce a lower outcome.

## What is not included

The private trust engine, the private partner API and the private backend are not part of this edition. The demo
backend was written against the documented wire contract and is deliberately bounded to it.
