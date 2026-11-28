# Security

This page states what the public edition protects against, where its boundaries are, and which tests show each
control. It is a local demonstration. It has not had an external professional security assessment, and no
production readiness, compliance or certification is claimed.

## Trust boundary

- **Inside the boundary:** the local operator, every local process, the configuration directory (signing key, admin
  token, partner tokens) and the SQLite database file. Anyone with access to these can act as any party or rewrite
  history.
- **Outside the boundary:** callers of the HTTP API that hold only their own credential. A partner holds only its
  partner token. A device holds only its device token and its private key.
- **Relying parties** trust only the backend public key, key id and issuer that they pinned out of band.

## Boundaries

| Boundary | Behaviour |
| --- | --- |
| Network | Backend and console bind loopback only and refuse other addresses. The Android debug build allows cleartext only to `10.0.2.2`, `127.0.0.1` and `localhost`. |
| Transport | Plain HTTP on loopback and the emulator bridge. No TLS and no partner mTLS. |
| Console access | No login. A single-operator demonstration on loopback. State-changing requests need `X-AEGIS-Console: 1` and a matching loopback `Origin` or `Host`, which blocks cross-site and DNS-rebinding requests. Any local process can still drive it. |
| Tokens | Partner and admin tokens stay in the configuration directory and in the console server. Device tokens and enrollment codes are stored hashed. No token is printed or logged. |
| Signing key | Development Ed25519 key file with mode 0600. No HSM, KMS or rotation. |
| Default profile | `strict` on the backend and on every relying party. The demonstration profile needs explicit settings on both sides. |
| Errors | Generic codes only. Other partners' resources look the same as missing ones. |

## Threat to control to test matrix

Tests named here live in `services/demo-backend/tests/` unless another location is given. They are grouped by the
behaviour they cover rather than listed by function name.

| Threat | Control | Evidence |
| --- | --- | --- |
| Enrollment without the partner's consent | Partner-issued single-use code, 300 s, stored hashed, bound to partner and user. Any attempt naming a valid code burns it. | Unauthorized enrollment, code replay and wrong user or partner tests |
| Enrolling a key the caller does not hold | Proof of possession over `enrollment_pop_input` | Proof-of-possession tests |
| Self-declared hardware or tier | Server sets `unverified`. Claims can only lower an outcome. Tier escalation and claim mismatch give `denied`. | False hardware claim tests |
| A demo result mistaken for a strict one | Profile carried in every assertion. Strict relying parties reject the demo profile and reject a strict `verified`. | Profile isolation tests, console strict-rejection test in `services/partner-console/tests/`, device-sim strict rejection tests |
| User shown something other than what is signed | Display derived deterministically from the signed fields. Decoders reject a contradicting display. | Canonical intent tests, `crypto-core` display tests, Kotlin `CeremonyRulesTest` |
| Partner receives a challenge for a different action | The partner keeps its own canonical bytes and compares them with its request | Partner request matching tests, console API tests |
| Cross-partner reads or consumption | Caller authorized before anything is consumed. Generic `404`. | Partner isolation tests, demonstration Scenario E |
| Forged or substituted assertion | `verify_compact` over the exact bytes with the pinned key, kid, issuer, partner, challenge, nonce, digest, time and profile | Wrong key and assertion context tests, `crypto-core` assertion tests, Kotlin `HostUniffiTest` |
| Replay of a signed device response | Single-use challenges consumed inside the decision transaction | Single use and concurrent replay tests (`DEMO|...` summary), Scenario D |
| Late approval | Expiry checked before consumption | Expiry tests |
| Revocation racing verification | Single writer, `BEGIN IMMEDIATE`, commit as the linearization point | Revocation and verification race tests, admin and device-signed (`DEMO|...` summary) |
| Unauthorized revocation | Admin token or device signature over a fresh `device_revoke_input` only | Unauthorized revocation tests, Scenario F |
| Decision without audit record | Audit append inside the same transaction as the state change | Atomic audit tests under fault injection |
| Audit modification, reordering or deletion | Hash chain v2 over index, event type, time and body. Append-only triggers as defense in depth. | Chain v2 index, type and time integrity tests, Scenario G |
| Audit truncation or full rewrite | Signed checkpoints retained outside the database | Checkpoint verification tests, Scenario G |
| Information leakage through errors | Generic error bodies, no internal detail | Generic error tests |
| Flooding prompts or challenges | Per-partner challenge cap, per-device prompt cap, bounded failed-auth audit, bounded limiter maps | Rate limit tests |

Failed authentication is audited in aggregate: at most three rows per minute, each carrying the count of failures since the previous row. During a flood, per-attempt detail is therefore not recorded.
| Credentials in the Android release | The app holds no partner or admin credential. Release builds carry no pinned values and fail closed. | Hosted CI release dex scan, Kotlin `PresentersAndGatesTest` |
| Cross-site use of the console | Custom header plus loopback origin or host check, tokens never returned | Console API tests in `services/partner-console/tests/` |

## Known limitations

- **No verified hardware attestation.** Hardware assurance is always `unverified`.
- **No server-verifiable biometric.** The server cannot tell how the OS prompt was satisfied.
- **Replay responses.** A replayed or expired submission receives a freshly signed `denied` assertion. It echoes the
  caller's self-reported claims, which are not checked.
- **Signature malleability.** Device ECDSA signatures are accepted in high-S form as well as low-S form. Single-use
  challenges bound the effect.
- **Rate-limit timing.** The per-device prompt budget is spent before commit, so a request that then fails with a
  `503` still uses one slot.
- **Audit tail reads.** The admin audit tail reads the records and the chain head in separate statements, so they can
  describe slightly different moments.
- **Truncation.** Truncation after the latest retained checkpoint, or with no checkpoint at all, is not detectable.
- **Insider with file access.** Triggers do not stop someone who can write the database file. Only a retained
  checkpoint reveals a rewrite before it.
- **Simulated device label.** Simulated-device assertions carry `os_gated_unverified` from the backend, although the
  simulated device has no OS user verification.
- **Recipient characters.** The recipient allowlist rejects legitimate non-Latin names and is not appropriate for an
  international production identity or payment system.
- **Console login.** The partner console has no local login.
- **Device token storage.** On Android the device token sits in app-private storage and is not wrapped by a hardware
  key. Approving and revoking also need a Keystore signature through the OS prompt.
- **Revocation latency.** An assertion issued before a revocation stays valid until it expires after 30 s.
- **Development key.** Not an HSM or KMS key, and not rotated.
