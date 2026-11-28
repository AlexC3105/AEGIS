# Assurance model

AEGIS never collapses trust into one yes or no. Each label below is established separately, and none can be inferred
from another. A valid signature, for example, says nothing about whether the key lives in secure hardware.

## Labels

| Label | Source | Values in this edition |
| --- | --- | --- |
| Signature verification | Ed25519 signature over the exact received assertion bytes, pinned key and key id | pass or fail |
| Contextual verification | `verify_compact` with issuer, partner, challenge, nonce, intent digest, time and accepted profiles | pass, or the rejection reason |
| Enrollment authorization | The device enrolled with this partner's single-use code and proof of possession, and the link is active | authorized or refused |
| Intent verification | The relying party's own canonical bytes: their digest equals the assertion `intent_digest`, and the display derived from the decoded fields equals the decoded display | pass or fail |
| Hardware assurance | Assertion `assurance.hardware` | always `unverified` |
| User verification | Assertion `assurance.user_verification` | always `os_gated_unverified` |
| Policy outcome | Assertion `outcome` and `outcome_reason` | `verified`, `step_up_required`, `denied` |
| Demonstration profile | Assertion `assurance.profile` | `strict` or `portfolio-demo-v1`, the latter shown with a prominent banner |

Revocation is a device lifecycle state, shown separately and never as a fourth outcome.

## Why hardware assurance is always unverified

Verifying hardware assurance would mean checking a platform attestation chain against pinned vendor roots. This
edition does not implement that. The device's own report that its key is inside secure hardware (on Android,
`KeyInfo`) is kept and echoed as `self_reported_device_state.secure_hardware_key`, but it is a claim, not evidence. A
software key can never obtain any hardware assurance other than `unverified`.

## Why user verification is os_gated_unverified

The Android key is created so that every signature needs a fresh OS authentication. The server sees only a valid
signature. It cannot tell whether a fingerprint, a face or a PIN satisfied the prompt. Debug builds also accept the
device credential, which is how emulators approve, and the app labels such approvals as device credential, not
biometric. The simulated device has no OS prompt at all. Its assertions still carry `os_gated_unverified` from the
backend, which is a documented limitation, and its own output says it has no user verification.

## Device claims can only lower an outcome

The device reports `os_tier`, a secure-hardware flag, a rooted flag, an app version and a build hash. They are signed
as part of the signing input, stored, and echoed in the assertion. They are never trusted to raise an outcome.

## Profiles

The backend profile is set with `AEGIS_ASSURANCE_PROFILE`. The default is `strict`.

| Situation | `strict` | `portfolio-demo-v1` |
| --- | --- | --- |
| Honest software key, all checks pass | `step_up_required` with `enrollment_key_not_reported_in_secure_hardware` or `key_not_reported_in_secure_hardware` | `verified` with `ok_demo_profile_software_key` |
| Device reports a secure-hardware key, all checks pass | `step_up_required` with `hardware_assurance_unverified` | `verified` with `ok_demo_profile_unverified_hardware` |
| Reported tier lower than at enrollment | `step_up_required` with `trust_tier_downgrade` | same |
| Rooted claim, now or at enrollment | `denied` with `rooted_jailbroken_flag_set` | same |
| Reported tier higher than at enrollment | `denied` with `device_state_tier_escalation` | same |
| Enrolled tier claim does not match | `denied` with `enrolled_claim_mismatch` | same |
| Wrong key or bad signature | `denied` with `signature_invalid` | same |
| Challenge already used | `denied` with `challenge_replay` | same |
| Challenge expired | `denied` with `challenge_expired` | same |
| Device revoked | `denied` with `device_revoked` | same |
| Partner link suspended | `denied` with `partner_link_inactive` | same |

Every assertion carries `assurance.profile` and `assurance.hardware`, so a demonstration `verified` is never
indistinguishable from a hardware-verified one.

## Accepted profiles on the relying-party side

Every relying party accepts `strict` only unless configured otherwise:

- `aegis-partner-sim` and `aegis-device-sim` take `--accept-profiles strict,portfolio-demo-v1`
- `aegis-partner-console` takes the same flag or `AEGIS_CONSOLE_ACCEPT_PROFILES`
- the Android app takes `aegis.allowed.profiles` from `local.properties`

A strict relying party rejects a `portfolio-demo-v1` assertion even when its signature is valid. It also rejects a
`strict` assertion with outcome `verified` as inconsistent.

## Partner decision

The partner's synthetic decision is derived from the verified payload only. See
[trust ceremony](trust-ceremony.md#6-the-partners-own-decision). No money moves.
