# Wire contract

This is the public HTTP surface of `aegis-demo-backend` and the trust assertion format. All examples use synthetic
values. Identifiers are 16 bytes in lowercase hex, binary blobs are base64 or base64url as named, and times are epoch
milliseconds.

## General rules

- The backend listens on loopback only (default `127.0.0.1:8080`). There is no TLS.
- Request bodies are capped at 16 KiB. Unknown JSON fields are rejected.
- Every error is `{"error":{"code":"..."}}` with no internal detail.
- Unknown, unlinked, revoked and other-partner resources return the same generic `404 not_found`. Authentication
  failures return a generic `401`.
- A busy database or an unknown commit outcome returns a generic `503`. Such an operation is never retried by the
  server.
- Partner identity comes only from the bearer token, never from a request field.

`GET /health` returns only `{"status":"ok","version":"<crate version>"}`. No route serves the signing key.

## Partner routes

`Authorization: Bearer <partner token>`

| Method and path | Body | Result |
| --- | --- | --- |
| `POST /v1/enrollments` | `{user_id_hex}` | `{enrollment_code, user_id_hex, expires_at_ms}`. The code is 32 random bytes in base64url, single use, valid for 300 s and stored as SHA-256. |
| `POST /v1/challenges/request` | `{user_id_hex, device_id_hex, intent_type, amount?, party}` | Requires an active link to the device and a matching user. Returns `{challenge_id_hex, partner_id_hex, canonical_b64, transcript_digest_hex, nonce_b64u, issued_at_ms, expires_at_ms, display{title, body}}`. |
| `POST /v1/assertions/verify` | `{challenge_id_hex, signature_der_b64, device_state, attestation_b64?}` | Partner relay of a device signature. Only for the caller's own challenge, otherwise `404` and the challenge is not consumed. Returns `{assertion_jws}`. |
| `GET /v1/challenges/{id}/assertion` | | Own decided challenge: `{assertion_jws}`. Own undecided: `409 pending`. Otherwise `404`. |
| `POST /v1/links/{device_id}/suspend` | | Suspends the caller's own link only |

`intent_type` is one of `payment`, `atm_withdrawal`, `card_unlock` and `step_up`. `amount` is
`{currency, value_minor_units}`, required for `payment` and `atm_withdrawal` and forbidden otherwise. Currencies are
USD, EUR and GBP with 2 decimals and JPY with none. Amounts run from 1 to 10^12 minor units. `party` is required and
follows the recipient rules in the [crypto appendix](crypto-spec-appendix.md#display-text-characters). The request
carries no display text, because the backend derives it.

Example challenge request:

```json
{
  "user_id_hex": "a1a2a3a4a5a6a7a8a9aaabacadaeaf00",
  "device_id_hex": "0f0e0d0c0b0a09080706050403020100",
  "intent_type": "payment",
  "amount": { "currency": "USD", "value_minor_units": 2500 },
  "party": "Synthetic Coffee"
}
```

The derived display for this intent is title `Approve payment` and body `$25.00 at Synthetic Coffee`.

## Device routes

`Authorization: Bearer <device token>`, except for enrollment, where the code authorizes the call.

| Method and path | Body | Result |
| --- | --- | --- |
| `POST /v1/devices/enroll` | `{enrollment_code, user_id_hex, public_key_b64, pop_signature_der_b64, claimed{os_tier, attestation_ok, rooted_jailbroken_flag, app_version, app_build_hash_hex}, attestation_evidence_b64?}` | `{device_id_hex, user_id_hex, device_token, hardware_assurance:"unverified", trust_tier_at_enroll:"unverified", enrolled_at_ms}`. Links the code's partner to the device. Any attempt naming a valid code burns it. Failures are a generic `401`. |
| `GET /v1/device/challenges/pending` | | Own undecided, unexpired challenges: `[{challenge_id_hex, partner_id_hex, canonical_b64, transcript_digest_hex, expires_at_ms}]` |
| `POST /v1/device/assertions` | `{challenge_id_hex, signature_der_b64, device_state}` | Own challenge only. Returns `{assertion_jws}`. |
| `POST /v1/device/revoke` | `{issued_at_ms, signature_der_b64}` | Signature over `device_revoke_input`, fresh within 300 s. Returns `{revoked_at_ms}`. |

`public_key_b64` is the uncompressed SEC1 P-256 public key. `pop_signature_der_b64` is a DER ECDSA signature over
`enrollment_pop_input`. Any `attestation_evidence_b64` is accepted but not verified.

`device_state` is the set of claims covered by the signing input:

```json
{
  "os_tier": "software",
  "attestation_ok": false,
  "rooted_jailbroken_flag": false,
  "app_version": "0.0.0-demo",
  "app_build_hash_hex": "0000000000000000000000000000000000000000000000000000000000000000",
  "trust_tier_at_enroll": "unverified"
}
```

`os_tier` is `strong`, `standard` or `software`. `attestation_ok` keeps its historical wire name, but its value is
only the device's own report that the key is inside secure hardware.

## Admin routes

`Authorization: Bearer <admin token>`. These serve the local operator only.

| Method and path | Result |
| --- | --- |
| `POST /v1/admin/devices/{id}/revoke` with `{reason}` | Revokes the device |
| `POST /v1/admin/links` with `{partner_id_hex, device_id_hex}` | Adds a partner link (bounded provisioning) |
| `GET /v1/admin/devices/{id}` | Device status: active or revoked, `revoked_at`, links |
| `GET /v1/admin/audit/tail?limit=N` | The latest audit records |
| `GET /v1/admin/audit/verify` | Chain report `{valid, entries, head_hex, first_invalid_index, problem}` |
| `GET /v1/admin/audit/checkpoint` | A new signed checkpoint `{v, index, head_hex, time_ms, kid, signature_b64u}` |
| `GET /v1/admin/audit/entry/{idx}` | Chain head at an index, to compare with a retained checkpoint |

## Lifetimes and limits

| Item | Value |
| --- | --- |
| Enrollment code | 300 s, single use |
| `step_up` challenge | 60 s |
| `atm_withdrawal` challenge | 90 s |
| `payment` and `card_unlock` challenge | 120 s |
| Trust assertion | 30 s, verifiers enforce a 300 s maximum |
| Device-signed revocation freshness | 300 s |
| Request body | 16 KiB |

Rate limits apply per partner to challenge issuance and per device to prompts across linked partners. Failed
authentication is audited in a bounded way, and limiter maps are bounded in size.

## Trust assertion, payload version 2

The assertion is a compact JWS, `base64url(header).base64url(payload).base64url(signature)`, signed with Ed25519.
Verification covers the exact received bytes.

Header:

```json
{ "alg": "EdDSA", "kid": "aegis-dev-0123456789abcdef", "typ": "aegis-assertion+jws" }
```

Payload (unknown fields are rejected):

```json
{
  "v": 2,
  "iss": "aegis-local-dev",
  "aud": "11111111111111111111111111111111",
  "assertion_id": "22222222222222222222222222222222",
  "challenge_id": "33333333333333333333333333333333",
  "partner_id": "11111111111111111111111111111111",
  "outcome": "verified",
  "outcome_reason": "ok_demo_profile_software_key",
  "assurance": {
    "hardware": "unverified",
    "user_verification": "os_gated_unverified",
    "profile": "portfolio-demo-v1"
  },
  "self_reported_device_state": {
    "os_tier": "software",
    "secure_hardware_key": false,
    "rooted_jailbroken_flag": false,
    "app_version": "0.0.0-demo"
  },
  "intent_digest": "<base64url of the 32-byte transcript digest>",
  "issued_at": 1800000000000,
  "expires_at": 1800000030000,
  "nonce_echo": "<base64url of the 32-byte challenge nonce>"
}
```

| Field | Meaning |
| --- | --- |
| `v` | Always 2 |
| `iss` | Issuer configured on the backend |
| `aud` | Hex partner id the assertion is for, equal to `partner_id` |
| `assertion_id`, `challenge_id`, `partner_id` | Identifiers in hex |
| `outcome` | `verified`, `step_up_required` or `denied` |
| `outcome_reason` | Reason code, listed in the [assurance model](assurance-model.md#profiles) |
| `assurance.hardware` | Always `unverified` |
| `assurance.user_verification` | Always `os_gated_unverified` |
| `assurance.profile` | `strict` or `portfolio-demo-v1` |
| `self_reported_device_state` | The device's claims, echoed unverified |
| `intent_digest` | base64url without padding of the transcript digest |
| `issued_at`, `expires_at` | Epoch milliseconds, 30 s apart |
| `nonce_echo` | base64url without padding of the challenge nonce |

A relying party accepts an assertion only when `verify_compact` succeeds for its pinned key and key id, its issuer, its
partner id, its challenge id, nonce and intent digest, the current time with an allowed clock skew (60 s on the Android client, a stricter 5 s in the partner console and
partner harness), the 300 s maximum lifetime and its accepted profiles.
