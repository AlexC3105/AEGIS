# Trust ceremony

This page follows one synthetic payment from enrollment to the partner's own decision. Route bodies are in the
[wire contract](wire-contract.md).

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

## 1. Enrollment

1. The partner asks for an enrollment code for a synthetic user id (`POST /v1/enrollments`). The code is 32 random
   bytes in base64url, valid for 300 s, single use, bound to that partner and user, and stored only as a SHA-256 hash.
2. The code reaches the device operator out of band. In the demonstration the operator copies it from the console or
   the harness.
3. The device creates a P-256 key and signs the proof of possession `enrollment_pop_input(code_hash, user_id,
   public_key)`. On Android this signature already needs the OS prompt.
4. The device posts the code, user id, public key, proof of possession and its claims to `POST /v1/devices/enroll`.
   Any attempt that names a valid code burns it, whether it succeeds or not.
5. The backend stores the key and the claims, sets `hardware_assurance` and `trust_tier_at_enroll` to `unverified`,
   links the device to the partner that issued the code, and returns a device token once. Only a hash of the token is
   stored.

## 2. Challenge

1. The partner requests a challenge with `intent_type`, `amount` where it applies, and `party`. It sends no display
   text.
2. The backend checks that the partner has an active link to the device and that the user matches. It derives the
   display title and body deterministically from the intent fields, so the text the user sees is a function of the
   signed fields.
3. It encodes the challenge as canonical TLV bytes (see [crypto appendix](crypto-spec-appendix.md)), stores them and
   returns them with the transcript digest, nonce and expiry.
4. The partner keeps its own copy of the canonical bytes and checks that they decode to the intent it asked for. The
   console refuses a challenge that differs from its request.

Challenge lifetimes: 60 s for `step_up`, 90 s for `atm_withdrawal`, 120 s for `payment` and `card_unlock`.

## 3. Approval on the device

1. The device lists its pending challenges with its device token.
2. It decodes the canonical bytes with `crypto-core` and rejects a display that contradicts the signed fields. It
   checks that the user id and device id match its enrollment.
3. It shows the intent from the decoded record only. On Android the user then passes the OS prompt. The simulated
   device asks for interactive confirmation or an explicit `--yes`.
4. It signs the signing input, which combines the transcript digest with the device state claims, and submits the
   signature.

Cancelling submits nothing. The challenge simply expires.

## 4. Decision

The backend handles the submission in one write transaction, in this order:

1. authorize the caller for this challenge, otherwise `404` with nothing consumed
2. replay check
3. expiry check
4. consume the challenge
5. device and link active
6. signature over the signing input against the enrolled key
7. enrolled-claim consistency (no tier escalation, no mismatch with enrollment)
8. rooted claim
9. profile policy
10. sign the assertion, store it on the challenge, append the audit record, commit

The assertion is payload version 2, valid for 30 s and signed with the development Ed25519 key.

## 5. Verification by the relying parties

The device and the partner each verify the assertion independently with `verify_compact`:

- the exact received bytes, the pinned key and the key id
- issuer, audience and partner
- challenge id, nonce echo and intent digest against their own copy of the challenge
- issued-at within the allowed skew, expiry, and a maximum lifetime of 300 s
- the assurance profile against the profiles they accept, which is `strict` alone unless configured otherwise

A strict relying party rejects every `portfolio-demo-v1` assertion. It also rejects a `strict` assertion with outcome
`verified`, because this edition cannot produce verified hardware evidence.

## 6. The partner's own decision

The partner computes a synthetic decision from the verified payload only:

| Verified payload | Partner decision |
| --- | --- |
| `verified` under `portfolio-demo-v1` | Approve (demonstration only, hardware not verified) |
| `verified` under `strict` | Approve (not reachable in this edition) |
| `step_up_required` | Step-up needed |
| `denied` | Decline |
| Any verification failure | Reject, assertion not trusted |

No money moves.

## Revocation

- The local operator can revoke any device. A device can revoke itself with a signature over
  `device_revoke_input(device_id, issued_at_ms)`, fresh within 300 s.
- After a committed revocation, new challenges for the device are refused and any verification ordered after it
  returns `denied/device_revoked`.
- An assertion issued before the revocation remains a valid record of that earlier decision until it expires after
  30 s. Relying parties that need immediate effect must re-check device status.
- A partner can suspend only its own link to a device.

Revocation is a device lifecycle state. It is not a fourth outcome.
