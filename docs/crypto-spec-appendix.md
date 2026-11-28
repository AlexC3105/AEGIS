# Cryptographic specification appendix

This appendix documents the byte formats implemented in `packages/crypto-core` and the notes that reconcile the
longer design specification with this edition. Pinned vectors live in `packages/crypto-core/tests/vectors.rs`. An
independent implementation built from these tables reproduces the challenge transcript digest and the signing input.

## Primitives

| Use | Primitive |
| --- | --- |
| Device signatures (enrollment, approval, revocation) | ECDSA P-256 with SHA-256, DER encoded |
| Trust assertions and audit checkpoints | Ed25519 (`verify_strict` on verification) |
| Digests, transcript, audit chain | SHA-256 |

## TLV tag assignments

Field order is fixed by these tables. Decoders require each tag in order. Composites are encoded as one TLV field
whose value is the inner TLV sequence. Integers are big-endian. Booleans are one byte, 0 or 1.

**Challenge** (outer message, version 1)

| Order | Tag | Field | Encoding |
| --- | --- | --- | --- |
| 1 | 0x01 | v | 1 byte, must be 1 |
| 2 | 0x02 | challenge_id | 16 bytes |
| 3 | 0x03 | partner_id | 16 bytes |
| 4 | 0x04 | user_id | 16 bytes |
| 5 | 0x05 | device_id | 16 bytes |
| 6 | 0x06 | intent | composite (Intent) |
| 7 | 0x07 | audience | UTF-8, must be `aegis.trust.v1` |
| 8 | 0x08 | issued_at | u64, epoch ms |
| 9 | 0x09 | expires_at | u64, epoch ms |
| 10 | 0x0A | nonce | 32 bytes |

The transcript digest is SHA-256 of the canonical challenge bytes.

**Intent** (inside Challenge tag 0x06)

| Order | Tag | Field | Encoding |
| --- | --- | --- | --- |
| 1 | 0x10 | amount present | bool |
| 2 | 0x11 | party present | bool |
| 3 | 0x12 | scope_extra present | bool |
| 4 | 0x01 | intent_type | UTF-8 |
| 5 | 0x02 | amount (if present) | composite: 0x01 currency UTF-8, 0x02 value_minor_units i64 |
| 6 | 0x03 | party (if present) | UTF-8 |
| 7 | 0x04 | scope_extra (if present) | bytes |
| 8 | 0x05 | display | composite: 0x01 title UTF-8, 0x02 body UTF-8 |

**DeviceState** (inside SignedAssertion tag 0x04)

| Order | Tag | Field | Encoding |
| --- | --- | --- | --- |
| 1 | 0x01 | os_tier | 1 byte: 0x01 strong, 0x02 standard, 0x03 software |
| 2 | 0x02 | attestation_ok | bool |
| 3 | 0x03 | rooted_jailbroken_flag | bool |
| 4 | 0x04 | app_version | UTF-8 |
| 5 | 0x05 | app_build_hash | 32 bytes |
| 6 | 0x06 | trust_tier_at_enroll | UTF-8 |

**SignedAssertion** (server-internal form of a device response)

| Order | Tag | Field | Encoding |
| --- | --- | --- | --- |
| 1 | 0x01 | v | 1 byte, must be 1 |
| 2 | 0x02 | challenge_id | 16 bytes |
| 3 | 0x03 | transcript_digest | 32 bytes |
| 4 | 0x04 | device_state | composite (DeviceState) |
| 5 | 0x05 | alg | UTF-8, must be `ECDSA-P256-SHA256` |
| 6 | 0x06 | signature | DER bytes |
| 7 | 0x10 | attestation present | bool |
| 8 | 0x07 | attestation (if present) | bytes |

## Domain-separated inputs

All of these are SHA-256 digests. Device inputs are signed with the device ECDSA key over the 32 bytes (Android
`SHA256withECDSA`). Checkpoints are signed with the backend Ed25519 key. No other primitive is used.

**Signing input** (device approval)

```
SHA-256( "aegis.assertion.signing-input.v1"                 32 bytes ASCII
      || transcript_digest                                  32 bytes
      || "device-state.v1"                                  15 bytes ASCII
      || u32_be(len(os_tier)) || os_tier
      || attestation_ok                                     1 byte
      || rooted_jailbroken_flag                             1 byte
      || u32_be(len(app_version)) || app_version
      || app_build_hash                                     32 bytes
      || u32_be(len(trust_tier_at_enroll)) || trust_tier_at_enroll )
```

Pinned value for the reference inputs: `31c55232336ded65dee1a5b9227fa686d5b4fd5785a92d60b5f0ee3e8fa488fb`.

**Enrollment proof of possession**

```
SHA-256( "aegis.enroll.pop.v1" || SHA-256(enrollment_code) || user_id
      || u32_be(len(public_key_sec1)) || public_key_sec1 )
```

**Device-signed revocation**

```
SHA-256( "aegis.device.revoke.v1" || device_id || u64_be(issued_at_ms) )
```

**Audit checkpoint**

```
SHA-256( "aegis.audit.checkpoint.v1" || u64_be(index) || head || u64_be(time_ms) )
```

`index` is the number of audit entries covered and `head` is the chain head after them.

**Audit record (chain v2)**

```
"aegis.audit.record.v2" || i64_be(idx) || u32_be(len(event_type)) || event_type
  || i64_be(recorded_at_ms) || u32_be(len(event_bytes)) || event_bytes
```

Each chain link covers these bytes, so the index, event type and timestamp are protected together with the event body.

## Notes for this edition

These notes reconcile the design specification with the implementation. They do not change any security invariant.

1. **Tier strings.** The signing input and the implementation use `strong`, `standard` and `software`. In the
   DeviceState TLV the tier is a one-byte discriminant.
2. **JWS serialization.** Assertions use the compact serialization `header.payload.signature`, not a detached
   profile. Verification covers the exact received bytes.
3. **Assertion payload version 2.** Payloads are `v: 2` with `iss`, `aud`, `assurance {hardware, user_verification,
   profile}` and `self_reported_device_state`. Device-reported values are claims, never hardware evidence. See the
   [wire contract](wire-contract.md#trust-assertion-payload-version-2).
4. **Outcomes.** The outcome set is exactly `verified`, `step_up_required` and `denied`. An expired challenge is a
   denial reason (`challenge_expired`), not a fourth outcome. Revocation is a device lifecycle event that produces
   `denied` with reason `device_revoked`.
5. **Intent display.** The display text is derived deterministically from `intent_type`, `amount` and `party`, so the
   text the user approves is a function of the signed fields by construction.
6. **Additional domain-separated inputs.** Enrollment proof of possession, device-signed revocation and audit
   checkpoints use the labels above with the existing keys. No new primitive is introduced.
7. **Backend signing key.** This edition uses a development key file with restrictive permissions and an out-of-band
   pinned public key and key id. That does not meet the requirement of an HSM-backed key.
8. **`attestation_ok` semantics.** The DeviceState field keeps its wire name and position because it is part of the
   pinned signing input. Its value is the device's own local report that the key is inside secure hardware (on
   Android, `KeyInfo`). It is not remotely verified platform attestation. Assertions echo it as
   `self_reported_device_state.secure_hardware_key`.
9. **Assurance profiles.** Relying parties pass the profiles they accept to `verify_compact`. A strict relying party
   accepts only `strict` and rejects every `portfolio-demo-v1` assertion. A `strict` assertion with outcome
   `verified` is rejected as inconsistent, because this edition cannot produce verified hardware evidence.
10. **Display text characters.** See below.
11. **Audit record encoding.** Chain v2 as given above.
12. **Signature form.** Device ECDSA signatures are accepted in both low-S and high-S form. Single-use challenges bound
    the effect. This is a documented limitation.

## Display text characters

The counterparty (`party`) is 1 to 64 characters from an allowlist: ASCII letters and digits, single spaces, the
punctuation `& ' - . , ( ) /`, and letters from Latin-1 Supplement and Latin Extended-A, excluding the multiplication
and division signs. It must not contain the standalone word "at" in any case, or a digit sequence that looks like an
amount. These rules keep the approved text unambiguous. They deliberately reject legitimate non-Latin names, which
makes them unsuitable for an international production identity or payment system.

Display derivation:

| Intent type | Amount | Title | Body |
| --- | --- | --- | --- |
| `payment` | required | Approve payment | `<amount> at <party>` |
| `atm_withdrawal` | required | Approve ATM withdrawal | `<amount> at <party>` |
| `card_unlock` | forbidden | Approve card unlock | `Unlock card for use at <party>` |
| `step_up` | forbidden | Confirm it is you | `Sign-in confirmation for <party>` |

Amounts are formatted with the currency symbol, thousands separators and the currency's decimals, for example
`$1,234,567.89`.
