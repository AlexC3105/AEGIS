# apps/android-app

AEGIS Android device client.

The app is a **device client only**. It holds no partner or admin credential. The partner
role (issuing enrollment codes and requesting challenges) lives in the local partner
harness. The binding specification is [`docs/wire-contract.md`](../../docs/wire-contract.md),
sections 1, 4 and 6.

---

## Ceremony

| Step | What the app does |
| --- | --- |
| Enrollment | Shows its synthetic user id. The user enters the enrollment code issued by the partner harness for that id. The app creates a Keystore key, computes `enrollment_pop_input` (mirror of `crypto-core/src/ceremony.rs`), signs it through the OS prompt and posts `POST /v1/devices/enroll`. It stores `device_token`, `device_id` and `trust_tier_at_enroll` from the response. |
| Approval | Fetches `GET /v1/device/challenges/pending` with the device token. Decodes the canonical bytes with UniFFI `decodeChallenge` (which rejects a display that contradicts the signed fields). Checks that user id and device id match the enrollment. Computes the transcript digest locally. Renders title, body, intent type, amount, currency and party only from the decoded record. Signs `signing_input` after the OS prompt and posts `POST /v1/device/assertions`. Calls UniFFI `verifyAssertion` with the pinned key, kid and issuer and the local context (partner, challenge id, nonce, digest, current time, 60 s skew). Renders outcome, reason and assurance only from the verified payload. |
| Revocation | Signs `device_revoke_input` through the OS prompt and posts `POST /v1/device/revoke`. |

Assurance is reported honestly. Hardware assurance is always shown as `unverified` and user
verification as "device-gated, not independently verified". How the OS prompt was satisfied
is shown as a separate local fact. A device-credential (PIN, pattern or password) approval
in a debug build is labelled as device credential, never as biometric.

### Code layout

- `core/` is pure Kotlin with no Android or UniFFI types: ceremony input builders
  (`CeremonyInputs`), local rules (`CeremonyRules`), debug gating (`DebugGates`),
  presenters, the enrollment, approval and revocation flows, and ports for the prompt
  signer, codec, key store and API. All of it is covered by JVM unit tests.
- `crypto/` holds the Android adapters: `KeystoreManager`, `BiometricGate` (BiometricPrompt
  with a CryptoObject) and `CryptoBridge` (UniFFI).
- `data/` holds the Ktor device API client and app-private storage.

---

## Build configuration

Debug values are read from `apps/android-app/local.properties` (gitignored):

```properties
sdk.dir=/path/to/Android/sdk
aegis.backend.url=http://10.0.2.2:8080        # optional, this is the default
aegis.backend.pubkey=<64 hex chars from aegis-backend init-dev>
aegis.backend.kid=<kid from aegis-backend init-dev>
aegis.issuer=aegis-local-dev                  # optional, this is the default
```

The backend key is pinned at build time and is never fetched from the server. Missing or
malformed values become empty strings, and the app then refuses to verify any assertion.
Release builds carry empty values on purpose, so a release without explicit provisioning
fails closed.

### Debug-only allowances

`DebugGates` takes `BuildConfig.DEBUG`. In a release build all of these are off:

- the "simulate a rooted device claim" toggle on the approval screen (it only changes the
  signed `rooted_jailbroken_flag` claim and never bypasses the prompt or signing),
- `DEVICE_CREDENTIAL` as an accepted authenticator for the prompt and the key,
- keys that are not inside secure hardware (emulators).

`PresentersAndGatesTest.buildConfigDrivesGatesAndReleaseFailsClosed` runs in both
`testDebugUnitTest` and `testReleaseUnitTest` and checks this against the generated
`BuildConfig`.

### Network

The main manifest does not permit cleartext. The debug source set adds
`res/xml/network_security_config.xml`, which allows HTTP only to `10.0.2.2`, `127.0.0.1`
and `localhost`. On a physical device use `adb reverse tcp:8080 tcp:8080` and set
`aegis.backend.url=http://127.0.0.1:8080`. The backend binds to loopback only.

### Minimum SDK

`minSdk` is 30 because `KeyGenParameterSpec.Builder.setUserAuthenticationParameters`, which
requires a fresh OS authentication for every signature, needs API 30.

### Known limitations

- The device token is stored in app-private `SharedPreferences`. It is not wrapped by a
  hardware-backed key. It can list pending challenges, but approving and revoking also
  need a signature from the Keystore key through the OS prompt.
- `attestation_ok` and `os_tier` are claims derived from local `KeyInfo`. No attestation is
  verified. The app build hash is a simulated placeholder, not a hash of the APK.

---

## Local build

Prerequisites: Android SDK 34, NDK 27.1.12297006 (pinned as `ndkVersion`), a Rust toolchain,
`cargo-ndk` and the Android Rust targets
(`rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android`).

```bash
./apps/android-app/scripts/generate-kotlin-bindings.sh   # host build and Kotlin bindings
./apps/android-app/scripts/build-uniffi-android.sh       # Android .so files into jniLibs
cd apps/android-app
./gradlew :app:assembleDebug :app:testDebugUnitTest :app:lintDebug
```

The Gradle wrapper verifies the distribution with `distributionSha256Sum`.

### Host UniFFI tests

`HostUniffiTest` loads `target/debug/libaegis_uniffi` through JNA on the JVM and checks that
`decodeChallenge` rejects a contradicting display and that `verifyAssertion` rejects a wrong
kid. The app depends on the JNA Android AAR, which has no desktop dispatch library, so a
desktop `libjnidispatch` matching JNA 5.14.0 (native version 7.0.0) must be supplied:

```properties
aegis.test.jnidispatch.dir=/Applications/Android Studio.app/Contents/lib/jna/aarch64
```

Without it the test is skipped, not failed.

---

## Gitignored directories

- `app/src/main/kotlin/uniffi/`: generated bindings.
- `app/src/main/jniLibs/`: Rust cdylib outputs.
- `build/`, `.gradle/`, `.idea/`, `local.properties`: local build state.
