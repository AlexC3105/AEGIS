# Android app

The Android app in `apps/android-app` is the device client. It holds no partner or admin credential. The partner role
is played by the console or the partner harness.

## Ceremony on the device

| Step | What the app does |
| --- | --- |
| Enrollment | Shows its synthetic user id. The user enters the enrollment code issued by the partner side for that id. The app creates a Keystore P-256 key, computes `enrollment_pop_input`, signs it through the OS prompt and posts `POST /v1/devices/enroll`. It stores the device token, device id and enrolled tier from the response. |
| Approval | Fetches pending challenges with the device token. Decodes the canonical bytes with UniFFI `decodeChallenge`, which rejects a display that contradicts the signed fields. Checks that user id and device id match the enrollment. Renders title, body, intent type, amount, currency and party only from the decoded record. Signs the signing input after the OS prompt and submits it. Calls UniFFI `verifyAssertion` with the pinned key, key id and issuer and its own context (partner, challenge id, nonce, digest, current time, 60 s skew). Renders outcome, reason and assurance only from the verified payload. |
| Revocation | Signs `device_revoke_input` through the OS prompt and posts `POST /v1/device/revoke`. |

Hardware assurance is always shown as `unverified` and user verification as device-gated, not independently verified.
How the OS prompt was satisfied is shown as a separate local fact. A demonstration banner appears whenever the
demonstration profile is accepted.

## Emulator approval is not biometric

On an emulator the OS prompt is satisfied with the device credential (PIN, pattern or password). Debug builds allow
that, and the app labels such an approval as device-credential approval, never as biometric. Release builds do not
accept the device credential. In either case the server cannot tell how the prompt was satisfied.

## Requirements

| Item | Version |
| --- | --- |
| JDK | 21 (Temurin in CI) |
| Android SDK | compileSdk and targetSdk 34, minSdk 30 |
| Android NDK | 27.1.12297006, pinned as `ndkVersion` |
| Gradle | 8.9 through the wrapper, verified with `distributionSha256Sum` |
| Android Gradle Plugin | 8.5.2 |
| Kotlin | 2.0.20 |
| Rust | 1.95.0 with `aarch64-linux-android`, `armv7-linux-androideabi` and `x86_64-linux-android` |
| `cargo-ndk` | 4.1.2 |

The repository pins Rust 1.95.0 in `rust-toolchain.toml`. Add the Android targets to that toolchain, not only to
`stable`, otherwise the native build fails and the APK has no native library:

```
rustup target add --toolchain 1.95.0 aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
```

`minSdk` is 30 because a fresh OS authentication for every signature needs
`KeyGenParameterSpec.Builder.setUserAuthenticationParameters`, available from API 30.

## local.properties

`apps/android-app/local.properties` is gitignored. Values that do not match the expected format become empty, and the
app then refuses to verify any assertion.

| Key | Default | Meaning |
| --- | --- | --- |
| `sdk.dir` | | Android SDK location |
| `aegis.backend.url` | `http://10.0.2.2:8080` | Backend as seen from the emulator |
| `aegis.backend.pubkey` | empty | 64 hex characters, the public key from `aegis-demo-backend init-dev` |
| `aegis.backend.kid` | empty | Key id from `init-dev` |
| `aegis.issuer` | `aegis-local-dev` | Pinned issuer |
| `aegis.allowed.profiles` | `strict` | Set `strict,portfolio-demo-v1` for a labelled demonstration build |
| `aegis.test.jnidispatch.dir` | unset | Optional, see host UniFFI tests |

The key is pinned at build time and never fetched from the server. Release builds carry empty values on purpose, so a
release without explicit provisioning fails closed.

## Build

```bash
export ANDROID_NDK_HOME=/path/to/Android/sdk/ndk/27.1.12297006
./apps/android-app/scripts/generate-kotlin-bindings.sh   # host build and Kotlin bindings
./apps/android-app/scripts/build-uniffi-android.sh       # Android .so files into jniLibs
cd apps/android-app
./gradlew :app:testDebugUnitTest :app:testReleaseUnitTest :app:lintDebug :app:assembleDebug :app:assembleRelease
```

Generated bindings (`app/src/main/kotlin/uniffi/`) and native libraries (`app/src/main/jniLibs/`) are gitignored.

## Running against the local backend

1. Run `aegis-demo-backend init-dev` and copy the printed public key and key id into `local.properties`.
2. Start the backend on `127.0.0.1:8080`. The emulator reaches it as `10.0.2.2:8080`.
3. On a physical device, use `adb reverse tcp:8080 tcp:8080` and set `aegis.backend.url=http://127.0.0.1:8080`.
4. Issue an enrollment code for the user id shown by the app from the console or the partner harness, enter it in
   the app, then issue challenges for the enrolled device.

## Debug-only allowances

`DebugGates` takes `BuildConfig.DEBUG`. In a release build all of these are off:

- the "simulate a rooted device claim" toggle, which only changes the signed rooted claim and never bypasses the
  prompt or signing
- the device credential as an accepted authenticator for the prompt and the key
- keys that are not inside secure hardware, as on emulators

The main manifest does not permit cleartext. Only the debug source set allows HTTP, and only to `10.0.2.2`,
`127.0.0.1` and `localhost`.

## Host UniFFI tests

`HostUniffiTest` loads the host build of `libaegis_uniffi` through JNA on the JVM. The app uses the JNA Android AAR,
which has no desktop dispatch library, so a desktop `libjnidispatch` matching JNA 5.14.0 must be supplied through
`aegis.test.jnidispatch.dir`. Without it the test is skipped, not failed.

## Release dex scan

Hosted CI unpacks the release APK and checks that its dex files contain none of the partner or admin route strings
(for example `/v1/enrollments`) and none of the credential file or token names used by the partner side. A positive
control checks that a device route string is found, so the scan is known to work.

## Known limitations

- The device token is stored in app-private `SharedPreferences` and is not wrapped by a hardware-backed key.
- The secure-hardware flag and `os_tier` are derived from local `KeyInfo`. No attestation is verified.
- The app build hash is a simulated placeholder, not a hash of the APK.
- No physical-device run has been made for this edition. See the historical hardware evidence note in the README.
