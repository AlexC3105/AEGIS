#!/usr/bin/env bash
# Cross-compile packages/aegis-uniffi to Android targets and stage the .so files into
# the Android jniLibs directory.
#
# Prerequisites (install once on your dev machine):
#   rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
#   cargo install cargo-ndk
#   Android NDK r26+ installed; ANDROID_NDK_HOME exported.
#
# Usage:
#   ./apps/android-app/scripts/build-uniffi-android.sh           # debug build
#   PROFILE=release ./apps/android-app/scripts/build-uniffi-android.sh

set -euo pipefail

PROFILE="${PROFILE:-debug}"
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
OUT_DIR="${ROOT}/apps/android-app/app/src/main/jniLibs"

if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  echo "ERROR: ANDROID_NDK_HOME not set." >&2
  exit 1
fi

cd "${ROOT}"

if command -v cargo >/dev/null 2>&1; then
    CARGO=cargo
elif [[ -x "${HOME}/.cargo/bin/cargo" ]]; then
    CARGO="${HOME}/.cargo/bin/cargo"
else
    echo "ERROR: cargo not found on PATH or in ~/.cargo/bin." >&2
    exit 127
fi

CARGO_FLAGS=()
if [[ "${PROFILE}" == "release" ]]; then
  CARGO_FLAGS+=(--release)
fi

echo "Cross-compiling aegis-uniffi for Android (profile: ${PROFILE})..."

"${CARGO}" ndk \
  -t arm64-v8a \
  -t armeabi-v7a \
  -t x86_64 \
  -o "${OUT_DIR}" \
  build -p aegis-uniffi ${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"}

echo "Native libraries staged in: ${OUT_DIR}"
ls -la "${OUT_DIR}"
