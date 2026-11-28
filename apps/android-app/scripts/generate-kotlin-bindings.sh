#!/usr/bin/env bash
# Generate Kotlin bindings for the aegis-uniffi crate. Run AFTER the host build of
# packages/aegis-uniffi so the .dylib / .so used as the binding source exists.
#
# Output is placed under apps/android-app/app/src/main/kotlin/uniffi/ where the Android
# Gradle build can pick it up.
#
# Usage:
#   ./apps/android-app/scripts/generate-kotlin-bindings.sh

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "${ROOT}"

if command -v cargo >/dev/null 2>&1; then
    CARGO=cargo
elif [[ -x "${HOME}/.cargo/bin/cargo" ]]; then
    CARGO="${HOME}/.cargo/bin/cargo"
else
    echo "ERROR: cargo not found on PATH or in ~/.cargo/bin." >&2
    exit 127
fi

LIB_NAME="libaegis_uniffi"
HOST_LIB=""

case "$(uname -s)" in
  Darwin) HOST_LIB="${ROOT}/target/debug/${LIB_NAME}.dylib" ;;
  Linux)  HOST_LIB="${ROOT}/target/debug/${LIB_NAME}.so" ;;
  *)      echo "ERROR: unsupported host OS for binding generation: $(uname -s)" >&2; exit 1 ;;
esac

if [[ ! -f "${HOST_LIB}" ]]; then
  echo "Host library not found at ${HOST_LIB}; building it first."
  "${CARGO}" build -p aegis-uniffi
fi

OUT_DIR="${ROOT}/apps/android-app/app/src/main/kotlin"
mkdir -p "${OUT_DIR}"

echo "Generating Kotlin bindings from ${HOST_LIB}..."
"${CARGO}" run -p aegis-uniffi --bin uniffi-bindgen -- \
  generate --library "${HOST_LIB}" \
  --language kotlin \
  --out-dir "${OUT_DIR}"

echo "Bindings written under ${OUT_DIR}/uniffi/"
ls -la "${OUT_DIR}/uniffi" 2>/dev/null || true
