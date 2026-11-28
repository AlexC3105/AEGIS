#!/usr/bin/env bash
# CI guard: every given APK must exist and carry libaegis_uniffi.so for exactly the three
# configured ABIs at their exact archive paths. Missing APKs, missing libraries, extra or
# misplaced copies all fail.
set -euo pipefail
expected="lib/arm64-v8a/libaegis_uniffi.so
lib/armeabi-v7a/libaegis_uniffi.so
lib/x86_64/libaegis_uniffi.so"
[ "$#" -gt 0 ] || { echo "usage: $0 <apk>..." >&2; exit 2; }
status=0
for apk in "$@"; do
  if [ ! -f "$apk" ]; then
    echo "missing APK: $apk" >&2
    status=1
    continue
  fi
  found="$(unzip -Z1 "$apk" | grep 'libaegis_uniffi\.so$' | sort || true)"
  if [ "$found" != "$expected" ]; then
    echo "unexpected native library set in $apk" >&2
    echo "expected:" >&2; echo "$expected" >&2
    echo "found:" >&2; echo "${found:-<none>}" >&2
    status=1
  else
    echo "ok: $apk carries libaegis_uniffi.so for arm64-v8a, armeabi-v7a and x86_64"
  fi
done
exit "$status"
