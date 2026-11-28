#!/usr/bin/env bash
# Build the backend, the console and the test-only device helper, then run the headless
# browser check. No npm dependencies. axe-core is read from a path outside the repository.
#
# Usage: run-console-check.sh <axe.min.js> <evidence dir>
# Environment: CARGO_TARGET_DIR (default <repo>/target), NODE (default node),
#              CHROME (default the macOS system Chrome).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
axe="${1:?path to axe.min.js}"
evidence="${2:?evidence directory}"
target="${CARGO_TARGET_DIR:-$repo/target}"
node_bin="${NODE:-node}"
chrome="${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
(cd "$repo" && cargo build --locked -p aegis-demo-backend -p aegis-partner-console --bins --examples)
exec "$node_bin" "$here/console-check.mjs" --target-dir "$target" --axe "$axe" --evidence "$evidence" --chrome "$chrome"
