#!/usr/bin/env bash
# AEGIS reproducible demonstration harness (scenarios A to G).
#
# Runs end to end with the built binaries only. The backend is aegis-demo-backend, the
# bounded demonstration backend of the portfolio edition (not the AEGIS trust engine).
# No Android SDK, emulator or adb is used.
# The device role is played by aegis-device-sim, a SIMULATED device with a software key.
#
# Usage: scripts/demo/run-demo.sh [--bin-dir DIR]
#
# Without --bin-dir the binaries are built with cargo (--locked). Everything the run
# creates (configuration, keys, tokens, databases, device state) lives in a mktemp
# directory that is printed at the start and the end. Nothing is written to the repository.
# Exit status is 0 only when every observed result matches the expected one.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BIN_DIR=""

while [ $# -gt 0 ]; do
    case "$1" in
        --bin-dir) BIN_DIR="${2:?--bin-dir needs a value}"; shift 2 ;;
        -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
        *) echo "unknown argument $1" >&2; exit 2 ;;
    esac
done

for tool in curl sqlite3 awk grep sed mktemp; do
    command -v "$tool" >/dev/null 2>&1 || { echo "required tool $tool not found" >&2; exit 2; }
done

if [ -z "$BIN_DIR" ]; then
    echo "== Building binaries (cargo build --locked)"
    (cd "$REPO_ROOT" && cargo build --locked --bins \
        -p aegis-demo-backend -p aegis-partner-sim -p aegis-device-sim)
    BIN_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/debug"
fi
for b in aegis-demo-backend aegis-partner-sim aegis-device-sim; do
    [ -x "$BIN_DIR/$b" ] || { echo "missing binary $BIN_DIR/$b" >&2; exit 2; }
done

TMP_BASE="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "${TMP_BASE%/}/aegis-demo.XXXXXX")"
CFG="$WORK/cfg"
LOG="$WORK/backend.log"
BACKEND_PID=""
BASE=""
FAILURES=0
CHECKS=0
USER_HEX="a1a2a3a4a5a6a7a8a9aaabacadaeaf00"
BOTH="strict,portfolio-demo-v1"

stop_backend() {
    if [ -n "$BACKEND_PID" ] && kill -0 "$BACKEND_PID" 2>/dev/null; then
        kill "$BACKEND_PID" 2>/dev/null || true
        wait "$BACKEND_PID" 2>/dev/null || true
    fi
    BACKEND_PID=""
}

on_exit() {
    local status=$?
    stop_backend
    echo
    echo "Temporary directory: $WORK"
    echo "It holds synthetic development keys, tokens and databases. Delete it when done."
    exit "$status"
}
trap on_exit EXIT
trap 'exit 130' INT TERM

start_backend() {
    local profile="$1" port try
    stop_backend
    for try in $(seq 1 30); do
        port=$(( 20000 + (RANDOM % 40000) ))
        if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
            continue
        fi
        AEGIS_CONFIG_DIR="$CFG" AEGIS_BIND_ADDR="127.0.0.1:$port" \
            AEGIS_ASSURANCE_PROFILE="$profile" RUST_LOG=warn \
            "$BIN_DIR/aegis-demo-backend" serve >>"$LOG" 2>&1 &
        BACKEND_PID=$!
        BASE="http://127.0.0.1:$port"
        for _ in $(seq 1 50); do
            if curl -sf "$BASE/health" >/dev/null 2>&1; then
                echo "   backend pid $BACKEND_PID on $BASE, profile $profile"
                return 0
            fi
            kill -0 "$BACKEND_PID" 2>/dev/null || break
            sleep 0.2
        done
        stop_backend
    done
    echo "could not start the backend, see $LOG" >&2
    exit 1
}

# ---- helpers ------------------------------------------------------------------------

partner() {
    "$BIN_DIR/aegis-partner-sim" --base-url "$BASE" --config-dir "$CFG" "$@"
}

device() {
    local state="$1"
    shift
    "$BIN_DIR/aegis-device-sim" --state-dir "$state" --config-dir "$CFG" --base-url "$BASE" "$@"
}

# First "key":"string" value in a compact JSON document.
jstr() {
    printf '%s' "$2" | grep -o "\"$1\":\"[^\"]*\"" | head -n 1 | sed 's/^"[^"]*":"//' | sed 's/"$//' || true
}

# First "key":scalar value (number, true, false, null).
jval() {
    printf '%s' "$2" | grep -o "\"$1\":[^,}\"]*" | head -n 1 | sed 's/^"[^"]*"://' || true
}

partner_token() {
    awk -v want="\"$1\"" '/"name"/ { n = $0 } /"token"/ && index(n, want) { sub(/.*"token": *"/, ""); sub(/".*/, ""); print }' "$CFG/partners.json"
}

# curl with a bearer token read from a file or variable, kept off the command line.
curl_auth() {
    local token="$1"
    shift
    printf 'header = "Authorization: Bearer %s"\n' "$token" | curl -s --config - "$@"
}

partner_decision() {
    # Section 1: the partner's own synthetic decision, from the verified payload only.
    local verified="$1" outcome="$2" profile="$3"
    if [ "$verified" != "true" ]; then echo "Reject, assertion not trusted"; return; fi
    case "$outcome/$profile" in
        verified/portfolio-demo-v1) echo "Approve (demonstration only, hardware not verified)" ;;
        verified/strict) echo "Approve" ;;
        step_up_required/*) echo "Step-up needed" ;;
        denied/*) echo "Decline" ;;
        *) echo "Reject, assertion not trusted" ;;
    esac
}

expect() {
    local name="$1" expected="$2" observed="$3"
    CHECKS=$((CHECKS + 1))
    echo "   [$name]"
    echo "      expected: $expected"
    echo "      observed: $observed"
    if [ "$expected" = "$observed" ]; then
        echo "      PASS"
    else
        echo "      MISMATCH"
        FAILURES=$((FAILURES + 1))
    fi
}

scenario() {
    echo
    echo "======================================================================"
    echo "Scenario $1"
    echo "======================================================================"
}

new_challenge() {
    # partner, then intent arguments. Prints the challenge id.
    local who="$1" out
    shift
    out=$(partner --partner "$who" challenge --user "$USER_HEX" --device "$DEVICE" "$@") || {
        echo "challenge request by $who failed: $out" >&2
        exit 1
    }
    jstr challenge_id_hex "$out"
}

pay() {
    new_challenge "$1" --type payment --amount "$2" --currency USD --party "$3"
}

# ---- setup --------------------------------------------------------------------------

echo "AEGIS demonstration harness"
echo "Temporary directory: $WORK"
echo "Binaries: $BIN_DIR"
echo "Android SDK: not used (adb on PATH: $(command -v adb >/dev/null 2>&1 && echo yes || echo no), not needed)"
echo
echo "== init-dev (synthetic partners, admin token and Ed25519 signing key, files 0600)"
"$BIN_DIR/aegis-demo-backend" init-dev --dir "$CFG" | sed 's/^/   /'
KID_INIT=$(grep -o '"kid": *"[^"]*"' "$CFG/backend-public.json" | sed 's/.*"\([^"]*\)"$/\1/')
DEV="$WORK/device-state"
DEVICE=""

# ---- Scenario A ---------------------------------------------------------------------

scenario "A: demonstration profile, honest software key"
start_backend portfolio-demo-v1
code_out=$(partner --partner partner-a enroll-code --user "$USER_HEX")
CODE=$(jstr enrollment_code "$code_out")
enr=$(device "$DEV" --json enroll --code "$CODE" --user "$USER_HEX")
DEVICE=$(jstr device_id_hex "$enr")
echo "   enrolled simulated device $DEVICE (proof of possession signed, claims: software, secure-hardware key false, rooted false)"
expect "A.0 enrollment hardware assurance" "unverified" "$(jstr hardware_assurance "$enr")"
CID_A=$(pay partner-a 2500 "Synthetic Coffee")
show=$(device "$DEV" --json show --challenge "$CID_A")
expect "A.1 device display check" "pass" "$(jstr display_check "$show")"
appr=$(device "$DEV" --json approve --challenge "$CID_A" --yes --accept-profiles "$BOTH") || true
expect "A.2 device verdict (demo accepted explicitly)" \
    "verified ok_demo_profile_software_key hardware=unverified profile=portfolio-demo-v1 banner=true context=pass" \
    "$(jstr policy_outcome "$appr") $(jstr outcome_reason "$appr") hardware=$(jstr hardware_assurance "$appr") profile=$(jstr demonstration_profile "$appr") banner=$(jval demo_banner "$appr") context=$(jstr contextual_verification "$appr")"
echo "   device labels (human form):"
device "$DEV" verify --challenge "$CID_A" --accept-profiles "$BOTH" | sed 's/^/      /'
strict_out=$(partner --partner partner-a await-result --challenge "$CID_A" --timeout-s 5) && strict_rc=0 || strict_rc=$?
reason=$(jstr error "$strict_out")
expect "A.3 strict-default partner rejects the demo assertion" \
    "exit=1 assertion rejected by verify_compact: assertion rejected: assurance profile not accepted" \
    "exit=$strict_rc $reason"
echo "      partner decision: $(partner_decision false - -)"
demo_out=$(partner --partner partner-a await-result --challenge "$CID_A" --accept-profiles "$BOTH" --timeout-s 5) || true
v=$(jval verified "$demo_out"); o=$(jstr outcome "$demo_out"); p=$(jstr profile "$demo_out")
expect "A.4 partner with explicit --accept-profiles $BOTH" \
    "verified=true outcome=verified profile=portfolio-demo-v1 hardware=unverified" \
    "verified=$v outcome=$o profile=$p hardware=$(jstr hardware "$demo_out")"
expect "A.5 partner decision" "Approve (demonstration only, hardware not verified)" "$(partner_decision "$v" "$o" "$p")"

# ---- Scenario B ---------------------------------------------------------------------

scenario "B: strict profile gives step-up"
start_backend strict
KID_NOW=$("$BIN_DIR/aegis-demo-backend" pubkey --dir "$CFG" | grep -o '"kid": *"[^"]*"' | sed 's/.*"\([^"]*\)"$/\1/')
expect "B.0 signing key persists across restart (kid)" "$KID_INIT" "$KID_NOW"
CID_B=$(pay partner-a 4200 "Synthetic Books")
noconf=$(device "$DEV" --json approve --challenge "$CID_B" </dev/null) && rc=0 || rc=$?
expect "B.1 approve without terminal or --yes is refused" "exit=3 refused submitted=false" \
    "exit=$rc $(jstr status "$noconf") submitted=$(jval submitted "$noconf")"
appr=$(device "$DEV" --json approve --challenge "$CID_B" --yes) || true
expect "B.2 device verdict under strict (default acceptance)" \
    "step_up_required context=pass profile=strict banner=false" \
    "$(jstr policy_outcome "$appr") context=$(jstr contextual_verification "$appr") profile=$(jstr demonstration_profile "$appr") banner=$(jval demo_banner "$appr")"
echo "      outcome reason: $(jstr outcome_reason "$appr") (the more specific self-report reason, see docs/assurance-model.md)"
echo "   device labels (human form):"
device "$DEV" verify --challenge "$CID_B" | sed 's/^/      /'
out=$(partner --partner partner-a await-result --challenge "$CID_B" --timeout-s 5) || true
v=$(jval verified "$out"); o=$(jstr outcome "$out"); p=$(jstr profile "$out")
expect "B.3 strict partner verifies, decision" "verified=true Step-up needed" "verified=$v $(partner_decision "$v" "$o" "$p")"

# ---- Scenario C ---------------------------------------------------------------------

scenario "C: negative test fixtures give a real signed denial"
start_backend portfolio-demo-v1
CID_C=$(pay partner-a 9900 "Synthetic Electronics")
appr=$(device "$DEV" --json approve --challenge "$CID_C" --yes --fixture rooted-claim --accept-profiles "$BOTH") || true
expect "C.1 TEST FIXTURE rooted-claim (true rooted claim, own key)" \
    "denied rooted_jailbroken_flag_set signature=pass context=pass" \
    "$(jstr policy_outcome "$appr") $(jstr outcome_reason "$appr") signature=$(jstr signature_verification "$appr") context=$(jstr contextual_verification "$appr")"
echo "   device labels (human form):"
device "$DEV" verify --challenge "$CID_C" --accept-profiles "$BOTH" | sed 's/^/      /'
out=$(partner --partner partner-a await-result --challenge "$CID_C" --accept-profiles "$BOTH" --timeout-s 5) || true
v=$(jval verified "$out"); o=$(jstr outcome "$out"); p=$(jstr profile "$out")
expect "C.2 partner verifies the signed denial, decision" "verified=true Decline" "verified=$v $(partner_decision "$v" "$o" "$p")"
CID_C2=$(pay partner-a 9900 "Synthetic Electronics")
appr=$(device "$DEV" --json approve --challenge "$CID_C2" --yes --fixture wrong-key --accept-profiles "$BOTH") || true
expect "C.3 TEST FIXTURE wrong-key (unrelated key)" \
    "denied signature_invalid signature=pass context=pass" \
    "$(jstr policy_outcome "$appr") $(jstr outcome_reason "$appr") signature=$(jstr signature_verification "$appr") context=$(jstr contextual_verification "$appr")"
bad=$(device "$DEV" --json approve --challenge "$CID_C2" --yes --fixture verified) && rc=0 || rc=$?
expect "C.4 no fixture can raise an outcome" "exit=1" "exit=$rc"
echo "      $(jstr error "$bad")"

# ---- Scenario D ---------------------------------------------------------------------

scenario "D: replay of a consumed challenge"
CID_D=$(pay partner-a 1500 "Synthetic Bakery")
appr=$(device "$DEV" --json approve --challenge "$CID_D" --yes --accept-profiles "$BOTH") || true
FIRST_ID=$(jstr assertion_id "$appr")
expect "D.1 first submission" "verified" "$(jstr policy_outcome "$appr")"
rep=$(device "$DEV" --json resubmit --challenge "$CID_D" --accept-profiles "$BOTH") || true
expect "D.2 REPLAY TEST: identical signed body resubmitted" "denied challenge_replay" \
    "$(jstr policy_outcome "$rep") $(jstr outcome_reason "$rep")"
out=$(partner --partner partner-a await-result --challenge "$CID_D" --accept-profiles "$BOTH" --timeout-s 5) || true
expect "D.3 partner still holds only the first authorization" \
    "outcome=verified assertion_id=$FIRST_ID" \
    "outcome=$(jstr outcome "$out") assertion_id=$(jstr assertion_id "$out")"

# ---- Scenario E ---------------------------------------------------------------------

scenario "E: partner isolation"
TOKEN_B=$(partner_token partner-b)
CID_E=$(pay partner-a 3100 "Synthetic Grocer")
b_get=$(curl_auth "$TOKEN_B" -o /dev/null -w '%{http_code}' "$BASE/v1/challenges/$CID_E/assertion")
expect "E.1 partner-b reads partner-a's challenge" "404" "$b_get"
dummy='{"challenge_id_hex":"'"$CID_E"'","signature_der_b64":"MAYCAQECAQE=","device_state":{"os_tier":"software","attestation_ok":false,"rooted_jailbroken_flag":false,"app_version":"x","app_build_hash_hex":"0000000000000000000000000000000000000000000000000000000000000000","trust_tier_at_enroll":"unverified"}}'
b_post=$(curl_auth "$TOKEN_B" -H 'Content-Type: application/json' -d "$dummy" "$BASE/v1/assertions/verify")
expect "E.2 partner-b tries to consume partner-a's challenge" "not_found" "$(jstr code "$b_post")"
b_ch=$(partner --partner partner-b challenge --user "$USER_HEX" --device "$DEVICE" --type step_up --party "Synthetic Bank B") && rc=0 || rc=$?
expect "E.3 partner-b has no link to this device" "exit=1 http 404 not_found" "exit=$rc $(jstr error "$b_ch")"
pend=$(device "$DEV" --json pending)
case "$pend" in *"$CID_E"*) still=yes ;; *) still=no ;; esac
expect "E.4 partner-a's challenge is still pending and unconsumed" "yes" "$still"
appr=$(device "$DEV" --json approve --challenge "$CID_E" --yes --accept-profiles "$BOTH") || true
out=$(partner --partner partner-a await-result --challenge "$CID_E" --accept-profiles "$BOTH" --timeout-s 5) || true
expect "E.5 partner-a's challenge completes afterwards" "device=verified partner verified=true outcome=verified" \
    "device=$(jstr policy_outcome "$appr") partner verified=$(jval verified "$out") outcome=$(jstr outcome "$out")"

# ---- Scenario F ---------------------------------------------------------------------

scenario "F: device-signed revocation"
CID_F=$(pay partner-a 700 "Synthetic Kiosk")
appr=$(device "$DEV" --json approve --challenge "$CID_F" --yes --accept-profiles "$BOTH") || true
expect "F.1 assertion issued before revocation" "verified" "$(jstr policy_outcome "$appr")"
rev=$(device "$DEV" --json revoke --yes) || true
expect "F.2 device-signed revoke" "revoked device key" "$(jstr device_lifecycle "$rev") $(jstr signed_by "$rev")"
after=$(partner --partner partner-a challenge --user "$USER_HEX" --device "$DEVICE" --type step_up --party "Synthetic Bank") && rc=0 || rc=$?
expect "F.3 new challenge after revocation" "exit=1 http 404 not_found" "exit=$rc $(jstr error "$after")"
st=$(device "$DEV" --json status) || true
case "$(jstr server "$st")" in *refused*) srv=refused ;; *) srv=accepted ;; esac
expect "F.4 server refuses the revoked device token" "refused" "$srv"
old=$(device "$DEV" --json verify --challenge "$CID_F" --accept-profiles "$BOTH") && rc=0 || rc=$?
exp_at=$(jval expires_at "$old"); iss_at=$(jval issued_at "$old")
expect "F.5 earlier assertion still verifies until it expires" "exit=0 lifetime_ms=30000" "exit=$rc lifetime_ms=$((exp_at - iss_at))"
echo "      An assertion issued before a revocation stays valid until it expires (30 s). Relying parties"
echo "      that need immediate effect must re-check device status. Revocation is a lifecycle state,"
echo "      not a fourth outcome."

# ---- Scenario G ---------------------------------------------------------------------

scenario "G: audit log, retained checkpoint and tamper detection"
ADMIN_TOKEN=$(cat "$CFG/admin-token")
RET="$WORK/retained"
mkdir -m 700 "$RET"
curl_auth "$ADMIN_TOKEN" -f "$BASE/v1/admin/audit/checkpoint" >"$RET/checkpoint.json"
CP_INDEX=$(jval index "$(cat "$RET/checkpoint.json")")
echo "   retained signed checkpoint outside the database: $RET/checkpoint.json (index $CP_INDEX)"
G="$WORK/g"
mkdir -m 700 "$G"
sqlite3 "$CFG/aegis.db" ".backup '$G/intact.db'"
stop_backend
echo "   backend stopped, working on database copies only"
cp "$G/intact.db" "$G/modified.db"
cp "$G/intact.db" "$G/truncated.db"

verify_db() {
    local db="$1"
    shift
    "$BIN_DIR/aegis-demo-backend" audit-verify --db "$db" "$@"
}

out=$(verify_db "$G/intact.db" --checkpoint "$RET/checkpoint.json" --config-dir "$CFG") && rc=0 || rc=$?
expect "G.1 intact copy against the retained checkpoint" "exit=0 valid=true" "exit=$rc valid=$(jval valid "$out")"

before=$(sqlite3 "$G/modified.db" "SELECT hex(event_bytes) FROM audit_log WHERE idx = 2;")
trig=$(sqlite3 "$G/modified.db" "UPDATE audit_log SET event_bytes = event_bytes || X'20' WHERE idx = 2;" 2>&1) && rc=0 || rc=$?
after=$(sqlite3 "$G/modified.db" "SELECT hex(event_bytes) FROM audit_log WHERE idx = 2;")
# The sqlite3 shell's exit code for a trigger abort differs by build (1 on macOS, 19 on
# Linux), so the check requires a non-zero exit, the trigger message and an unchanged row.
blocked=$([ "$rc" -ne 0 ] && echo nonzero || echo zero)
unchanged=$([ "$before" = "$after" ] && echo unchanged || echo changed)
expect "G.2 append-only trigger blocks an UPDATE" "exit=nonzero row=unchanged audit_log is append-only" \
    "exit=$blocked row=$unchanged $(printf '%s' "$trig" | grep -o 'audit_log is append-only' | head -n 1)"
echo "      Insider case: someone with write access to the database file can drop the triggers."
echo "      The harness does that on a COPY to show what the hash chain and the checkpoint detect."
sqlite3 "$G/modified.db" "DROP TRIGGER audit_log_no_update; UPDATE audit_log SET event_bytes = event_bytes || X'20' WHERE idx = 2;"
out=$(verify_db "$G/modified.db") && rc=0 || rc=$?
expect "G.3 modified record detected by the hash chain" "exit=1 valid=false first_invalid_index=2" \
    "exit=$rc valid=$(jval valid "$out") first_invalid_index=$(jval first_invalid_index "$out")"
echo "      problem: $(jstr problem "$out")"

CUT=$((CP_INDEX - 3))
sqlite3 "$G/truncated.db" "DROP TRIGGER audit_log_no_delete; DELETE FROM audit_log WHERE idx >= $CUT;"
echo "   truncated copy: deleted every record from index $CUT (the checkpoint covers $CP_INDEX records)"
out=$(verify_db "$G/truncated.db") && rc=0 || rc=$?
expect "G.4 tail truncation WITHOUT a checkpoint is not detected" "exit=0 valid=true entries=$CUT" \
    "exit=$rc valid=$(jval valid "$out") entries=$(jval entries "$out")"
out=$(verify_db "$G/truncated.db" --checkpoint "$RET/checkpoint.json" --config-dir "$CFG") && rc=0 || rc=$?
expect "G.5 tail truncation WITH the retained checkpoint is detected" "exit=1 log_truncated_before_checkpoint" \
    "exit=$rc $(printf '%s' "$out" | grep -o 'log_truncated_before_checkpoint' | head -n 1)"
echo "      A shortened log is still a valid chain on its own. Only a checkpoint retained outside"
echo "      the database (signed by the backend key, verified with the pinned key) reveals it."

# ---- Summary ------------------------------------------------------------------------

echo
echo "======================================================================"
echo "Summary: $CHECKS checks, $FAILURES mismatches"
echo "======================================================================"
if [ "$FAILURES" -ne 0 ]; then
    exit 1
fi
echo "All scenarios matched the expected results."
