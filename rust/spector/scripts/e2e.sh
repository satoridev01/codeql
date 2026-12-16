#!/bin/sh
# Runs the fixture applications through the whole pipeline in a real runtime and checks
# every verdict.
#
#   scripts/e2e.sh                 Docker when a daemon answers, else the local runtime
#   E2E_RUNTIME=local scripts/e2e.sh
#   E2E_CODEQL=1 scripts/e2e.sh    run CodeQL instead of using the checked-in SARIF; with
#                                  RUSTSPECTOR_QL_ROOT set to this checkout, from its sources
#   E2E_FIX=1 scripts/e2e.sh       also fix one finding per application and require the proof
#   E2E_FIX_MODEL=sonnet           model for E2E_FIX (the claude CLI's own default otherwise)
#
# The local runtime runs the fixtures' code on this host; it needs SPECTOR_DISPOSABLE=1.
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
bin=${RUSTSPECTOR:-$here/target/debug/rustspector}
[ -x "$bin" ] || cargo build --manifest-path "$here/Cargo.toml"
out=$(mktemp -d "${TMPDIR:-/tmp}/rustspector-e2e.XXXXXX")
trap 'rm -rf "$out"' EXIT
failures=0

# expect <report> <entry> <outcome> [oracle]
expect() {
    got=$(jq -r --arg entry "$2" '.findings[] | select(((.entry.method // "") + " " + (.entry.route // "")) == $entry) | .exploitation.outcome + " " + (.exploitation.oracle // "-")' "$1" | head -1)
    want="$3 ${4:--}"
    if [ "$got" = "$want" ]; then
        printf 'ok    %-32s %s\n' "$2" "$got"
    else
        printf 'FAIL  %-32s got "%s", want "%s"\n' "$2" "$got" "$want"
        jq -r --arg entry "$2" '.findings[] | select(((.entry.method // "") + " " + (.entry.route // "")) == $entry) | "      " + (.exploitation.reason // .exploitation.how // "")' "$1" | head -2
        failures=$((failures + 1))
    fi
}

run() {
    app=$1
    shift
    report="$out/$app.json"
    if [ "${E2E_CODEQL:-0}" = 1 ]; then
        source="--keep-sarif $out/$app.sarif"
    else
        source="--sarif $here/tests/fixtures/sarif/$app.sarif"
    fi
    echo "== $app"
    # shellcheck disable=SC2086
    "$bin" scan "$here/tests/fixtures/apps/$app" $source --verify=strict \
        --runtime "${E2E_RUNTIME:-auto}" --max-candidates 12 --format spector -o "$report" "$@" || {
        echo "FAIL  $app: the run exited $?"
        failures=$((failures + 1))
    }
}

run axum-vulnapp
expect "$out/axum-vulnapp.json" "GET /ping" verified command-effect
expect "$out/axum-vulnapp.json" "GET /fetch" verified marker-hit
expect "$out/axum-vulnapp.json" "GET /files" verified canary-file-read
expect "$out/axum-vulnapp.json" "GET /download/{name}" verified canary-file-read
expect "$out/axum-vulnapp.json" "POST /notes" verified canary-file-written
expect "$out/axum-vulnapp.json" "GET /users" verified computed-query-value
expect "$out/axum-vulnapp.json" "GET /search" verified computed-query-value
expect "$out/axum-vulnapp.json" "GET /lookup" verified computed-query-value
expect "$out/axum-vulnapp.json" "GET /echo" verified command-effect
# Reported statically, not exploitable: the whole matrix is sent and nothing reproduces.
expect "$out/axum-vulnapp.json" "GET /guarded/files" not-reproduced
expect "$out/axum-vulnapp.json" "GET /greet" skipped

run actix-vulnapp
expect "$out/actix-vulnapp.json" "GET /static/{name:.*}" verified canary-file-read
expect "$out/actix-vulnapp.json" "GET /api/run" verified command-effect
# Reported only with this branch's taint step for a field read through `Deref`.
expect "$out/actix-vulnapp.json" "GET /api/run-legacy" verified command-effect
expect "$out/actix-vulnapp.json" "POST /api/reports" verified canary-file-written
expect "$out/actix-vulnapp.json" "DELETE /api/reports/{name}" verified canary-file-deleted

if [ "${E2E_FIX:-0}" = 1 ]; then
    for pair in "axum-vulnapp:GET /files" "axum-vulnapp:GET /users" "actix-vulnapp:GET /api/run"; do
        app=${pair%%:*}
        entry=${pair#*:}
        fingerprint=$(jq -r --arg entry "$entry" '.findings[] | select(((.entry.method // "") + " " + (.entry.route // "")) == $entry) | .fingerprint' "$out/$app.json")
        model=${E2E_FIX_MODEL:+--fix-model $E2E_FIX_MODEL}
        echo "== fix $app $entry"
        # shellcheck disable=SC2086
        "$bin" scan "$here/tests/fixtures/apps/$app" --sarif "$here/tests/fixtures/sarif/$app.sarif" --verify=strict \
            --runtime "${E2E_RUNTIME:-auto}" --fix $model --verify-fingerprint "$fingerprint" \
            --format spector -o "$out/fix.json" || true
        got=$(jq -r --arg fp "$fingerprint" '.findings[] | select(.fingerprint == $fp) | .fix.outcome // "none"' "$out/fix.json")
        if [ "$got" = proven ]; then
            printf 'ok    %-32s fix proven\n' "$entry"
        else
            printf 'FAIL  %-32s fix %s\n' "$entry" "$got"
            jq -r --arg fp "$fingerprint" '.findings[] | select(.fingerprint == $fp) | .fix | "      " + (.reason // ""), (.rejected[]? | "      rejected: " + (.reason | split("\n")[0]))' "$out/fix.json"
            failures=$((failures + 1))
        fi
    done
fi

if [ "$failures" -gt 0 ]; then
    echo "$failures check(s) failed"
    exit 1
fi
echo "all checks passed"
