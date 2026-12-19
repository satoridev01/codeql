#!/bin/bash
# A targeted pass beside the main one: target.sh <name> [rustspector online options], for example
#   target.sh bench --repos ~/rustspector-online/bench-repos.txt --verify-intentionally-vulnerable --codeql-query-test
#   target.sh look --repo owner/name
# The named repositories are analyzed with Satori sync on (profile satoridev04), then again each
# time a new revision is installed (hotswap.sh), so their results follow the improvements.
# State: ~/rustspector-online/targets/<name>; `touch targets/<name>/halt` ends the loop.
# One pass per execution: the script runs itself again for the next one, so a loop always runs
# the target.sh update.sh installed from the source (rust/spector/online/ops), never an old copy.
# Dashboard: rustspector online --watch --out ~/rustspector-online/targets/<name>
D=$HOME/rustspector-online
name=${1:?usage: target.sh <name> [rustspector online options]}; shift
case "$name" in *[!A-Za-z0-9_-]*) echo "a name is letters, digits, - and _" >&2; exit 2;; esac
T=$D/targets/$name
mkdir -p "$T"
export PATH=$D/bin:$HOME/.nvm/versions/node/v22.22.3/bin:$HOME/.cargo/bin:$HOME/.local/bin:$PATH
export PYTHONUNBUFFERED=1 RUSTSPECTOR_CODEQL=$HOME/rustspector/codeql/codeql
# The host's downloads share the download proxy's budget (SPECTOR_DOWNLOAD_KBPS, 300 KB/s): three
# at once share it, so a short clone or fetch does not wait behind a long dependency download.
export SPECTOR_DOWNLOADS=${SPECTOR_DOWNLOADS:-3}
# The host's container slots: 18, of which 6 for the work a model drives (two of its sandboxes
# at once: with 2, every model-planned build waited for one, up to 8 minutes).
export SPECTOR_CONTAINERS=${SPECTOR_CONTAINERS:-18} SPECTOR_AI_CONTAINERS=${SPECTOR_AI_CONTAINERS:-6}
# A target yields to the online pass: it takes only the lower two thirds of each container pool,
# and waits its turn apart (a third of the online verification time waited for the targets).
export SPECTOR_SLOT_PRIORITY=${SPECTOR_SLOT_PRIORITY:-low}
unset GITHUB_TOKEN GH_TOKEN GITHUB_TOKENS
cd "$D"
# TARGET_SYNC=0 keeps a target's results out of Satori (benchmarks of training apps, whose
# findings are on purpose and would only be noise there).
SATORI_ARGS="--satori-sync --satori-profile satoridev04"
[ "${TARGET_SYNC:-1}" = 0 ] && SATORI_ARGS=""
# RUSTSPECTOR_BIN selects the binary: the canary targets run bin-canary/rustspector.
BIN=${RUSTSPECTOR_BIN:-$D/bin/rustspector}
printf '%q ' "$@" > "$T/args"
[ -e "$T/halt" ] && exit 0
{
  seen="$(cat "$BIN.rev" packs.rev 2>/dev/null | tr '\n' ' ')"
  started_at=$(date +%s)
  echo "$(date -u +%FT%TZ) start $seen" >> "$T/passes.log"
  "$BIN" online --out "$T/state" --packs "$D/packs" --no-tui --recipe-book "$D/learned-recipes.json" \
    $SATORI_ARGS --analyze-uncontactable --analyze-reported \
    --parallel-static 2 --parallel-verify 2 --clone-timeout 600 --static-timeout 3600 \
    --build-timeout 2700 --verify-timeout 4500 --max-candidates 20 "$@"
  rc=$?
  echo "$(date -u +%FT%TZ) exit $rc $seen" >> "$T/passes.log"
  # A pass that failed (its preflight: Satori or GitHub not answering) is tried again in ten
  # minutes, not left waiting for the next revision.
  if [ "$rc" -ne 0 ] && [ ! -e "$T/halt" ]; then sleep 600; exec "$D/target.sh" "$name" "$@"; fi
  # Again when a new revision is installed, and no sooner than MIN_GAP seconds after this pass
  # started (the benchmarks need not re-run for every hot swap; the online pass needs the disk).
  while [ ! -e "$T/halt" ] && { [ "$(cat "$BIN.rev" packs.rev 2>/dev/null | tr '\n' ' ')" = "$seen" ] || [ $(( $(date +%s) - started_at )) -lt "${MIN_GAP:-0}" ]; }; do sleep 300; done
}
[ -e "$T/halt" ] && exit 0
exec "$D/target.sh" "$name" "$@"
