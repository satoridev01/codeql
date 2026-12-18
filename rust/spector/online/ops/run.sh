#!/bin/bash
# RustSpector online on this host: recently pushed public Rust repositories, analyzed in Docker,
# peer-approved verified findings synchronized to Satori as satoridev04.
# GitHub traffic uses the satoridev02 token in ~/.config/rustspector/github-tokens only.
# Before every pass update.sh installs the current source revision and its packs.
# `touch ~/rustspector-online/halt` ends the loop after the pass; `stop.sh` ends the pass.
# One pass per execution: the script runs itself again for the next one, so the loop always runs
# the run.sh update.sh installed from the source (rust/spector/online/ops), never an old copy.
D=$HOME/rustspector-online
export PATH=$D/bin:$HOME/.nvm/versions/node/v22.22.3/bin:$HOME/.cargo/bin:$HOME/.local/bin:$PATH
export PYTHONUNBUFFERED=1
# The host's downloads share the download proxy's budget (SPECTOR_DOWNLOAD_KBPS, 300 KB/s): three
# at once share it, so a short clone or fetch does not wait behind a long dependency download.
export SPECTOR_DOWNLOADS=${SPECTOR_DOWNLOADS:-3}
# The host's container slots: 18, of which 6 for the work a model drives (two of its sandboxes
# at once: with 2, every model-planned build waited for one, up to 8 minutes).
export SPECTOR_CONTAINERS=${SPECTOR_CONTAINERS:-18} SPECTOR_AI_CONTAINERS=${SPECTOR_AI_CONTAINERS:-6}
export RUSTSPECTOR_CODEQL=$HOME/rustspector/codeql/codeql
unset GITHUB_TOKEN GH_TOKEN GITHUB_TOKENS
cd $D
[ -e $D/halt ] && exit 0
if ! $D/update.sh; then
  echo "$(date -u +%FT%TZ) update failed" >> $D/passes.log; sleep 300; exec $D/run.sh "$@"
fi
FLAGS=$(cat $D/flags 2>/dev/null)
echo "$(date -u +%FT%TZ) start rev=$(cat $D/bin/rustspector.rev 2>/dev/null) $FLAGS" >> $D/passes.log
$D/bin/rustspector online --out $D/state --packs $D/packs --no-tui --recipe-book $D/learned-recipes.json $FLAGS "$@"
rc=$?
echo "$(date -u +%FT%TZ) exit $rc" >> $D/passes.log
[ -e $D/halt ] && exit 0
sleep 60
exec $D/run.sh "$@"
