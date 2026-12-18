#!/bin/bash
# A bounded trial pass without Satori: approved findings stay on disk in ./pilot.
D=$HOME/rustspector-online
export PATH=$D/bin:$HOME/.nvm/versions/node/v22.22.3/bin:$HOME/.cargo/bin:$HOME/.local/bin:$PATH
export PYTHONUNBUFFERED=1 RUSTSPECTOR_CODEQL=$HOME/rustspector/codeql/codeql
unset GITHUB_TOKEN GH_TOKEN GITHUB_TOKENS
cd $D
exec $D/bin/rustspector online --since 24h --no-sweep --run-minutes 50 --run-drain-minutes 15 --parallel-static 2 --parallel-verify 2 --slow-link --parallel-clone 3 --clone-timeout 600 --static-timeout 3600 --build-timeout 2700 --verify-timeout 4500 --max-repo-size-mb 30 --out $D/pilot --packs $D/packs --no-tui "$@"
