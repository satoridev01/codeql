#!/bin/bash
# A measuring run against known-vulnerable applications: bench.sh <name> [more options]
# Results stay in ./bench-<name>; nothing is sent to Satori (rustspector online --resync does that later).
D=$HOME/rustspector-online
export PATH=$D/bin:$HOME/.nvm/versions/node/v22.22.3/bin:$HOME/.cargo/bin:$HOME/.local/bin:$PATH
export PYTHONUNBUFFERED=1 RUSTSPECTOR_CODEQL=$HOME/rustspector/codeql/codeql
unset GITHUB_TOKEN GH_TOKEN GITHUB_TOKENS
name=$1; shift
cd $D
exec $D/bin/rustspector online --repos $D/bench-repos.txt --benchmark --out $D/bench-$name --packs $D/packs --no-tui --parallel-static 2 --parallel-verify 2 --clone-timeout 600 --static-timeout 3600 --build-timeout 2700 --verify-timeout 7200 "$@"
