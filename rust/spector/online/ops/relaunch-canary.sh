#!/bin/bash
# Moves targeted loops onto the canary binary between passes: each is asked to end after its pass
# (halt), then started again with the same arguments on bin-canary/rustspector.
D=$HOME/rustspector-online
for name in "$@"; do
  touch "$D/targets/$name/halt"
  while tmux list-windows -t rustspector -F "#W" | grep -qx "t-$name"; do sleep 30; done
  rm -f "$D/targets/$name/halt"
  args=$(cat "$D/targets/$name/args")
  tmux new-window -d -t rustspector -n "t-$name" \
    "RUSTSPECTOR_BIN=$D/bin-canary/rustspector MIN_GAP=3600 $D/target.sh $name $args 2>&1 | tee -a $D/targets-$name.out"
  echo "$(date -u +%FT%TZ) $name relaunched on the canary"
done
