#!/bin/bash
# Restarts the targeted loops between passes, each with the command it was started with, so
# they run the current target.sh. A loop is asked to end after its pass (halt), then started again.
D=$HOME/rustspector-online
for name in "$@"; do
  cmd=$(tmux list-windows -t rustspector -F "#W|#{pane_start_command}" | grep "^t-$name|" | cut -d"|" -f2- | sed "s/^\"//; s/\"$//; s/\\\\~/~/")
  [ -n "$cmd" ] || { echo "$name: no window"; continue; }
  touch "$D/targets/$name/halt"
  while tmux list-windows -t rustspector -F "#W" | grep -qx "t-$name"; do sleep 30; done
  rm -f "$D/targets/$name/halt"
  tmux new-window -d -t rustspector -n "t-$name" "$cmd"
  echo "$(date -u +%FT%TZ) $name relaunched"
done
