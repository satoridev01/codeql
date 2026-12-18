#!/bin/bash
# The dashboard of the pass in ~/rustspector-online/state; q restarts it, ctrl-b d detaches.
D=$HOME/rustspector-online
export PATH=$D/bin:$PATH
while true; do
  $D/bin/rustspector online --watch --out $D/state
  sleep 2
done
