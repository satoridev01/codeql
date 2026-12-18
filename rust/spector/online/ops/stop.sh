#!/bin/bash
# Graceful stop of the running pass (work in flight drains). The loop then starts the next
# pass unless ~/rustspector-online/halt exists.
D=$HOME/rustspector-online
exec $D/bin/rustspector online --stop --out $D/state
