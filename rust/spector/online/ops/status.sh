#!/bin/bash
# What the pass has done: status.sh [last|all|<n>h]
D=$HOME/rustspector-online
exec $D/bin/rustspector online --status --out $D/state --scope "${1:-last}"
