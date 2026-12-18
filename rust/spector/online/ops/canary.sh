#!/bin/bash
# Install the pushed revision as the canary: the positives and the benchmark targets run it (they
# start again on a new canary revision); every other pass keeps bin/ until promote.sh.
INSTALL_DIR=bin-canary exec $HOME/rustspector-online/update.sh
