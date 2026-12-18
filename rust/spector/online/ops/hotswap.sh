#!/bin/bash
# Install the pushed revision into every running pass at once: their next repositories use the new
# binary and packs. A pass's controller changes only when that pass starts again (stop.sh).
exec $HOME/rustspector-online/update.sh
