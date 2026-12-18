#!/bin/bash
# Promote the canary to every pass, once the canary revision verified what the positives and the
# benchmarks verified before. A pass's controller changes only at that pass's next start (stop.sh).
D=$HOME/rustspector-online
exec 9>"$D/update.lock"; flock 9
rev=$(cat "$D/bin-canary/rustspector.rev" 2>/dev/null) || { echo "no canary"; exit 1; }
install -m 755 "$D/bin-canary/rustspector" "$D/bin/rustspector.new" \
  && mv -f "$D/bin/rustspector.new" "$D/bin/rustspector" \
  && echo "$rev" > "$D/bin/rustspector.rev" \
  && echo "$(date -u +%FT%TZ) promoted $rev" >> "$D/update.log" && echo "promoted $rev"
