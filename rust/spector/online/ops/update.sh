#!/bin/bash
# Install the current source revision: the binary and the query packs built from its QL sources.
# Safe while passes run (a hot swap): the binary is replaced by a rename, so a running process keeps
# the file it started; packs are installed as packs-<rev>/ and the `packs` link is moved, and each
# scan resolves the link once when it starts. The controller of a running pass is the one it started
# with; it changes at that pass's next start.
# Source: ~/rustspector-src (satoridev01/codeql, branch satori), fast-forwarded here.
set -u
D=$HOME/rustspector-online
# INSTALL_DIR (default bin) is where the binary goes: canary.sh installs into bin-canary.
B=$D/${INSTALL_DIR:-bin}
export PATH=$HOME/.cargo/bin:$HOME/.local/bin:$PATH
export CARGO_TARGET_DIR=$HOME/rustspector-build/target
export RUSTSPECTOR_CODEQL=$HOME/rustspector/codeql/codeql
log() { echo "$(date -u +%FT%TZ) $*" >> "$D/update.log"; }
exec 9>"$D/update.lock"
flock 9
ROOT=$HOME/rustspector-src
if ! env -u GITHUB_TOKEN -u GH_TOKEN git -C "$ROOT" pull -q --ff-only origin satori >> "$D/update.log" 2>&1; then
  log "pull-failed head=$(git -C "$ROOT" rev-parse --short HEAD)"
fi
rev=$(git -C "$ROOT" rev-parse --short=12 HEAD)
SPECTOR=$ROOT/rust/spector
# The operation scripts of the source, in place of the host's (by a rename: a loop running one
# keeps reading the file it started; run.sh and target.sh run the new one at their next pass).
# A script that does not parse is not installed.
for script in "$SPECTOR"/online/ops/*.sh; do
  [ -f "$script" ] || continue
  installed="$D/$(basename "$script")"
  cmp -s "$script" "$installed" && continue
  if bash -n "$script" 2>/dev/null; then
    install -m 755 "$script" "$installed.new" && mv -f "$installed.new" "$installed" && log "script $(basename "$script") from $rev"
  else
    log "script $(basename "$script") of $rev does not parse; kept the installed one"
  fi
done
mkdir -p "$B"
# bin/ holds what promote.sh promoted from the canary: the main pass never builds the pushed head
# itself (only when it has no binary at all); the canary lane (INSTALL_DIR=bin-canary) does.
if [ -z "${INSTALL_DIR:-}" ] && [ -x "$B/rustspector" ]; then
  log "kept promoted $(cat "$B/rustspector.rev" 2>/dev/null) (head $rev)"
elif [ ! -x "$B/rustspector" ] || [ "$(cat "$B/rustspector.rev" 2>/dev/null)" != "$rev" ]; then
  if ! nice -n 5 cargo build -q --release --locked --manifest-path "$SPECTOR/Cargo.toml" >> "$D/update.log" 2>&1; then
    log "build-failed $rev"; exit 1
  fi
  # The sandbox image of the new build exists before a pass can need it.
  BUILT="$CARGO_TARGET_DIR/release/codeql-spector"; [ -x "$BUILT" ] || BUILT="$CARGO_TARGET_DIR/release/rustspector"
  if ! nice -n 5 "$BUILT" base-image >> "$D/update.log" 2>&1; then
    log "base-image-failed $rev"; exit 1
  fi
  install -m 755 "$BUILT" "$B/rustspector.new" && install -m 755 "$BUILT" "$B/codeql-spector.new" \
    && mv -f "$B/rustspector.new" "$B/rustspector" && mv -f "$B/codeql-spector.new" "$B/codeql-spector" && echo "$rev" > "$B/rustspector.rev" && log "installed $rev${INSTALL_DIR:+ into $INSTALL_DIR}"
else
  log "current $rev"
fi
# The packs follow the QL sources and the fact queries, not the binary.
qlrev=$( (cd "$ROOT" && find rust/ql/lib rust/ql/src $( [ -d java/ql/src ] && echo java/ql/lib java/ql/src ) shared misc/suite-helpers -type f \( -name '*.ql' -o -name '*.qll' -o -name '*.yml' -o -name '*.qls' \) -print0 | sort -z | xargs -0 sha256sum; sha256sum "$SPECTOR"/ql/facts/*) | sha256sum | cut -c1-12)
if [ ! -d "$D/packs-$qlrev" ]; then
  if BUILD_PACKS_THREADS=8 nice -n 5 "$SPECTOR/scripts/build-packs.sh" "$D/packs-$qlrev.new" "$ROOT" >> "$D/update.log" 2>&1; then
    mv "$D/packs-$qlrev.new" "$D/packs-$qlrev" && log "packs built $qlrev"
  else
    log "packs-failed $qlrev"; rm -rf "$D/packs-$qlrev.new"
  fi
fi
if [ -d "$D/packs-$qlrev" ] && [ "$(readlink "$D/packs" 2>/dev/null)" != "packs-$qlrev" ]; then
  # An earlier layout kept a plain directory here.
  [ -d "$D/packs" ] && [ ! -L "$D/packs" ] && mv "$D/packs" "$D/packs-legacy-$(date +%s)"
  ln -sfn "packs-$qlrev" "$D/packs.link" && mv -T "$D/packs.link" "$D/packs" && echo "$qlrev" > "$D/packs.rev" && log "packs $qlrev"
fi
# Older pack versions go once no scan can still be reading them (a scan lasts at most an hour).
current=$(readlink "$D/packs" 2>/dev/null)
ls -1dt "$D"/packs-* 2>/dev/null | grep -v "\.new$" | tail -n +4 | while read -r old; do
  [ "$(basename "$old")" = "$current" ] && continue
  [ -n "$(find "$old" -maxdepth 0 -mmin +180 2>/dev/null)" ] && rm -rf "$old" && log "removed $(basename "$old")"
done
exit 0
