#!/usr/bin/env bash
# Builds the query packs a scan runs without compiling anything:
#
#   <out>/codeql/rust-queries/<version>/         the Rust queries of this checkout, with its
#                                                QL library (the branch's changes included)
#   <out>/satori/rust-spector-facts/<version>/   the adapter's fact queries, on the same library
#   <out>/codeql/java-queries/<version>/         the Java queries, when the checkout has java/ql
#
# Use them with `rustspector scan --packs <out>` (or RUSTSPECTOR_PACKS). A scan in the
# sandbox needs them: its containers have no writable place to keep a compilation.
#
#   scripts/build-packs.sh <out> [<checkout root>]
#
# The checkout root defaults to the repository this script is in. It must hold
# codeql-workspace.yml, rust/ql/{lib,src}, shared/ and misc/suite-helpers.
set -euo pipefail

out=${1:?usage: build-packs.sh <out> [<checkout root>]}
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=${2:-$(cd "$here/../../.." && pwd)}
codeql=${RUSTSPECTOR_CODEQL:-codeql}
threads=${BUILD_PACKS_THREADS:-0}

[ -f "$root/rust/ql/src/qlpack.yml" ] || { echo "$root is not a checkout with rust/ql/src" >&2; exit 2; }
command -v "$codeql" >/dev/null || { echo "the CodeQL CLI was not found (set RUSTSPECTOR_CODEQL)" >&2; exit 2; }

staging=$(mktemp -d)
trap 'rm -rf "$staging"' EXIT
mkdir -p "$staging/out" "$staging/facts"
cp "$here/../ql/facts/"* "$staging/facts/"

(cd "$root" && "$codeql" pack create --threads="$threads" --output="$staging/out" -- rust/ql/src)
# Java's queries too, when the checkout holds them: the branch changes Java's library (a log
# message's prefix no longer sanitizes what follows it), which the bundle's precompiled queries
# do not have.
if [ -f "$root/java/ql/src/qlpack.yml" ]; then
  (cd "$root" && "$codeql" pack create --threads="$threads" --output="$staging/out" -- java/ql/src)
  ls "$staging"/out/codeql/java-queries/*/codeql-suites/java-security-extended.qls >/dev/null
fi
"$codeql" pack create --threads="$threads" --output="$staging/out" --additional-packs="$root" -- "$staging/facts"

ls "$staging"/out/codeql/rust-queries/*/codeql-suites/rust-security-extended.qls >/dev/null
ls "$staging"/out/satori/rust-spector-facts/*/SinkFacts.qlx >/dev/null

# The sandbox reads the packs as another user; the CLI writes some files for its owner only.
chmod -R a+rX "$staging/out"
rm -rf "$out"
mkdir -p "$(dirname "$out")"
mv "$staging/out" "$out"
echo "built: $out"
