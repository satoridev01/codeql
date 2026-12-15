#!/bin/sh
# Brings upstream CodeQL into the fork.
#
#   sync-upstream.sh            fast-forward `main` to github/codeql and list recent release tags
#   sync-upstream.sh 2.28.0     also merge the release tag codeql-cli/v2.28.0 into `satori`
#
# `main` mirrors upstream and is never committed to. `satori` adds new paths (rust/spector,
# one workflow, .satori.yml) and one hunk in the Rust taint library, so the merge can conflict
# in that file at most. Merge at release tags: the query sources in the tree then match the
# CLI bundle the adapter pins.
set -eu

upstream=${UPSTREAM_URL:-https://github.com/github/codeql.git}
root=$(git rev-parse --show-toplevel)
cd "$root"

git remote get-url upstream >/dev/null 2>&1 || git remote add upstream "$upstream"
git fetch --no-tags upstream main
git fetch origin main

if [ "$(git rev-parse --abbrev-ref HEAD)" = main ]; then
    git merge --ff-only upstream/main
else
    git fetch . upstream/main:main
fi
echo "main is at $(git rev-parse --short main) (upstream/main)"

if [ $# -eq 0 ]; then
    echo "recent CLI release tags:"
    git ls-remote --tags upstream 'codeql-cli/v*' | grep -v '\^{}' | sed 's|.*refs/tags/codeql-cli/v||' | sort -t. -k1,1n -k2,2n -k3,3n | tail -5
    echo "run: $0 <version> to merge one into satori"
    exit 0
fi

version=$1
tag="codeql-cli/v$version"
git fetch --no-tags upstream "refs/tags/$tag:refs/tags/$tag"
git checkout satori
git merge --no-edit "$tag"

echo
echo "Merged $tag into satori. Now, in rust/spector/src/codeql.rs:"
echo "  1. set CODEQL_VERSION to \"$version\""
echo "  2. replace BUNDLES with:"
base="https://github.com/github/codeql-action/releases/download/codeql-bundle-v$version"
for platform in linux64 linux-arm64 osx64; do
    for format in tar.zst tar.gz; do
        sum=$(curl --proto '=https' --tlsv1.2 -fsSL "$base/codeql-bundle-$platform.$format.checksum.txt" | cut -d' ' -f1)
        printf '    ("%s", "%s", "%s"),\n' "$platform" "$format" "$sum"
    done
done
echo "  3. rerun the fixtures with the new CLI (scripts/e2e.sh with E2E_CODEQL=1) and"
echo "     refresh tests/fixtures/sarif if the results moved."
