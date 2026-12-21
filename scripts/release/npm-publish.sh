#!/usr/bin/env bash
# Publishes the npm tarballs made by scripts/release/npm-pack.sh:
#
#   scripts/release/npm-publish.sh <dist-dir> [npm publish options...]
#
# The six platform packages go first, then "agentguard", which depends on
# them, so nobody can install an agentguard version whose binaries are not
# on the registry yet. The tarballs are published as they are (npm does not
# repack them), so the files users get are the ones the release workflow
# built and tested. Options such as --dry-run or --registry URL are passed
# to every "npm publish".
set -euo pipefail

dist=$(cd "$1" && pwd); shift
out="$dist/npm-tarballs"
if [ ! -d "$out" ]; then
  "$(dirname "$0")/npm-pack.sh" "$dist"
fi
(cd "$out" && if command -v sha256sum >/dev/null; then sha256sum -c --quiet SHA256SUMS; else shasum -a 256 -c -q SHA256SUMS; fi) \
  || { echo "npm tarballs do not match their SHA256SUMS" >&2; exit 1; }

main=$(ls "$out"/agentguard-[0-9]*.tgz)
version=$(basename "$main" .tgz); version=${version#agentguard-}

count=0
for tgz in "$out"/agentguard-*-*-"$version".tgz; do
  echo "publishing $(basename "$tgz")"
  npm publish "$tgz" --access public "$@"
  count=$((count + 1))
done
[ "$count" = 6 ] || { echo "expected 6 platform tarballs for $version, found $count" >&2; exit 1; }

echo "publishing $(basename "$main")"
npm publish "$main" --access public "$@"
