#!/usr/bin/env bash
# Publishes the npm packages staged by scripts/release:
#
#   scripts/release/npm-publish.sh <dist-dir> [npm publish options...]
#
# The six platform packages go first, then "agentguard", which depends on
# them; publishing in that order means nobody can install an agentguard
# version whose binaries are not on the registry yet. Options such as
# --dry-run or --registry URL are passed to every "npm publish".
set -euo pipefail

dist=$1; shift
[ -f "$dist/npm/checksums.json" ] || { echo "no staged package in $dist/npm" >&2; exit 2; }
version=$(node -p 'require(process.argv[1]).version' "$(cd "$dist/npm" && pwd)/package.json")

count=0
for dir in "$dist"/npm-platforms/agentguard-*/; do
  name=$(basename "$dir")
  v=$(node -p 'require(process.argv[1]).version' "$(cd "$dir" && pwd)/package.json")
  [ "$v" = "$version" ] || { echo "$name is $v, expected $version" >&2; exit 1; }
  # Archives such as GitHub workflow artifacts drop the executable bit, and
  # npm publishes file modes as they are on disk.
  if [ -f "$dir/bin/agentguard" ]; then chmod 755 "$dir/bin/agentguard"; fi
  echo "publishing $name@$version"
  (cd "$dir" && npm publish --access public "$@")
  count=$((count + 1))
done
[ "$count" = 6 ] || { echo "expected 6 platform packages, found $count" >&2; exit 1; }

echo "publishing agentguard@$version"
(cd "$dist/npm" && npm publish --access public "$@")
