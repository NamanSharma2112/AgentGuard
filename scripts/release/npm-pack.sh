#!/usr/bin/env bash
# Packs the npm packages staged by scripts/release into tarballs:
#
#   scripts/release/npm-pack.sh <dist-dir>   ->   <dist-dir>/npm-tarballs/*.tgz
#
# The release workflow runs this on Linux, so each platform binary keeps its
# executable bit inside the tarball. Publishing these exact files (from any
# OS, including Windows, where npm would otherwise drop the bit) means users
# get what the workflow tested.
set -euo pipefail

dist=$(cd "$1" && pwd)
out="$dist/npm-tarballs"
rm -rf "$out" && mkdir -p "$out"

for dir in "$dist"/npm-platforms/agentguard-*/; do
  [ -f "$dir/bin/agentguard" ] && chmod 755 "$dir/bin/agentguard"
  (cd "$dir" && npm pack --pack-destination "$out" >/dev/null 2>&1)
done
(cd "$dist/npm" && npm pack --pack-destination "$out" >/dev/null 2>&1)

count=$(ls "$out"/*.tgz | wc -l | tr -d ' ')
[ "$count" = 7 ] || { echo "expected 7 tarballs, made $count" >&2; exit 1; }

# The non-Windows binaries must be executable inside their tarballs.
for tgz in "$out"/agentguard-linux-*.tgz "$out"/agentguard-darwin-*.tgz; do
  mode=$(tar -tvzf "$tgz" package/bin/agentguard | awk '{print $1}')
  case "$mode" in -rwx*) ;; *) echo "$(basename "$tgz"): binary mode is $mode" >&2; exit 1 ;; esac
done
(cd "$out" && if command -v sha256sum >/dev/null; then sha256sum *.tgz; else shasum -a 256 *.tgz; fi) > "$out/SHA256SUMS"
echo "packed $count tarballs into $out"
