#!/usr/bin/env bash
# Smoke-tests one platform's release assets on a machine of that platform.
#
#   scripts/release/smoke.sh <os_arch> <version> <dist-dir>
#
# 1. checks the archive against SHA256SUMS, unpacks it and runs the binary
#    (version, scan, exit codes, JSON, HTML, doctor);
# 2. installs the staged npm package globally into a temporary prefix and
#    runs it with the release served from <dist-dir> (file://), which
#    exercises the download, checksum checks, cache and exit-code passing.
#
# It only scans examples/sample-repo from this repository.
set -euo pipefail

target=$1 version=$2 dist=$(cd "$3" && pwd)
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if command -v cygpath >/dev/null; then # Git Bash on Windows: give native tools C:/ paths
  work=$(cygpath -m "$work") dist=$(cygpath -m "$dist") root=$(cygpath -m "$root")
fi

os=${target%_*} arch=${target#*_}
exe=agentguard
archive="agentguard_${version}_${target}.tar.gz"
if [ "$os" = windows ]; then exe=agentguard.exe archive="agentguard_${version}_${target}.zip"; fi

fail() { echo "FAIL: $*" >&2; exit 1; }
expect_exit() { # expect_exit <code> <command...>
  local want=$1; shift
  set +e; "$@" >"$work/out" 2>"$work/err"; local got=$?; set -e
  [ "$got" = "$want" ] || { cat "$work/out" "$work/err" >&2; fail "$* exited $got, want $want"; }
}

echo "== checksum"
line=$(grep "  ${archive}\$" "$dist/SHA256SUMS") || fail "$archive is not in SHA256SUMS"
if command -v sha256sum >/dev/null; then (cd "$dist" && echo "$line" | sha256sum -c -)
else (cd "$dist" && echo "$line" | shasum -a 256 -c -); fi

echo "== unpack"
mkdir "$work/bin"
if [ "$os" = windows ]; then
  powershell -NoProfile -Command "Expand-Archive -LiteralPath '$dist/$archive' -DestinationPath '$work/bin'"
else
  tar -xzf "$dist/$archive" -C "$work/bin"
fi
ag="$work/bin/$exe"
[ -f "$ag" ] || fail "$exe missing from $archive"

echo "== binary"
project="$work/my project"
cp -R "$root/examples/sample-repo" "$project"
expect_exit 0 "$ag" --version
grep -q "agentguard $version" "$work/out" || fail "version output: $(cat "$work/out")"
grep -q "$os/$arch" "$work/out" || fail "built for the wrong platform: $(cat "$work/out")"
expect_exit 0 "$ag" scan "$project"
grep -q "AG" "$work/out" || fail "scan found nothing in the sample repository"
expect_exit 1 "$ag" scan "$project" --fail-on high
expect_exit 2 "$ag" scan "$project" --no-such-flag
expect_exit 0 "$ag" scan "$project" --format json
node -e 'const r=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); if(!r.findings||!r.findings.length) process.exit(1)' "$work/out" \
  || fail "JSON output is invalid or empty"
expect_exit 0 "$ag" scan "$project" --format html --output "$work/report file.html"
grep -q '<!DOCTYPE html>' "$work/report file.html" || fail "HTML report not written"
expect_exit 0 "$ag" doctor "$project"
expect_exit 0 "$ag" rules list

echo "== npm package"
(cd "$dist/npm" && npm pack --pack-destination "$work" >/dev/null 2>&1)
tgz=$(ls "$work"/agentguard-*.tgz)
npm install -g --prefix "$work/prefix" "$tgz" >/dev/null
if [ "$os" = windows ]; then npmag="$work/prefix/agentguard.cmd"; else npmag="$work/prefix/bin/agentguard"; fi
export AGENTGUARD_CACHE_DIR="$work/user cache"
AGENTGUARD_DOWNLOAD_BASE=$(node -e 'console.log(require("url").pathToFileURL(process.argv[1]).href + "/")' "$dist")
export AGENTGUARD_DOWNLOAD_BASE
expect_exit 0 "$npmag" --version
grep -q "agentguard $version" "$work/out" || fail "npm wrapper version output: $(cat "$work/out")"
grep -q "verified SHA-256" "$work/err" || fail "first run did not report a verified download"
expect_exit 1 "$npmag" scan "$project" --fail-on high
grep -q "downloading" "$work/err" && fail "second run downloaded again"
expect_exit 2 "$npmag" scan --no-such-flag
expect_exit 0 "$npmag" doctor "$project"
grep -q "started by the npm package $version" "$work/out" || fail "doctor did not see the npm wrapper"

echo "== tampered cache is replaced"
cached=$(find "$AGENTGUARD_CACHE_DIR" -type f -name "$exe")
printf 'tampered' > "$cached"
expect_exit 0 "$npmag" --version
grep -q "verified SHA-256" "$work/err" || fail "tampered cached binary was not replaced"

echo "OK: $target"
