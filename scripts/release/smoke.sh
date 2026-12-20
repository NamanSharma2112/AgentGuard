#!/usr/bin/env bash
# Smoke-tests one platform's release assets on a machine of that platform.
#
#   scripts/release/smoke.sh <os_arch> <version> <dist-dir>
#
# 1. checks the archive against SHA256SUMS, unpacks it and runs the binary
#    (version, scan, exit codes, JSON, HTML, doctor);
# 2. publishes the staged npm packages to a private registry on this machine
#    (Verdaccio, no upstream), then runs a plain "npm install -g agentguard"
#    and uses it, with downloads disabled: the binary must come from npm.
#    It then checks that a modified binary is refused, and that an install
#    with --omit=optional falls back to a verified download.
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

echo "== npm: publish to a local registry"
# A private npm registry (Verdaccio) on this machine, with no upstream, so
# "npm install -g agentguard" below behaves exactly as it will against
# registry.npmjs.org once the packages are published there.
port=4873
registry="http://127.0.0.1:$port/"
if [ -n "${VERDACCIO_DIR:-}" ]; then vdir=$VERDACCIO_DIR; else
  vdir="$work/registry-tool"
  npm install --prefix "$vdir" --no-audit --no-fund --loglevel=error verdaccio@5.33.0 >/dev/null
fi
mkdir -p "$work/registry"
cat > "$work/registry/config.yaml" <<YAML
storage: ./storage
auth:
  htpasswd:
    file: ./htpasswd
    max_users: 1
packages:
  '**':
    access: \$all
    publish: \$authenticated
log: { type: stdout, format: pretty, level: error }
YAML
node "$vdir/node_modules/verdaccio/bin/verdaccio" --config "$work/registry/config.yaml" --listen "127.0.0.1:$port" >"$work/registry.log" 2>&1 &
registry_pid=$!
trap 'kill $registry_pid 2>/dev/null || true; rm -rf "$work"' EXIT
for _ in $(seq 1 60); do
  node -e 'require("http").get(process.argv[1] + "-/ping", r => process.exit(r.statusCode === 200 ? 0 : 1)).on("error", () => process.exit(1))' "$registry" && break
  sleep 1
done
token=$(node -e '
  const body = JSON.stringify({ name: "smoke", password: "smoke-test-only" });
  const req = require("http").request(process.argv[1] + "-/user/org.couchdb.user:smoke",
    { method: "PUT", headers: { "content-type": "application/json", "content-length": body.length } },
    (r) => { let d = ""; r.on("data", (c) => d += c); r.on("end", () => console.log(JSON.parse(d).token)); });
  req.end(body);' "$registry")
[ -n "$token" ] && [ "$token" != undefined ] || { cat "$work/registry.log" >&2; fail "could not create a registry user"; }
# Isolate npm from this machine's own npm settings.
printf 'registry=%s\n//127.0.0.1:%s/:_authToken=%s\n' "$registry" "$port" "$token" > "$work/npmrc"
export NPM_CONFIG_USERCONFIG="$work/npmrc" npm_config_cache="$work/npm-cache"
"$root/scripts/release/npm-publish.sh" "$dist" --tag latest >/dev/null 2>"$work/publish.log" \
  || { cat "$work/publish.log" >&2; fail "npm-publish.sh failed"; }

nodeos=$(node -p process.platform) nodecpu=$(node -p process.arch)
npmag() { if [ "$os" = windows ]; then echo "$1/agentguard.cmd"; else echo "$1/bin/agentguard"; fi; }

echo "== npm install -g agentguard, then use it"
export AGENTGUARD_CACHE_DIR="$work/user cache"
# Point the fallback download at a folder that does not exist: this install
# must work from npm alone.
export AGENTGUARD_DOWNLOAD_BASE="file:///nonexistent-agentguard-mirror/"
npm install -g --prefix "$work/prefix" agentguard >/dev/null 2>"$work/install.log" \
  || { cat "$work/install.log" >&2; fail "npm install -g agentguard failed"; }
ag=$(npmag "$work/prefix")
expect_exit 0 "$ag" --version
grep -q "agentguard $version" "$work/out" || fail "version output: $(cat "$work/out")"
[ ! -s "$work/err" ] || fail "first run printed: $(cat "$work/err")"
expect_exit 0 "$ag" scan "$project"
expect_exit 1 "$ag" scan "$project" --fail-on high
expect_exit 2 "$ag" scan --no-such-flag
expect_exit 0 "$ag" scan "$project" --format json
node -e 'JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"))' "$work/out" || fail "invalid JSON via npm"
expect_exit 0 "$ag" doctor "$project"
grep -q "started by the npm package $version" "$work/out" || fail "doctor did not see the npm launcher"
grep -q "agentguard-$nodeos-$nodecpu" "$work/out" || fail "binary did not come from agentguard-$nodeos-$nodecpu: $(cat "$work/out")"
[ ! -e "$AGENTGUARD_CACHE_DIR" ] || fail "the npm install wrote to the download cache"

echo "== a modified binary in the platform package is refused"
installed=$(find "$work/prefix" -path "*agentguard-$nodeos-$nodecpu/bin/$exe")
cp "$installed" "$work/good-binary"
printf 'tampered' > "$installed"
expect_exit 3 "$ag" --version
grep -q "does not match" "$work/err" || fail "tampered binary not reported: $(cat "$work/err")"
cp "$work/good-binary" "$installed"

echo "== npm install agentguard in a project, then npx agentguard"
mkdir "$work/local project"
(cd "$work/local project" && npm init -y >/dev/null && npm install agentguard >/dev/null 2>"$work/install.log") \
  || { cat "$work/install.log" >&2; fail "npm install agentguard (project) failed"; }
set +e
(cd "$work/local project" && npx --no-install agentguard scan "$project" --fail-on high -q >"$work/out" 2>"$work/err"); got=$?
set -e
[ "$got" = 1 ] || { cat "$work/out" "$work/err" >&2; fail "npx agentguard exited $got, want 1"; }
grep -q "findings" "$work/out" || fail "npx agentguard printed: $(cat "$work/out")"

echo "== fallback: optional dependencies skipped"
# npm ignores --omit=optional for global installs, so use a project.
AGENTGUARD_DOWNLOAD_BASE=$(node -e 'console.log(require("url").pathToFileURL(process.argv[1]).href + "/")' "$dist")
mkdir "$work/no optional"
(cd "$work/no optional" && npm init -y >/dev/null && npm install --omit=optional agentguard >/dev/null 2>"$work/install.log") \
  || { cat "$work/install.log" >&2; fail "npm install --omit=optional failed"; }
[ ! -e "$work/no optional/node_modules/agentguard-$nodeos-$nodecpu" ] || fail "--omit=optional still installed the platform package"
if [ "$os" = windows ]; then ag="$work/no optional/node_modules/.bin/agentguard.cmd"; else ag="$work/no optional/node_modules/.bin/agentguard"; fi
expect_exit 0 "$ag" --version
grep -q "verified SHA-256" "$work/err" || fail "fallback download not reported: $(cat "$work/err")"
expect_exit 1 "$ag" scan "$project" --fail-on high
grep -q "downloading" "$work/err" && fail "second run downloaded again"

echo "== tampered cache is replaced"
cached=$(find "$AGENTGUARD_CACHE_DIR" -type f -name "$exe")
printf 'tampered' > "$cached"
expect_exit 0 "$ag" --version
grep -q "verified SHA-256" "$work/err" || fail "tampered cached binary was not replaced"

echo "OK: $target"
