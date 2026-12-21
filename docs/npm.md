# The npm package

`npm install -g agentguard` installs AgentGuard's native binary and a small
Node.js launcher for it. It is not a second scanner: every scan is done by the
same Go binary that the GitHub releases ship.

## What gets installed

Seven packages are published for each release:

| Package | Contents |
|---------|----------|
| `agentguard` | The launcher (`bin/agentguard.js`, `lib/`) and `checksums.json`. |
| `agentguard-linux-x64`, `agentguard-linux-arm64` | The Linux binary. |
| `agentguard-darwin-x64`, `agentguard-darwin-arm64` | The macOS binary. |
| `agentguard-win32-x64`, `agentguard-win32-arm64` | The Windows binary. |

`agentguard` lists the six platform packages as `optionalDependencies`, and
each platform package declares its `os` and `cpu`. npm, pnpm and Yarn install
only the one that matches the machine and skip the rest. That is the same
approach esbuild and other native tools use. No package has an install
script.

## What happens on each run

The launcher picks the binary in this order:

1. **`AGENTGUARD_BINARY`**, if set: an absolute path to a binary you chose.
   It is not checked.
2. **The platform package**, such as `agentguard-linux-x64`, found next to the
   launcher the way Node finds any dependency. Its `bin/agentguard[.exe]`
   must match the SHA-256 for that platform in `checksums.json`, or the
   launcher stops with an error and runs nothing. It does not fall back to a
   download, because a changed binary in `node_modules` should be noticed,
   not quietly replaced. If a package manager dropped the executable bit,
   the verified bytes are copied into the user cache and run from there.
3. **The user cache**, if it holds a binary for this version that matches.
4. **A download**, used only when npm did not install the platform package
   (`--omit=optional` in a project, a lockfile created on another operating
   system, or a package manager configured to skip optional dependencies).
   - The archive `agentguard_<version>_<os>_<arch>.tar.gz` (`.zip` on
     Windows) comes from
     `https://github.com/NamanSharma2112/AgentGuard/releases/download/v<version>/`,
     or from `AGENTGUARD_DOWNLOAD_BASE`.
   - Only `https://` and `file://` URLs are accepted. A redirect to anything
     but https is refused. Downloads are limited to 5 redirects, 64 MB and a
     60-second idle timeout.
   - The archive's SHA-256 must match. The launcher reads exactly one entry,
     `agentguard` or `agentguard.exe` at the archive's top level, into memory
     and writes nothing else. That binary's SHA-256 must match too.
   - The binary is written to a temporary file and renamed into the cache, so
     an interrupted download never leaves a half-written binary.

The binary is then started with `child_process.spawn` and an argument array,
never through a shell, so no argument is interpreted. Standard input, output
and error pass straight through, and the binary's exit status becomes the
launcher's. Ctrl-C reaches the binary, and the launcher waits for it to exit.
The launcher sets `AGENTGUARD_NPM_VERSION`; `agentguard doctor` reports it,
along with the path of the binary that ran.

If the launcher itself fails (unsupported platform, missing or modified
binary, download failure), it prints `agentguard: <reason>` and exits with
status 3, the status the scanner uses when a scan cannot complete.

## Where the checksums come from

`scripts/release` builds the binaries, the archives, the platform packages
and `checksums.json` in one run. The release workflow checks that a second
build is byte-identical. npm checks each package against the `integrity`
hash in the registry and lockfile when it installs it. The launcher then
checks the platform binary against `checksums.json` in the `agentguard`
package. So swapping the binary means changing two separately published
packages consistently, and the values the launcher trusts are fixed when the
release is published.

What this does not protect against: someone who controls the npm account or
the GitHub repository can publish a new version with new checksums. Pin a
version (`npm install -g agentguard@1.1.0`, or a lockfile) and review
upgrades if that matters to you.

## Environment variables

| Variable | Effect |
|----------|--------|
| `AGENTGUARD_BINARY` | Absolute path of a binary to run instead, for example one you built. It is **not** checked: you chose it. |
| `AGENTGUARD_CACHE_DIR` | Absolute path of the cache folder used by the download fallback. |
| `AGENTGUARD_DOWNLOAD_BASE` | Folder URL holding the release archives for the fallback: an internal `https://` mirror or a `file:///` folder. Still checked against `checksums.json`. |
| `HTTPS_PROXY`, `NO_PROXY` | Proxy for the fallback download (HTTP CONNECT; basic auth in the URL is supported). |
| `NODE_EXTRA_CA_CERTS` | Extra CA certificates, for TLS-inspecting proxies. |

Default cache folders: `%LOCALAPPDATA%\agentguard\Cache` (Windows),
`~/Library/Caches/agentguard` (macOS), `$XDG_CACHE_HOME/agentguard` or
`~/.cache/agentguard` (Linux and others).

## Offline and air-gapped machines

The simplest route is a private npm registry or mirror holding the seven
packages; `npm install -g agentguard` then needs nothing else.

Without one, copy the release archive for the machine's platform into a
folder, install with optional dependencies skipped, and point the launcher at
the folder:

```bash
AGENTGUARD_DOWNLOAD_BASE=file:///opt/agentguard-release/ agentguard --version
```

On Windows: `set AGENTGUARD_DOWNLOAD_BASE=file:///C:/agentguard-release/`.
After the first run the binary is cached and the variable is no longer needed.

## Development

```bash
cd npm && npm test                                     # unit tests (node:test, no dependencies)
make dist VERSION=0.0.0-dev                            # archives and staged packages in dist/
scripts/release/smoke.sh linux_amd64 0.0.0-dev dist    # end-to-end on this machine
```

`smoke.sh` is what the release workflow runs on every platform:

1. It checks and runs the raw binary.
2. It starts a private npm registry ([Verdaccio](https://verdaccio.org), with
   no upstream) and publishes the npm tarballs with
   `scripts/release/npm-publish.sh`. These are the same tarballs a release
   publishes: `scripts/release/npm-pack.sh` packs them once, on Linux, so the
   binaries keep their executable bit even when published from Windows.
3. It runs `npm install -g agentguard` with downloads disabled and uses the
   result. It also checks `npm install agentguard` plus `npx agentguard` in a
   project, that a modified binary is refused, and that `--omit=optional`
   falls back to a verified download.

The checkout's `npm/` folder has no `checksums.json` and placeholder
versions; only the packages staged in `dist/npm` and `dist/npm-platforms` are
complete.
