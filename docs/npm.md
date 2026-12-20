# The npm package

`npm install -g agentguard` installs a small Node.js launcher, not a second
scanner. Every scan is done by the same Go binary that the GitHub releases
ship; the launcher's only jobs are to get the right binary onto the machine,
check it, and run it.

## What happens on each run

1. **Pick the target.** `process.platform` and `process.arch` map to one of
   `linux_amd64`, `linux_arm64`, `darwin_amd64`, `darwin_arm64`,
   `windows_amd64` or `windows_arm64`. Anything else stops with an error that
   explains how to build from source.
2. **Use the cache if it checks out.** The binary lives at
   `<cache>/<version>/<os>_<arch>/agentguard[.exe]`. If it exists and its
   SHA-256 matches `checksums.json`, it is run. A cached file that has been
   changed is treated as missing.
3. **Otherwise download.** The archive
   `agentguard_<version>_<os>_<arch>.tar.gz` (`.zip` on Windows) is fetched
   from `https://github.com/NamanSharma2112/AgentGuard/releases/download/v<version>/`,
   or from `AGENTGUARD_DOWNLOAD_BASE`.
   - Only `https://` and `file://` are accepted. A redirect to anything but
     https is refused. At most 5 redirects, 64 MB and a 60 s idle timeout.
   - The archive's SHA-256 must match. The launcher then reads exactly one
     entry from the archive, `agentguard` or `agentguard.exe` at its top
     level, in memory; nothing else in the archive is written to disk. That
     binary's SHA-256 must match as well.
   - The binary is written to a temporary file next to its final path and
     renamed into place, so an interrupted download or two first runs at once
     never leave a half-written binary.
4. **Run it.** The binary is started with `child_process.spawn` and an
   argument array, never through a shell, so no argument is interpreted.
   Standard input, output and error are passed through, and the binary's exit
   status becomes the launcher's. Ctrl-C reaches the binary, and the launcher
   waits for it to exit. The launcher sets `AGENTGUARD_NPM_VERSION`, which
   `agentguard doctor` reports.

If the launcher itself fails (unsupported platform, download or verification
failure), it prints `agentguard: <reason>` and exits with status 3, the same
status the scanner uses when a scan cannot complete.

## Where the checksums come from

`checksums.json` is written by `scripts/release` while it builds the release
archives, and is copied into the npm package at the same time. Checksums and
binaries therefore come from the same build, and the release workflow checks
that rebuilding gives identical files. When the package is installed, npm
checks the package against the `integrity` hash in the registry and lockfile.
The values the launcher trusts are fixed at publish time and cannot be
changed by whoever serves the download.

What this does not protect against: a compromised npm account or GitHub
repository could publish a new package version with new checksums. Pin a
version (`npm install -g agentguard@1.1.0`) and review upgrades if that
matters to you.

## Why no install script

Many setups block lifecycle scripts: `npm install --ignore-scripts`, pnpm 10
by default, and locked-down CI. Downloading on first run works everywhere.
It also means `npm install` itself makes no request beyond the registry.

An alternative is one npm package per platform, pulled in through
`optionalDependencies` (the approach esbuild uses). That avoids the GitHub
download entirely but means publishing seven packages per release. The
single-package design can move to that later without changing the command
users run.

## Environment variables

| Variable | Effect |
|----------|--------|
| `AGENTGUARD_CACHE_DIR` | Absolute path of the cache folder. |
| `AGENTGUARD_DOWNLOAD_BASE` | Folder URL holding the release archives: an internal `https://` mirror or a `file:///` folder. Downloads are still checked against `checksums.json`. |
| `AGENTGUARD_BINARY` | Absolute path of a binary to run instead (for example one you built). It is **not** checked: you chose it. |
| `HTTPS_PROXY`, `NO_PROXY` | Proxy for the download (HTTP CONNECT; basic auth in the URL is supported). |
| `NODE_EXTRA_CA_CERTS` | Extra CA certificates, for TLS-inspecting proxies. |

Default cache folders: `%LOCALAPPDATA%\agentguard\Cache` (Windows),
`~/Library/Caches/agentguard` (macOS), `$XDG_CACHE_HOME/agentguard` or
`~/.cache/agentguard` (Linux and others).

## Offline and air-gapped machines

Copy the archive for the machine's platform into
a folder, then:

```bash
AGENTGUARD_DOWNLOAD_BASE=file:///opt/agentguard-release/ agentguard --version
```

On Windows: `set AGENTGUARD_DOWNLOAD_BASE=file:///C:/agentguard-release/`.
After the first run the binary is cached and the variable is no longer needed.

## Development

```bash
cd npm && npm test                       # unit tests (node:test, no dependencies)
make dist VERSION=0.0.0-dev              # archives + staged package in dist/
scripts/release/smoke.sh linux_amd64 0.0.0-dev dist   # end-to-end on this machine
```

`smoke.sh` installs the staged package into a temporary npm prefix and runs it
against the archives in `dist/` through a `file://` URL, so it exercises the
same download, verification and cache code a user's first run does. The
checkout's `npm/` folder has no `checksums.json` and refuses to download;
only the staged package in `dist/npm` is complete.
