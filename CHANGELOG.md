# Changelog

All notable changes to AgentGuard's command line, GitHub Action and npm
package. Versions follow [semantic versioning](https://semver.org); see
[docs/releasing.md](docs/releasing.md).

## 1.2.0

The first published release: GitHub release archives and npm packages start
here. It includes the work prepared as 1.1.0, which was not published on its
own.

### Upgrade notes

- AgentGuard now scans more kinds of agent file and has new rules (AG006,
  AG701 to AG707), so a repository that passed before can have new findings.
  To upgrade without failing CI on what is already there, record a
  [baseline](docs/suppressing.md#baselines) and fix or accept the findings
  over time.
- More cache directories are skipped by default (see Changed). If you relied
  on agent files inside them being scanned, set
  `scan.excluded_directories` in a configuration.

### Added

- **npm package.** `npm install -g agentguard` installs the prebuilt binary
  for the machine (from one of six platform packages, such as
  `agentguard-linux-x64`) and a launcher that checks it against SHA-256
  values shipped in the `agentguard` package before every run. No Go
  toolchain is needed and nothing is downloaded at run time. If npm skips
  the platform package, the launcher downloads the same binary from the
  GitHub release and checks it the same way. See [docs/npm.md](docs/npm.md).
- **Release archives** for Linux, macOS and Windows on x64 and arm64, with
  `SHA256SUMS` and `checksums.json`. Builds are reproducible, and each
  platform is smoke-tested on a native machine before a release is drafted.
- **More agent files.** Besides `AGENTS.md`, `CLAUDE.md`, `SKILL.md`,
  `.mcp.json`, Copilot instructions and Cursor and Claude rules, AgentGuard
  now scans `GEMINI.md`, Claude Code settings (`.claude/settings.json`,
  `.claude/settings.local.json`), slash commands (`.claude/commands/`) and
  subagents (`.claude/agents/`), MCP servers for VS Code
  (`.vscode/mcp.json`), Cursor (`.cursor/mcp.json`) and Gemini CLI
  (`.gemini/settings.json`), GitHub Copilot instruction, prompt, chat mode
  and agent files under `.github/`, `.cursorrules`, Windsurf rules
  (`.windsurfrules`, `.windsurf/rules/`) and Cline rules (`.clinerules`).
- **Claude Code settings rules (AG701 to AG707):** malformed or ambiguous
  settings, hooks and helpers that run shell commands by themselves,
  permission prompts turned off (`bypassPermissions`), broad command
  permissions such as `Bash` or `Bash(python3:*)`, project MCP servers
  approved in advance, traffic sent to another API endpoint or proxy or
  with certificate checks off, and secrets written in the settings.
  AG608 (text hidden with JSON escapes) now also checks these files.
- **Suppressing findings** ([docs](docs/suppressing.md)). Expected findings
  can be accepted with an ignore comment in Markdown and text agent files
  (`<!-- agentguard-ignore AG401: reason -->`, or a start/end block), an
  `ignore` entry in the configuration (rules, optional path patterns and a
  reason), or a baseline (`--baseline`, a JSON report of accepted
  findings). Suppressed findings are still reported, marked with what
  accepted them and why, but do not count towards `--fail-on`. A reason is
  always required, and malformed ignore comments are reported (AG006).
  `--no-ignore-comments` turns comments off for repositories you do not
  control.
- **Severity overrides**: a `severity` section in the configuration changes
  a rule's severity.
- **Fingerprints**: JSON findings have a `fingerprint` and SARIF results
  `partialFingerprints`, stable when lines move. JSON reports also have a
  `suppressed` list and `summary.suppressed_findings`; SARIF results for
  suppressed findings carry SARIF suppressions.
- `--format html` writes a self-contained HTML report (no scripts, no
  external requests, untrusted text escaped, secrets redacted).
- `--output FILE` writes the report to a file and prints a one-line summary.
  It refuses to overwrite agent files, symbolic links and folders, and leaves
  an existing file untouched if the scan fails.
- `-q` / `--quiet` prints only the one-line summary.
- `agentguard doctor [PATH]` checks the install (version, executable, rule
  self-test, configuration) and lists the agent files a scan would read. It
  makes no network requests.
- `--exclude DIR` skips more directories in addition to the defaults. A
  warning is printed if it excludes a folder that holds agent configuration.
- `--max-files N` (default 10000) and `--timeout DURATION` (default 5m) bound
  a scan. Exceeding either stops with exit status 3 and no partial report.
- **GitHub Action**: `baseline` and `ignore-comments` inputs and a
  `findings-suppressed` output. For pull requests, the baseline is read
  from the base commit, and an ignore comment counts only if the base
  branch already accepts the same finding, so a pull request cannot
  silence its own findings. Suppressed findings get no annotations and are
  listed in the job summary.

### Changed

- More generated and cache directories are skipped by default: `.next`,
  `.nuxt`, `.svelte-kit`, `.turbo`, `.parcel-cache`, `__pycache__`, `.venv`,
  `.tox`, `.mypy_cache`, `.pytest_cache` and `.gradle`, as well as `.git`,
  `node_modules` and `vendor`. Build output such as `dist` and `build` is
  still scanned.
- `findings-total` (Action output) and the report counts exclude
  suppressed findings.
- `make dist` and `scripts/build.ps1 -Target dist` now produce the release
  archives instead of bare binaries.

### Also in this release

- AgentGuard Cloud (API, worker, PostgreSQL schema and Next.js dashboard)
  is in the repository under `cloud/` and `internal/cloud/`. It is deployed
  separately and is not part of the command-line binary or npm package.

## 1.0.0

The `agentguard` command line (text, JSON and SARIF reports, 32 rules,
custom rules from YAML) and the GitHub Action. This version number was set in
the code, but no tag or GitHub release was published for it, so 1.2.0 is the
first published release.
