# Releasing

AgentGuard ships two things from the same repository and the same tags:

- the **command line** (`agentguard`), as source (`go install`), as release
  archives built by `scripts/release`, and as the `agentguard` npm package,
  which downloads those archives (see [npm.md](npm.md));
- the **GitHub Action** (`action.yml`), which workflows use as
  `NamanSharma2112/AgentGuard@<ref>`. The Action builds `agentguard-action`
  from the source at that ref, so there are no Action binaries to publish.

## Version numbers

Releases follow [semantic versioning](https://semver.org): `vMAJOR.MINOR.PATCH`.

- A **major** release may change inputs, outputs, defaults, exit statuses,
  the JSON report's `schema_version`, or rule IDs.
- A **minor** release adds inputs, outputs, rules or report fields.
- A **patch** release fixes bugs and false positives.

A new rule can make a passing workflow fail. Rules that would change results
for many repositories go into minor releases with a note in the release
description.

## Steps

1. Make sure CI, the Action self-test and the Release workflow's smoke tests
   pass on the commit to release. The Release workflow runs on every push
   that touches the scanner, `npm/` or `scripts/release/`.
2. Update `VERSION` in the `Makefile` (and the default in
   `scripts/build.ps1`) and add a `## <version>` section to `CHANGELOG.md`.
   The Release workflow refuses a tag that doesn't match both, and uses that
   section as the release notes.
3. Run the release script from a clone, on macOS, Linux or Git Bash on
   Windows. It needs `git`, `gh` (logged in with `gh auth login`) and `npm`:

   ```bash
   scripts/release/publish.sh 1.1.0
   ```

   It asks before each public step and can be re-run after a failure:

   1. Tags the commit and pushes the tag. The Release workflow then builds
      the archives, checks that a second build is byte-identical, packs the
      npm tarballs on Linux, smoke-tests every platform on a native runner,
      and creates a **draft** GitHub release with the changelog as notes.
   2. Publishes the GitHub release and moves the major tag (`v1`).
   3. Downloads the npm tarballs that the workflow tested and publishes
      them with your npm login: the six platform packages first, then
      `agentguard`. npm asks for 2FA as usual; no access token is needed.
   4. Installs the published package and runs `agentguard doctor`.

   To do it by hand instead, see what the script runs; the npm part is
   `scripts/release/npm-publish.sh <release-assets-dir>`.
4. To list the Action in GitHub Marketplace, publish the release from the
   GitHub web interface and tick **Publish this Action to the GitHub
   Marketplace**. The repository must be public, `action.yml` must be at its
   root, and the Action's `name` must be unique in the Marketplace.

To rebuild a release locally and compare it with the published files, check
out the tag and run
`SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) make dist VERSION=1.1.0`
with the same Go version; `dist/SHA256SUMS` should match the release's.

## Version shown by the Action

The Action passes `github.action_ref` (for example `v1` or `v1.0.0`) to the
build as the version, so reports and SARIF files name the ref the workflow
used. A ref that is not a simple tag or branch name is shown as `action`.
