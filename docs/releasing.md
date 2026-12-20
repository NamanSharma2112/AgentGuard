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
3. Tag the commit and push the tag:

   ```bash
   git tag -a v1.1.0 -m "AgentGuard v1.1.0"
   git push origin v1.1.0
   ```

   The Release workflow builds the archives, checks that a second build is
   byte-identical, smoke-tests every platform on a native runner (the binary
   and the npm package), then creates a **draft** GitHub release with the
   archives, `SHA256SUMS` and `checksums.json`. Its `release-assets` artifact
   also holds the staged npm packages in `npm/` and `npm-platforms/`.

4. Move the major tag so `@v1` users get the release:

   ```bash
   git tag -fa v1 -m "AgentGuard v1" "v1.1.0^{commit}"
   git push --force origin v1
   ```

5. Review the draft release and publish it. The npm package downloads from
   the published release, so publish the release **before** the npm package.
6. Publish the npm packages from the workflow's artifact, not from the
   checkout's `npm/` folder, which has no checksums. The script publishes the
   six platform packages first, then `agentguard`, which depends on them:

   ```bash
   gh run download <run-id> -n release-assets -D release-assets
   npm login
   scripts/release/npm-publish.sh release-assets --dry-run   # check first
   scripts/release/npm-publish.sh release-assets
   ```

   Then check it from a clean machine or container:
   `npm install -g agentguard@1.1.0 && agentguard doctor`. The `executable`
   line should point into `node_modules/agentguard-<os>-<cpu>/`.
7. To list the Action in GitHub Marketplace, publish the release from the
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
