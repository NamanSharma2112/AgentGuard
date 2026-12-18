# Releasing

AgentGuard ships two things from the same repository and the same tags:

- the **command line** (`agentguard`), as source (`go install`) and as
  binaries built with `make dist` or `scripts/build.ps1 dist`;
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

1. Make sure CI and the Action self-test pass on the commit to release.
2. Update `VERSION` in the `Makefile` to the new version.
3. Tag the commit and push the tag:

   ```bash
   git tag -a v1.0.0 -m "AgentGuard v1.0.0"
   git push origin v1.0.0
   ```

4. Move the major tag so `@v1` users get the release:

   ```bash
   git tag -fa v1 -m "AgentGuard v1" "v1.0.0^{commit}"
   git push --force origin v1
   ```

5. Build the command-line binaries with `make dist VERSION=1.0.0` and attach
   them and `SHA256SUMS` to a GitHub release for the tag.
6. To list the Action in GitHub Marketplace, publish the release from the
   GitHub web interface and tick **Publish this Action to the GitHub
   Marketplace**. The repository must be public, `action.yml` must be at its
   root, and the Action's `name` must be unique in the Marketplace.

## Version shown by the Action

The Action passes `github.action_ref` (for example `v1` or `v1.0.0`) to the
build as the version, so reports and SARIF files name the ref the workflow
used. A ref that is not a simple tag or branch name is shown as `action`.
