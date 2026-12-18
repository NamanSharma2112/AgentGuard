# Third-party software

AgentGuard's own code is licensed under the [Apache License 2.0](../LICENSE).

## Go modules compiled into AgentGuard

| Module | Version | License | Used for |
|--------|---------|---------|----------|
| [go.yaml.in/yaml/v3](https://github.com/yaml/go-yaml) | v3.0.6 | MIT and Apache-2.0 (see its LICENSE and NOTICE) | Parsing configuration files |

Everything else is the Go standard library (BSD-3-Clause).

## Actions used by the AgentGuard GitHub Action

These run in your workflow when you use the Action. They are pinned to full
commit IDs in `action.yml`.

| Action | Version | License | Used for |
|--------|---------|---------|----------|
| [actions/setup-go](https://github.com/actions/setup-go) | v7.1.0 | MIT | Installing Go to build AgentGuard |
| [github/codeql-action/upload-sarif](https://github.com/github/codeql-action) | v4.39.7 | MIT | Uploading SARIF when `upload-sarif` is `true` |

## Used only by this repository's CI

| Software | License | Used for |
|----------|---------|----------|
| [actions/checkout](https://github.com/actions/checkout) v7.0.1 | MIT | Checking out the repository |
| [jsonschema](https://pypi.org/project/jsonschema/) 4.26.0 (Python) | MIT | Validating SARIF output in CI |
| [SARIF 2.1.0 JSON schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/) | OASIS | Downloaded in CI to validate SARIF output; not redistributed |
