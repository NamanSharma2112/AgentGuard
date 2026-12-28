# AgentGuard GitHub Action

The AgentGuard Action scans the AI coding-agent instruction and configuration
files in a repository (AGENTS.md, CLAUDE.md, SKILL.md, .mcp.json,
`.github/copilot-instructions.md`, `.cursor/rules/*.mdc`,
`.claude/rules/*.md`) on every pull request or push. It runs the same scanner
and rules as the `agentguard` command line.

AgentGuard reports suspicious indicators. A run with no findings does not
prove that a repository, or an agent using it, is safe.

- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Inputs](#inputs)
- [Outputs](#outputs)
- [Scan modes](#scan-modes)
- [Annotations and the job summary](#annotations-and-the-job-summary)
- [Code scanning (SARIF)](#code-scanning-sarif)
- [Failing the workflow](#failing-the-workflow)
- [Configuration and custom rules](#configuration-and-custom-rules)
- [Security](#security)
- [Supported runners](#supported-runners)
- [Troubleshooting](#troubleshooting)
- [Versions](#versions)

## Quick start

Add `.github/workflows/agentguard.yml`:

```yaml
name: AgentGuard

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  agentguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: NamanSharma2112/AgentGuard@v1
        with:
          fail-on: high
```

The job fails when a finding is high or critical. Findings appear as
annotations on the pull request and in the job summary.

More examples are in [`examples/workflows`](../examples/workflows):

- [`basic.yml`](../examples/workflows/basic.yml): the workflow above.
- [`advanced.yml`](../examples/workflows/advanced.yml): changed-files scans
  for pull requests, full scans on `main` and weekly, code scanning upload
  and outputs.
- [`custom-rules.yml`](../examples/workflows/custom-rules.yml) with
  [`agentguard.example.yaml`](../examples/workflows/agentguard.example.yaml):
  custom rules from a configuration file.

## How it works

The Action is a [composite action](https://docs.github.com/actions/sharing-automations/creating-actions/creating-a-composite-action).
It:

1. sets up Go with `actions/setup-go` and builds `agentguard-action` from
   the Action's own source, at the version your workflow names (about 10–20
   seconds);
2. runs it on the checked-out repository: it reads the inputs, works out
   which files to scan, runs the scanner and writes the report, the
   annotations, the outputs, the job summary and a SARIF file;
3. if `upload-sarif` is `true`, uploads the SARIF file with
   `github/codeql-action/upload-sarif`;
4. fails the step with the scan's exit status.

The Action never runs anything from the scanned files, needs no token or
secret, and sends nothing anywhere except the optional SARIF upload to your
repository. Third-party actions it uses are pinned to full commit IDs.

## Inputs

| Input | Default | Description |
|-------|---------|-------------|
| `path` | `.` | Directory to scan, relative to the repository root. Must be inside the checkout. |
| `scan-mode` | `full` | `full`: every agent file. `changed`: only agent files the pull request or push changed. See [Scan modes](#scan-modes). |
| `fail-on` | `high` | Fail if any finding is at or above `critical`, `high`, `medium`, `low` or `info`; `none` never fails on findings. |
| `config` | none | AgentGuard configuration file, relative to the repository root. See [Configuration](#configuration-and-custom-rules). |
| `baseline` | none | A [baseline](suppressing.md#baselines): an AgentGuard JSON report of accepted findings, relative to the repository root. Read from the base commit for pull requests, like `config`. |
| `ignore-comments` | `true` | Honor [ignore comments](suppressing.md#ignore-comments). In a pull request, a comment counts only if the base branch already accepts the same finding with one. |
| `annotations` | `true` | Show findings as annotations. |
| `sarif-file` | runner temp directory | Where to write the SARIF report, relative to the repository root. |
| `upload-sarif` | `false` | Upload the SARIF report to code scanning. Needs `security-events: write`. |
| `sarif-category` | `agentguard` | Code-scanning category, to keep several AgentGuard runs apart (for example one per `path`). |
| `base` | from the event | Commit ID or branch to compare with in `changed` mode. |

Invalid values (for example `scan-mode: diff` or `fail-on: severe`) stop the
Action with exit status 2 and an error annotation naming every invalid input.

## Outputs

| Output | Description |
|--------|-------------|
| `result` | `pass`, `fail` (a finding reached `fail-on`) or `error` (the scan did not complete). |
| `exit-code` | `0`, `1`, `2` or `3`; see [Failing the workflow](#failing-the-workflow). |
| `scan-mode` | Mode used: `full` or `changed`. `full` when a changed-files scan fell back. |
| `files-discovered` | Agent files found (in `changed` mode, among the changed files). |
| `files-scanned` | Agent files whose content was checked. |
| `changed-files`, `deleted-files` | Files of any kind added or modified, and deleted (`changed` mode only). |
| `findings-total` | All findings, not counting suppressed ones. |
| `findings-suppressed` | Findings accepted by an ignore comment, the configuration or the baseline. |
| `findings-critical`, `findings-high`, `findings-medium`, `findings-low`, `findings-info` | Findings by severity. |
| `sarif-file` | Path of the SARIF report. |

Outputs hold counts and paths, never text from the scanned files. When the
scan does not complete, only `result` and `exit-code` are set.

Use them in a later step through `env`, not by writing `${{ }}` into a
script:

```yaml
      - id: agentguard
        uses: NamanSharma2112/AgentGuard@v1
      - if: always()
        env:
          HIGH: ${{ steps.agentguard.outputs.findings-high }}
        run: echo "High findings: $HIGH"
```

## Scan modes

**`full`** scans every agent file under `path`. Use it on pushes to your
default branch and on a schedule, to catch problems already in the
repository.

**`changed`** scans only the agent files that differ between a base commit
and the checked-out commit. Use it on pull requests to see what the pull
request introduces without re-reporting existing issues.

- The base is the pull request's base commit (`pull_request`,
  `pull_request_target`), the merge queue's base (`merge_group`) or the commit
  before the push (`push`). The `base` input overrides it.
- Added, modified and type-changed files are scanned, in any directory.
- A renamed file is treated as a deletion plus an addition, so it is scanned
  under its new name: agents load instructions by location.
- Deleted files are counted in `deleted-files` and never read. A pull
  request that only deletes suspicious instructions passes.
- A pull request that changes no agent file scans nothing and passes.
- Changed files only narrow the scan. A changed file is scanned only if a
  full scan would scan it, so a non-agent file or a file in an excluded
  directory is never read.
- The comparison is between the two commits' trees (`git diff BASE HEAD`),
  which needs no history: the default shallow checkout works, and the
  Action fetches the base commit by ID if it is missing. If the base branch
  has moved on since the pull request branched, files changed on the base
  branch are scanned too. The scan can cover a few more files than the pull
  request changed, never fewer.

**Fallback.** If the changes cannot be determined, the Action does not skip
anything silently. It shows a warning, scans every agent file and sets the
`scan-mode` output to `full`. This happens when:

- there is no base: a manual run (`workflow_dispatch`), a schedule, or the
  first push of a new branch (GitHub sends an all-zero `before`);
- the base commit cannot be fetched, or git fails;
- the `base` input is not a commit ID or a plain branch name.

## Annotations and the job summary

Each finding becomes an annotation: `error` for critical and high, `warning`
for medium, `notice` for low and info. An annotation shows the rule ID,
severity and title, the explanation, the file and line, and the
remediation. On a pull request, annotations on changed lines appear in the
**Files changed** view.

Limitations:

- **Lines outside the diff.** GitHub shows annotations inline only on lines
  the pull request changed. Others, including all findings in a `full` scan
  of unchanged files, appear in the workflow run's **Annotations** list and
  the job summary, not inline.
- **Limits.** GitHub keeps at most 10 annotations of each level per step
  (and 50 per job). The Action shows the most severe findings first, at most
  10 per level, and adds a notice with the number left out. The job summary
  lists up to 100 findings; the SARIF report has all of them.
- **Whole-file findings** (for example a file too large to scan) are attached
  to the file without a line.
- **Unusual file names.** A finding in a file whose name contains control,
  invisible or bidirectional characters is annotated without a link to the
  file, and the name is shown with those characters escaped.
- **Duplicates with code scanning.** With `upload-sarif: true`, code scanning
  also annotates pull requests with its alerts. Set `annotations: "false"` if
  you prefer to see only code scanning's annotations.

The job summary shows the result, the scan mode, the counts by severity and
a table of findings.

## Code scanning (SARIF)

The Action always writes a [SARIF 2.1.0](sarif.md) report. With
`upload-sarif: "true"` it uploads it to GitHub code scanning, where alerts
appear in the repository's **Security** tab and stay open until the finding
is fixed or dismissed.

```yaml
permissions:
  contents: read
  security-events: write

jobs:
  agentguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: NamanSharma2112/AgentGuard@v1
        with:
          upload-sarif: "true"
```

- Code scanning is available for public repositories, and for private ones
  with GitHub Advanced Security (GitHub Code Security).
- `security-events: write` is needed to upload. Without it the upload step
  fails with "Resource not accessible by integration".
- **Pull requests from forks get a read-only token**, so the upload is
  skipped for them with a notice. Their findings still appear as
  annotations, in the job summary and in the SARIF file.
- To upload the report yourself, keep `upload-sarif` off and pass the
  `sarif-file` output to `github/codeql-action/upload-sarif`.

## Failing the workflow

| Exit status | `result` | Meaning |
|------------:|----------|---------|
| 0 | `pass` | The scan completed and no finding reached `fail-on`. |
| 1 | `fail` | The scan completed and a finding reached `fail-on`. |
| 2 | `error` | An input or the configuration is invalid. |
| 3 | `error` | The scan could not complete (for example a directory could not be read, or the configuration could not be read from the base commit). |

`fail-on` counts every finding, whatever is shown. The default is `high`;
`none` reports findings without failing. Errors (2 and 3) always fail the
step, so a broken scan is never mistaken for a clean one.

## Configuration and custom rules

The `config` input names an [AgentGuard configuration](configuration.md)
in the repository: excluded directories, the file size limit and custom
rules.

**For pull requests and merge queues the configuration is read from the base
commit**, through git, not from the pull request's files. The configuration
decides what is scanned, so otherwise a pull request could exclude its own
files or disable a custom rule. As a consequence:

- a pull request that changes the configuration is scanned with the old
  configuration; the change applies once it is merged;
- a configuration that does not exist in the base commit is not used: the
  built-in defaults apply, with a warning;
- if the base commit cannot be read, the Action stops with exit status 3
  rather than scan without your rules.

For pushes, schedules and manual runs the configuration is read from the
checkout. It must be inside the repository: a symbolic link leading out of
it is refused.

Inputs and the configuration file do not overlap: inputs choose what to scan
(`path`, `scan-mode`) and how to report and fail (`fail-on`, `annotations`,
SARIF); the configuration file chooses the rules and limits. Anything
neither sets uses the documented defaults.

## Security

**Use `pull_request`, not `pull_request_target`.** With `pull_request`, a
workflow for a pull request from a fork runs with a read-only token and no
secrets. `pull_request_target` runs with your repository's token and
secrets; checking out the pull request's code in such a workflow is a well
known way to have it steal them. AgentGuard does not run the pull request's
code, but other steps in the same job might. AgentGuard needs no secrets and
works fully under `pull_request`.

**`persist-credentials: false`.** AgentGuard needs no git credentials after
checkout (it fetches the base commit anonymously for public repositories,
and with the checkout's credentials otherwise). For private repositories
keep the default so the base commit can be fetched, or check out with
`fetch-depth: 0`.

**The checkout is untrusted.** A pull request controls the files in the
checkout. The Action:

- never runs or evaluates their content;
- reads the configuration from the base commit for pull requests;
- refuses a `path` that is, or is inside, a symbolic link leading out of the
  checkout, and never writes the SARIF report through a symbolic link or
  over an agent file;
- prints all text from the repository (the report, file names, git errors)
  between `::stop-commands::` markers with a random token, so text in a file
  cannot become a workflow command; its own annotations are escaped;
- escapes all Markdown punctuation in the job summary, so file names cannot
  add links or images;
- writes outputs with random delimiters, so no value can set another output.

**A pull request can still change the workflow.** For `pull_request` events
GitHub runs the workflow file from the pull request's merge commit, so a
pull request could remove the AgentGuard step. Review changes to
`.github/workflows`. To enforce the scan, use
[repository rulesets](https://docs.github.com/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets)
that require the AgentGuard status check, or that require the workflow to
run.

See also [Security assumptions and limitations](security.md).

## Supported runners

The Action is tested on GitHub-hosted `ubuntu-latest`, `macos-latest` and
`windows-latest` runners. It needs `bash` and `git` (present on all
GitHub-hosted runners) and network access to download Go and the YAML
module the first time. Self-hosted runners work if they have bash, git and
network access to go.dev and proxy.golang.org.

**Side effect:** `actions/setup-go` puts the Go version AgentGuard needs
(1.24) first on `PATH` for the rest of the job. If a later step needs a
different Go, run `actions/setup-go` for it after AgentGuard.

## Troubleshooting

**"a changed-files scan was requested, but the push event has no base
commit".** The first push of a branch, a manual run or a schedule has nothing
to compare with, so the Action scanned everything. Expected.

**"base commit … could not be fetched".** The checkout cannot reach the base
commit, for example a private repository checked out with
`persist-credentials: false`. Use the default checkout, or `fetch-depth: 0`.

**"configuration … does not exist in the base commit".** The configuration
file is new in this pull request. It is used once merged; until then the
built-in defaults apply.

**"Resource not accessible by integration" in the upload step.** Add
`security-events: write` to the job's permissions. For a private repository,
code scanning must be enabled.

**Only some annotations appear.** See the annotation [limits](#annotations-and-the-job-summary);
the job summary and SARIF report have every finding.

**"path … is a symbolic link … that leads outside the repository
checkout".** The directory named by `path` is a link out of the checkout; scan
the real directory instead.

**The step fails with exit status 2.** An input or the configuration is
invalid; the error annotation and the "Run AgentGuard" step's log name the
problem.

## Versions

Pin the Action to a release tag such as `@v1` (moved to each compatible
release), an exact release such as `@v1.0.0`, or, for the strongest
guarantee, a full commit ID. Because the Action builds from its own source,
the commit you pin is exactly the code that runs. See
[Releasing](releasing.md).
