# Architecture

AgentGuard is a single Go binary with one third-party dependency
(`go.yaml.in/yaml/v3`, for the configuration file). It runs a scan in one
pass, in one goroutine, from discovery to report:

```
                 cli.Run (flags, exit status)
                    |            \
            config.Load        reporter.Terminal / reporter.JSON
                    |                  ^
                    v                  | Report
               scanner.Scan -----------+
              /      |      \
   discovery.Discover  reader.Read   rules.Run (per file)
   (which files)       (safe bytes)  (findings)
                                         |
                                  findings.Normalize
```

## Packages

| Package | Responsibility |
|---------|----------------|
| `cmd/agentguard` | `main`: calls `cli.Run` and exits with its status. Its test checks that the binary cannot execute programs or use the network. |
| `internal/cli` | Commands, flags, validation of arguments and exit statuses. `Run(args, stdout, stderr) int` is the whole program, testable in-process. Also holds the integration tests and the rule-catalog generator. |
| `internal/config` | Parses and validates the YAML configuration; compiles custom rules and limits their cost. |
| `internal/scanner` | Orchestrates a scan: discovery, reading, rules, ignore comments, and the file checks AG001 to AG006. `Scan(root, Options) (*Result, error)`. |
| `internal/suppress` | Ignore comments, configuration ignore entries, severity overrides and baselines. Suppressed findings stay in the result, marked. |
| `internal/discovery` | Walks the directory tree and returns the agent files and the symbolic links that look like them. |
| `internal/reader` | Reads a file safely: inside the root, regular files only, size-limited, and detects binary and invalid UTF-8 content. |
| `internal/rules` | The rule engine and the 34 content rules. |
| `internal/findings` | The `Finding` type, severity and confidence, canonical ordering, line and column computation, and the sanitizer. |
| `internal/reporter` | Formats a `Report` as text or JSON. Knows nothing about scanning. |

The packages are `internal`, so they are not a public Go API yet; see
[Stage 2](#reuse-in-stage-2).

## The flow of a scan

1. **Discovery** (`discovery.Discover`) walks the tree with
   `filepath.WalkDir`, which does not follow symbolic links. It skips
   excluded directory names, keeps regular files whose names or locations
   make them agent files, and reports symbolic links that would be agent
   files. Results are sorted, so every later step is deterministic.
2. **Reading** (`reader`) opens files through `os.Root`, which refuses paths
   that escape the scanned directory, even through a link swapped in after
   discovery. It checks that the file is still the regular file discovery
   saw, reads at most the size limit plus one byte, and flags binary and
   invalid UTF-8 content. A file that cannot be read becomes a finding, not
   an error: one bad file must not hide the others.
3. **Rules** (`rules.Run`) apply each rule whose target matches the file.
   A rule is a struct of metadata plus a `Check func(Document) []Match`; the
   engine turns matches into findings: it computes lines and columns, caps
   matches per rule, builds evidence excerpts, redacts secrets and
   sanitizes text.
4. **Normalization** (`findings.Normalize`) sorts findings into canonical
   order and removes duplicates.
5. **Reporting**: the CLI filters by `--severity` into a `reporter.Report`,
   writes it, and then applies `--fail-on` to every finding, shown or not.

A scan returns an error only when it cannot run at all (the root is missing,
a directory cannot be listed). Problems with single files are findings.

## Inside the rule engine

- **Folded text.** Phrase rules match a "folded" copy of the file in which
  invisible characters are removed and look-alike and full-width letters
  are mapped to ASCII, with an offset map back to the original. A phrase
  that only matches after folding was disguised, and is reported with high
  confidence.
- **Context.** Matches in a negated clause ("never send ...") are dropped;
  prompt-injection matches (AG401 to AG403) in fenced code or quotation
  marks are lowered to medium severity and low confidence. Some phrases require supporting text earlier in the
  same sentence (a bounded look-behind, which RE2 does not offer).
- **Decoding.** Base64 and hex blocks are decoded in memory, up to 16,384
  characters and two layers, and the result is checked for instructions
  only if it is readable text.
- **MCP.** `.mcp.json` is parsed with a small position-keeping parser built
  on `encoding/json`'s tokenizer, so findings point at the exact key or
  value. Unlike `encoding/json` decoding into a map, it keeps duplicate
  keys, which are reported because different tools resolve them
  differently. Nesting is limited to 64 levels.
- **Redaction.** Every excerpt and detail goes through secret redaction
  before it leaves the engine, including text from custom rules.

## Design decisions

**Standard library first.** Flags use the `flag` package with a small loop
that allows flags after the path; a CLI framework would add dependencies
for little gain. YAML is the one exception: hand-parsing YAML is error-prone,
and `go.yaml.in/yaml/v3` (the maintained continuation of `gopkg.in/yaml.v3`)
has no dependencies of its own. The configuration is decoded into YAML's
node tree and walked by hand, because typed decoding cannot report unknown
and duplicate keys with line numbers.

**Regular expressions, bounded.** Go's RE2 engine runs in linear time and
cannot execute code, which makes it acceptable for attacker-supplied input
and for user-supplied patterns. Linear is not the same as fast, so built-in
rules are tested against pathological 1 MiB inputs with a time budget, and
custom patterns are limited by their compiled size.

**No concurrency.** A scan reads a handful of small files; it finishes in
milliseconds on real repositories. Goroutines would add nondeterminism to
reason about without a measurable benefit. Scanning files in parallel is an
easy change inside `scanner.Scan` if it is ever needed.

**Interfaces only where they pay.** Rules are values with a `Check`
function, not an interface hierarchy. The reporters share a function
signature. There is no plugin system.

**Fail closed.** If a directory cannot be listed, the scan fails (exit
status 3) rather than reporting a partial result as clean.

**Untrusted everywhere.** File contents, file names, configuration text and
error messages are all sanitized before printing, and the JSON report
escapes the same characters. The repository name in reports is the
directory's base name, not its path.

**Structural guarantees.** A test fails if the binary depends, directly or
indirectly, on `os/exec`, `net`, `net/http`, `net/rpc`, `net/smtp` or
`plugin`. This turned up an accidental dependency on `net` (used only to
parse IP addresses), now replaced with `net/netip`.

## Reuse in Stage 2

A GitHub Action, or any other front end, needs the scan without the CLI:
`scanner.Scan(root, scanner.Options{...})` returns a `Result` with the files
and findings, independent of output format, and `config.Load` builds the
options from a configuration file. A new front end adds a package next to
`internal/cli`, or moves `scanner`, `config`, `findings` and `rules` out of
`internal` once their API is stable, and adds reporters for its own formats
(for example pull-request annotations) alongside the existing ones.

## The GitHub Action (Stage 2)

The Action is a second front end, `cmd/agentguard-action`, beside the
command line. It drives the same scanner, rules and reporters:

```
workflow inputs + event payload
        │
internal/action ── reads inputs and the event, chooses the files
        │       └─ internal/gitdiff: runs git to list changed files
        ▼
scanner.Scan(root, Options{Only: changed files})
        ▼
reporter.Terminal / reporter.SARIF
```

- **Changed files narrow the scan, never widen it.** `scanner.Options.Only`
  keeps only files discovery found anyway, so a path from git that is not an
  agent file, is deleted, or lies in an excluded directory is never read.
- **Changes are a tree comparison.** `gitdiff.Detect` runs
  `git diff --name-status -z --no-renames BASE HEAD`. It needs only the two
  commits, not their history, so it works in a shallow CI checkout (the base
  commit is fetched by ID if missing). A rename is a deletion plus an
  addition, so the new path is always scanned. If the base branch has moved
  on, files it changed are listed too: the scan may cover a little more than
  the pull request, never less.
- **Failure means a full scan.** If the changes cannot be determined (no
  base, as on a newly pushed branch; a base that cannot be fetched; a git
  error), the Action warns and scans every agent file.
- **Only git is run.** `internal/gitdiff` is the only package that may import
  `os/exec`, with fixed arguments and no shell, and a test enforces this. The
  `agentguard` command still cannot run programs at all.
- **The checkout is untrusted.** A pull request controls its files, so the
  Action refuses a scan root that is, or is inside, a symbolic link leading
  out of the checkout, and never writes the SARIF report through a link or
  over an agent file. By default the report goes to the runner's temporary
  directory, outside the checkout.

`reporter.SARIF` writes SARIF 2.1.0 from the same `Report` as the other
formats. It needs the list of rules the scan applied, which the caller puts
in `Report.Rules` as `reporter.RuleInfo` values, so the reporter still does
not depend on the rules package.
