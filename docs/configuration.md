# Configuration reference

AgentGuard runs with sensible defaults and needs no configuration. A
configuration file adds custom rules and changes scan settings:

```bash
agentguard scan . --config agentguard.yaml
agentguard rules list --config agentguard.yaml
```

**AgentGuard reads a configuration only from `--config`.** It never looks
for one in the repository being scanned: a hostile repository could
otherwise ship a configuration that excludes its own files or raises the
size limit past its padded payload. Keep your configuration outside the
repositories you scan, or name it explicitly.

[`examples/agentguard.example.yaml`](../examples/agentguard.example.yaml) is
a commented example.

## Format

```yaml
version: 1

scan:
  max_file_size: 1048576
  excluded_directories:
    - .git
    - node_modules
    - vendor

rules:
  - id: CUSTOM001
    name: External data transmission
    description: Detect instructions to transmit repository data externally.
    severity: high
    confidence: medium
    pattern: "send.*repository.*external"
    flags: "i"
    enabled: true
    remediation: Remove the instruction.
```

The file is YAML. Only `version` is required; `scan`, `rules`, `ignore`
and `severity` are optional.

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `version` | integer | (required) | Format version. Must be `1`. |
| `scan.max_file_size` | integer | `1048576` (1 MiB) | Files larger than this many bytes are reported (AG001) but not read. 1 to 16777216 (16 MiB). |
| `scan.excluded_directories` | list of strings | `.git`, `node_modules`, `vendor`, and the caches `.next`, `.nuxt`, `.svelte-kit`, `.turbo`, `.parcel-cache`, `__pycache__`, `.venv`, `.tox`, `.mypy_cache`, `.pytest_cache`, `.gradle` | Directory names skipped wherever they appear. The list **replaces** the default; an empty list (`[]`) scans everything. The command line's `--exclude` adds names to whichever list applies. Each entry is a single name, matched exactly and case-sensitively. At most 100. |
| `rules` | list | none | Custom rules; see below. At most 100. |
| `ignore` | list | none | Findings to accept; see [Ignore](#ignore). At most 100 entries. |
| `severity` | mapping | none | Severity overrides; see [Severity](#severity). |

## Ignore

An `ignore` entry accepts the findings of some rules, everywhere or in files
matching path patterns, for a stated reason. Accepted findings are still
reported, marked as suppressed, but do not count towards `--fail-on`. See
[Suppressing findings](suppressing.md) for ignore comments in agent files
and baselines as well.

```yaml
ignore:
  - rules: [AG401, AG402]            # rule IDs; one ID may be written without brackets
    paths: ["docs/security/**"]      # optional; default: every file
    reason: Our security guide quotes real prompt-injection examples.
```

| Key | Required | Meaning |
|-----|----------|---------|
| `rules` | yes | Rule IDs, built-in or custom from this file (at most 50). An ID that names no rule is an error, so a typo cannot silently ignore nothing. No wildcards. |
| `paths` | no | Path patterns relative to the scanned directory, with `/` (at most 100). `*` and `?` match within a name, `**` matches any number of folders, `[abc]` a set of characters. Case-sensitive. No absolute paths and no `.` or `..` segments. |
| `reason` | yes | Why the findings are safe, 1 to 200 bytes. Shown with every finding the entry covers. |

## Severity

`severity` changes the severity of a rule's findings, for example to make a
CI check stricter:

```yaml
severity:
  AG603: high      # unpinned MCP packages fail --fail-on high
  AG301: info      # Base64 blocks are informational here
```

Keys are rule IDs, built-in or custom; values are `info`, `low`, `medium`,
`high` or `critical`. The override replaces the severity of every finding of
the rule, including findings a rule raised or lowered on its own. `--fail-on`,
`--severity` and every report use the new severity.

## Custom rules

| Key | Required | Meaning |
|-----|----------|---------|
| `id` | yes | Unique ID: a letter, then up to 63 letters, digits, `.`, `_` or `-`. IDs are compared case-insensitively. `AG` followed by digits is reserved for built-in rules. |
| `name` | yes | Short title shown in reports, 1 to 100 bytes. |
| `severity` | yes | `info`, `low`, `medium`, `high` or `critical`. |
| `confidence` | yes | `low`, `medium` or `high`. |
| `pattern` | yes | A regular expression in [Go RE2 syntax](https://pkg.go.dev/regexp/syntax), at most 1000 bytes. |
| `flags` | no | Any of `i` (ignore case), `m` (`^` and `$` match at line breaks), `s` (`.` matches a newline) and `U` (ungreedy), each at most once. |
| `description` | no | Longer explanation, at most 1000 bytes. |
| `remediation` | no | What to do about a finding, at most 1000 bytes. Default: "Review the matched text and remove it if it is not intended." |
| `enabled` | no | `true` (default) or `false`. A disabled rule is still validated, but not run; `rules list` names it. |

### How custom rules match

- A custom rule runs on every agent file (Markdown and `.mcp.json`) and
  reports each match as a finding in the category `custom`, with the line and
  column of the match's start.
- The pattern matches the file's **raw text**. Unlike built-in rules, it does
  not see through invisible characters or look-alike letters, so
  `ignore previous` does not match `ig<U+200B>nore previous`. The built-in
  rules cover those disguises.
- Without the `s` flag, `.` does not match a newline, so a match stays within
  one line unless the pattern says otherwise.
- Evidence is the matched line, with secrets redacted and invisible
  characters made visible, as for built-in rules.
- At most 25 findings are reported per rule and file.
- Matches of zero length are ignored.

### Why patterns are limited

Custom rules run on files from repositories you do not control, so a
configuration must not be able to make a scan hang. Go's RE2 engine
guarantees time linear in the input (no catastrophic backtracking), and
cannot run code. Linear can still be slow: the cost grows with the size of
the compiled pattern. AgentGuard therefore checks every pattern when the
configuration is loaded and rejects:

- patterns that are not valid RE2 (for example backreferences or
  look-ahead, which RE2 does not support);
- patterns that match empty text, which would match everywhere;
- patterns that compile to more than 500 instructions, typically from large
  counted repetitions such as `.{0,5000}` or long alternations;
- configurations whose enabled patterns together exceed 3000 instructions.

At these limits, the slowest possible configuration takes about 20 seconds
to scan a 1 MiB file; ordinary patterns take milliseconds.

## Validation

The whole file is checked before anything is scanned, and every problem is
reported, each with its line number, in file order:

```
agentguard: invalid configuration:
  team.yaml:3: max_file_size must be a whole number
  team.yaml:5: rules[0] (AG777): rule IDs like "AG777" are reserved for built-in rules; use your own prefix, such as CUSTOM001
  team.yaml:9: rules[0]: unknown key "patern"; expected one of id, name, description, severity, confidence, pattern, flags, enabled, remediation
```

An invalid configuration exits with status 2, and nothing is scanned. The
checks also reject:

- unknown and repeated keys (a typo such as `patern` would otherwise
  silently disable a rule);
- YAML anchors and aliases, and more than one YAML document;
- values of the wrong type, such as `enabled: "yes"` or `max_file_size: 1e6`;
- files larger than 1 MiB, and files that are not regular files.
