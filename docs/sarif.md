# SARIF reports

`agentguard scan --format sarif` writes a [SARIF 2.1.0][spec] log to
standard output and nothing else. SARIF is the format GitHub code scanning
and most other code-scanning tools import.

```bash
agentguard scan . --format sarif > agentguard.sarif
```

The exit status works the same in every format: see
[Exit status](../README.md#exit-status). `--severity` applies too: findings
below it are left out of the log.

## How findings map to SARIF

The log has one run. Its tool is `AgentGuard`, with the AgentGuard version.

**Rules.** `runs[0].tool.driver.rules` lists every rule the scan applied:
the file checks (AG001–AG006), the built-in rules and any custom rules from
`--config`, sorted by ID. Rules with no findings are listed too, so a tool
can tell "the rule ran and found nothing" from "the rule did not run".

| SARIF rule field | AgentGuard value |
|------------------|------------------|
| `id` | Rule ID, for example `AG101` |
| `shortDescription.text` | Rule title |
| `fullDescription.text` | What the rule detects and why it matters |
| `help.text` | Remediation |
| `defaultConfiguration.level` | From the severity; see below |
| `properties.security-severity` | From the severity; see below |
| `properties.precision` | Confidence: `high`, `medium` or `low` |
| `properties.tags` | `security` and the rule's category, for example `unicode` |

**Severity.** SARIF has three result levels. GitHub code scanning also reads
a `security-severity` score and labels alerts Critical (9.0 and above), High
(7.0–8.9), Medium (4.0–6.9) or Low (0.1–3.9).

| AgentGuard severity | SARIF `level` | `security-severity` | GitHub label |
|---------------------|---------------|---------------------|--------------|
| critical | `error` | 9.5 | Critical |
| high | `error` | 8.0 | High |
| medium | `warning` | 5.5 | Medium |
| low | `note` | 2.0 | Low |
| info | `note` | none | Note |

**Results.** Each finding is one result, in the same order as the JSON
report:

| SARIF result field | AgentGuard value |
|--------------------|------------------|
| `ruleId`, `ruleIndex` | The rule, and its position in the rule list |
| `level` | From the finding's severity, which can differ from the rule's default |
| `message.text` | Title, then what this match is (`Title: detail`) |
| `locations[0]…artifactLocation.uri` | File path relative to the repository root, percent-encoded |
| `locations[0]…artifactLocation.uriBaseId` | `%SRCROOT%` |
| `locations[0]…region.startLine`, `startColumn` | Line and column; left out for findings about a whole file |
| `properties["agentguard/severity"]`, `["agentguard/confidence"]` | The finding's own severity and confidence |
| `partialFingerprints["agentguard/v1"]` | The finding's [fingerprint](json-report.md), so tools can follow it when lines move |
| `suppressions` | For [suppressed findings](suppressing.md) only: `kind` `inSource` (an ignore comment) or `external` (the configuration or a baseline), `status` `accepted`, and the reason as `justification` |

Columns count Unicode code points, as in the other formats, and the run says
so with `"columnKind": "unicodeCodePoints"`.

## What is not included

- **Evidence.** The terminal and JSON reports show a short excerpt of the
  matched text; SARIF does not. Code-scanning tools show the source line
  themselves, and the excerpt can quote text you would rather not copy into
  another system.
- **Timestamps, host names and absolute paths.** The same scan always gives
  byte-identical output, and a log can be shared without revealing where the
  scan ran.

## Safety of the output

File names come from the scanned repository and may be crafted. In URIs,
characters with a meaning (`%`, `#`, `?`, spaces, `:` in the first segment,
newlines and non-ASCII) are percent-encoded, so a file name cannot point a
result at a different file. As in the JSON report, control, bidirectional
and invisible characters in any string are written as `\u` escapes, so
printing the raw log is safe; JSON parsers decode them to the original text.

## Validation

The output has been validated against the official SARIF 2.1.0 JSON schema
([sarif-schema-2.1.0.json][schema]) for every fixture in `testdata`, the
sample repository and a repository with hostile file names. That check is
not yet part of the automated tests, which do not download the schema. The
Go tests
check the structure, the rule and severity mapping, URI escaping and that
SARIF and JSON reports list the same findings at the same places.

[spec]: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
[schema]: https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json
