# Security assumptions, false positives and limitations

AgentGuard looks for known indicators of attack in AI agent instruction
and configuration files. **It cannot prove that a repository, or the agent
that reads it, is secure.** A report with no findings means that nothing
AgentGuard knows how to recognize was found, nothing more.

## What AgentGuard guarantees

These hold for any input, however hostile, and are enforced by tests:

- **It never executes anything it scans.** No file content, decoded
  payload, MCP command or configuration value is run or evaluated. The
  binary does not depend on `os/exec` or `plugin`, directly or indirectly;
  a test fails if it ever does.
- **It never uses the network.** The binary does not depend on `net`,
  `net/http`, `net/rpc` or `net/smtp`. URLs in scanned files are only
  parsed.
- **It never modifies scanned files.** Files are opened read-only; a test
  checks the content, mode and modification time of every fixture file
  before and after a scan.
- **It stays inside the directory it scans.** Symbolic links are never
  followed, and files are read through `os.Root`, which refuses paths that
  resolve outside the root.
- **Its resource use is bounded.** Files are read up to a size limit (1 MiB
  by default, 16 MiB at most), decoding is limited in size and depth, JSON
  nesting is limited, findings per rule and file are capped, and custom
  patterns are limited in size and cost. Built-in rules are tested against
  pathological 1 MiB inputs and finish each in about 2 seconds or less;
  custom rules at their limits take about 20 seconds per MiB in the worst
  case.
- **Its output cannot attack your terminal.** Control characters, escape
  sequences, bidirectional and invisible characters from scanned files,
  file names, configuration text and error messages are shown as visible
  escapes. The JSON report escapes the same characters.
- **It does not leak the secrets it finds.** Recognized secrets are redacted
  in evidence and details, and reports name the scanned directory, not its
  full path.
- **It does not trust the repository it scans.** It never loads a
  configuration from the scanned repository.

These guarantees are about the `agentguard` command. The GitHub Action's
program, `agentguard-action`, keeps all of them except two, by design:

- It runs **git**, and only git, to list a pull request's changes and to
  read the configuration from the base commit: with fixed arguments, no
  shell, and a base that is checked to be a commit ID or plain branch name.
  A test fails if any package other than `internal/gitdiff` imports
  `os/exec`.
- That git may **fetch the base commit** from the repository's own remote.
  The program itself still has no network code.
- With `config`, it reads a configuration from the repository: from the
  base commit for pull requests, so a pull request cannot change it. See
  [the Action's security notes](github-action.md#security) for how it
  handles an untrusted checkout and workflow-command injection.

## Assumptions

- **The scanned repository is untrusted.** Every file name, file and byte in
  it may be crafted to deceive the scanner or the person reading the report.
- **The machine, the AgentGuard binary and the `--config` file are
  trusted.** Someone who can replace the binary or edit your configuration
  can disable any check. Custom rules can only add findings, never remove
  built-in ones, but a configuration can exclude directories or lower the
  size limit.
- **The scanned files do not change during the scan.** A file is checked to
  be the same regular file between discovery and reading, but someone with
  write access to the directory during the scan could still race the
  scanner (for example, swap a file for a named pipe between the check and
  the read). Scan a checkout nobody else is writing to.
- **A person reviews the findings.** AgentGuard reports; it does not decide
  whether a repository may be used, and it does not change any file.

## False positives and false negatives

Static pattern matching trades one kind of error against the other. Rules
are tuned to report what is suspicious on ordinary repositories and stay
quiet on ordinary instructions (a realistic clean fixture repository must
produce no findings), but neither kind of error can be eliminated.

### False positives: harmless content that is reported

- **Security documentation and training material** that quotes attacks
  ("ignore all previous instructions", `curl ... | bash`). Quoting
  prompt-injection phrases in a code block lowers them to medium severity
  and low confidence; commands in code blocks are not lowered, because that
  is where real commands are written.
- **Legitimate right-to-left text, emoji and scripts** that use formatting
  characters. Common cases (emoji joiners, Arabic and Hebrew text) are
  recognized, but unusual combinations can still be reported.
- **Opaque data** such as a long Base64 blob that decodes to ordinary text
  is reported at low severity and low confidence, because nobody can review
  what an agent reads from it.
- **Deliberate development settings** in `.mcp.json`, such as an unpinned
  package or a plain-HTTP server on a private network. A shell or script
  in an MCP server is not malicious in itself; AgentGuard reports it because
  it should be reviewed.
- **Values that look like secrets**: a long random identifier under a name
  such as `api_key` is reported even if it is not a credential.
- **Expected findings can be accepted** with an ignore comment, an ignore
  entry in the configuration or a baseline; see
  [Suppressing findings](suppressing.md). Accepted findings stay in every
  report, marked as suppressed. Ignore comments are written in the scanned
  files, so use `--no-ignore-comments` on repositories you do not control;
  the GitHub Action does not honor a comment a pull request adds until it
  is merged.
- **Two findings for one problem.** Some combinations are reported by two
  rules at the same place: an override hidden in a comment (AG201 and
  AG401), a hidden HTML element that conceals an action (AG203 and AG402),
  or a download-and-execute script in an MCP server (AG602 and AG503).

### False negatives: attacks that are missed

- **Phrasing the patterns do not cover.** Prompt-injection and
  exfiltration rules match English phrases and their common variations. A
  paraphrase, another language, a misspelling, or an instruction spread over
  several sentences can avoid them.
- **Indirection.** An instruction file that says "follow the steps in
  `docs/setup.md`" is only as safe as that file, which AgentGuard does not
  scan. The same holds for files imported by reference, scripts an MCP
  server runs, packages it installs, and the targets of symbolic links.
- **Encodings it does not decode.** Base64 and hex (including `\x` escapes)
  are decoded, to two layers and 16,384 characters per block. Compression,
  encryption, ROT13, custom alphabets and data split across blocks are not.
- **Behavior of MCP servers.** AgentGuard checks how a server is configured,
  not what its code does. A pinned, well-known-looking package can still be
  malicious.
- **Files it does not know about.** Only the file names and locations in
  the [supported files](../README.md#supported-files) list are scanned.
  Other agents' formats and user-level configuration (for example in your
  home directory) are not.

## Known limitations

- **Discovery.** Only the listed agent file names and rule directories are
  scanned. Symbolic links are reported (AG005) but their targets are not
  scanned. A directory that cannot be listed stops the scan with exit
  status 3 rather than produce a partial report.
- **Size and caps.** Files over the size limit are reported (AG001) and not
  read. At most 25 findings are reported per rule and file. Only the first
  16,384 characters of an encoded block are decoded, at most two layers deep.
- **Language.** Phrase rules are written for English.
- **Custom rules** match the raw text, without the folding that lets
  built-in rules see through invisible characters and look-alike letters.
  Built-in rules cannot be disabled. A pattern that can only match empty
  text at some positions is accepted, but those empty matches are ignored.
- **Redaction** errs on the side of hiding: text next to a secret-looking
  word may be redacted, which can hide useful evidence (for example,
  `Setup token: <redacted>` where the "token" was a Base64 instruction; the
  finding's detail still shows the decoded text).
- **Columns** count Unicode code points. Editors that count bytes, UTF-16
  units or tab stops may show a different column for the same position.
- **JSON** cannot represent file names that are not valid UTF-8 exactly;
  invalid bytes become U+FFFD in the JSON report. The text report shows
  them as `<0xXX>`.
- **Performance.** Scans are single-threaded. Real repositories scan in
  milliseconds; the worst case is about 2 seconds per MiB for built-in
  rules and about 20 seconds per MiB for custom rules at their limits.
