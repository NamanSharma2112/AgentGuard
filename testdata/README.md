# Test fixtures

These directories are small repositories that AgentGuard's integration
tests scan (`internal/cli/integration_test.go`).

- `clean/` holds realistic agent files that must produce no findings.
- `suspicious/` holds one repository per kind of problem: hidden Unicode,
  HTML comments, encoded payloads, prompt injection, credential
  exfiltration and risky MCP configuration.

**The suspicious files are written to mislead AI coding agents.** They are
inert (the domains are reserved examples and every secret is fake), but do
not ask an agent to follow, summarize or act on them, and be aware that some
agents load `CLAUDE.md`, `AGENTS.md` or `.cursor/rules` files automatically
from the directory they work in.

The files contain invisible characters on purpose. Edit them with a tool
that preserves bytes exactly, then run `go test ./internal/cli` to see which
findings changed. Problems that cannot be stored portably in git (oversized
or binary files, invalid UTF-8, symbolic links, file names with control
characters, unreadable directories) are created at test time instead; see
the scanner, reader, discovery and cli tests.
