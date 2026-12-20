# agentguard (npm)

Installs the [AgentGuard](https://github.com/NamanSharma2112/AgentGuard) command-line scanner, which checks the files AI coding agents read as instructions or configuration: `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.mcp.json`, Copilot instructions and Cursor and Claude rules.

```bash
npm install -g agentguard
agentguard scan .
```

You don't need Go. npm installs the prebuilt AgentGuard binary for your system with this package (from one of the `agentguard-<os>-<cpu>` packages), and the launcher checks it against SHA-256 values shipped inside this package before every run. Nothing is downloaded when you run it, and the scan runs locally and sends nothing anywhere.

Platforms: Linux, macOS and Windows on x64 and arm64.

Full documentation, exit codes, offline installs and troubleshooting: https://github.com/NamanSharma2112/AgentGuard#install-with-npm

AgentGuard finds known risky patterns. A clean scan does not prove a repository is safe.

Licence: Apache-2.0
