# agentguard (npm)

Installs the [AgentGuard](https://github.com/NamanSharma2112/AgentGuard) command-line scanner, which checks the files AI coding agents read as instructions or configuration: `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.mcp.json`, Copilot instructions and Cursor and Claude rules.

```bash
npm install -g agentguard
agentguard scan .
```

You don't need Go. The package is a small launcher: on first run it downloads the prebuilt AgentGuard binary for your system from the project's GitHub release. It checks the binary against SHA-256 values that ship inside this package, then keeps it in your user cache. Later runs use the cached copy and make no network requests. The scan itself runs locally and sends nothing anywhere.

Platforms: Linux, macOS and Windows on x64 and arm64.

Full documentation, exit codes, offline installs and troubleshooting: https://github.com/NamanSharma2112/AgentGuard#install-with-npm

AgentGuard finds known risky patterns. A clean scan does not prove a repository is safe.

Licence: Apache-2.0
