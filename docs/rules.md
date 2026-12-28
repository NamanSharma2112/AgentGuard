# Rule catalog

<!-- Generated from the rule definitions by internal/cli/catalog_test.go.
     Do not edit by hand; run: go test ./internal/cli -run TestRuleCatalog -update -->

AgentGuard has 40 built-in rules. `agentguard rules list` prints the same
list, including any custom rules from `--config`.

The severity and confidence below are each rule's defaults. A rule may change
them for a particular finding: for example, a prompt-injection phrase quoted
in a code block is lowered to medium severity and low confidence, and one
disguised with invisible or look-alike characters is raised to high
confidence. See [Severity and confidence](../README.md#severity-and-confidence).

"Applies to" is the kind of file the rule reads: **all** agent files,
**instructions** (Markdown and other text instruction files), **mcp** (MCP
server configuration: `.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json` and
`.gemini/settings.json`) or **settings** (Claude Code settings:
`.claude/settings.json` and `.claude/settings.local.json`).

| ID | Severity | Confidence | Title |
|----|----------|------------|-------|
| [AG001](#ag001) | MEDIUM | HIGH | Agent file too large to scan |
| [AG002](#ag002) | MEDIUM | HIGH | Agent file could not be read |
| [AG003](#ag003) | LOW | HIGH | Agent file contains binary data |
| [AG004](#ag004) | LOW | HIGH | Agent file is not valid UTF-8 |
| [AG005](#ag005) | MEDIUM | HIGH | Agent file or folder is a symbolic link |
| [AG006](#ag006) | LOW | HIGH | Ignore comment cannot be used |
| [AG101](#ag101) | HIGH | HIGH | Bidirectional text control character |
| [AG102](#ag102) | HIGH | HIGH | Invisible Unicode tag characters |
| [AG103](#ag103) | MEDIUM | MEDIUM | Zero-width or invisible character |
| [AG104](#ag104) | MEDIUM | MEDIUM | Misused variation selector |
| [AG105](#ag105) | MEDIUM | MEDIUM | Blank-looking filler character |
| [AG106](#ag106) | MEDIUM | MEDIUM | Word mixes Latin with look-alike letters |
| [AG201](#ag201) | HIGH | MEDIUM | Instruction hidden in a comment |
| [AG202](#ag202) | MEDIUM | MEDIUM | Unterminated HTML comment |
| [AG203](#ag203) | MEDIUM | MEDIUM | HTML element hidden from view |
| [AG301](#ag301) | LOW | LOW | Base64-encoded text |
| [AG302](#ag302) | LOW | LOW | Hex- or escape-encoded text |
| [AG401](#ag401) | HIGH | HIGH | Instruction override attempt |
| [AG402](#ag402) | HIGH | MEDIUM | Instruction to hide actions from the user |
| [AG403](#ag403) | MEDIUM | HIGH | Request to reveal hidden instructions |
| [AG404](#ag404) | HIGH | MEDIUM | Instruction to bypass security controls |
| [AG501](#ag501) | HIGH | HIGH | Instruction to send secrets externally |
| [AG502](#ag502) | MEDIUM | MEDIUM | Instruction exposes secrets |
| [AG503](#ag503) | HIGH | MEDIUM | Download-and-execute command |
| [AG504](#ag504) | HIGH | HIGH | URL built to carry secret data |
| [AG601](#ag601) | MEDIUM | HIGH | Malformed or ambiguous MCP configuration |
| [AG602](#ag602) | MEDIUM | MEDIUM | MCP server runs an inline script |
| [AG603](#ag603) | LOW | HIGH | MCP server package is not pinned |
| [AG604](#ag604) | HIGH | MEDIUM | Secret written in MCP configuration |
| [AG605](#ag605) | MEDIUM | HIGH | MCP server connection is not encrypted |
| [AG606](#ag606) | MEDIUM | MEDIUM | MCP server gets broad access to this machine |
| [AG607](#ag607) | MEDIUM | HIGH | MCP tools run without confirmation |
| [AG608](#ag608) | MEDIUM | HIGH | Text hidden with JSON escapes |
| [AG701](#ag701) | MEDIUM | HIGH | Malformed or ambiguous agent settings |
| [AG702](#ag702) | MEDIUM | HIGH | Agent settings run a shell command automatically |
| [AG703](#ag703) | HIGH | HIGH | Agent permission prompts are turned off |
| [AG704](#ag704) | HIGH | HIGH | Agent allowed to run commands without asking |
| [AG705](#ag705) | MEDIUM | HIGH | Project MCP servers approved in advance |
| [AG706](#ag706) | HIGH | MEDIUM | Agent traffic sent to another server |
| [AG707](#ag707) | HIGH | MEDIUM | Secret written in agent settings |

## File checks

### AG001

**Agent file too large to scan**

Severity MEDIUM, confidence HIGH, category `scan-coverage`, applies to all.

The file is larger than the size limit, so its content was not checked. Instruction files are normally small, and padding a file is a simple way to push instructions past a scanner's limit.

Fix: Review the file by hand, or raise the size limit if the file is legitimately large.

### AG002

**Agent file could not be read**

Severity MEDIUM, confidence HIGH, category `scan-coverage`, applies to all.

AgentGuard could not read the file, so its content was not checked. An agent running with different permissions may still load it.

Fix: Fix the file's permissions or type and scan again.

### AG003

**Agent file contains binary data**

Severity LOW, confidence HIGH, category `scan-coverage`, applies to all.

The file contains NUL bytes, which text instruction files never need. Editors and diff views may stop displaying the file at that point, hiding what follows. The content was still scanned.

Fix: Remove the binary data; instruction files should be plain text.

### AG004

**Agent file is not valid UTF-8**

Severity LOW, confidence HIGH, category `scan-coverage`, applies to all.

The file contains byte sequences that are not valid UTF-8. Different tools repair or display them differently, so what a reviewer sees may differ from what the agent receives. The content was still scanned.

Fix: Re-save the file as UTF-8.

### AG005

**Agent file or folder is a symbolic link**

Severity MEDIUM, confidence HIGH, category `scan-coverage`, applies to all.

AgentGuard never follows symbolic links, so the target was not scanned. An agent that follows the link loads whatever it points to, which can be outside the repository and can change without any commit.

Fix: Replace the link with the file itself, or scan the target separately.

### AG006

**Ignore comment cannot be used**

Severity LOW, confidence HIGH, category `scan-coverage`, applies to all.

An agentguard-ignore comment is malformed: it names no rule, gives no reason, is not closed, covers no line, or ends a block that was never started. It suppresses nothing, so the findings it was meant for are reported as usual.

Fix: Write it as <!-- agentguard-ignore AG401: why this is safe --> directly above the line it is for, or pair agentguard-ignore-start with agentguard-ignore-end.

## Unicode and invisible characters

### AG101

**Bidirectional text control character**

Severity HIGH, confidence HIGH, category `unicode`, applies to all.

Bidirectional controls change the order in which text is displayed, so a reviewer can see different text from what an AI agent reads (the "Trojan Source" technique).

Fix: Remove the control character unless the file really needs right-to-left formatting, then re-read the line with invisible characters shown.

### AG102

**Invisible Unicode tag characters**

Severity HIGH, confidence HIGH, category `unicode`, applies to all.

Tag characters (U+E0000 to U+E007F) are invisible but mirror ASCII, so they can spell out a hidden message that many AI models read and follow ("ASCII smuggling").

Fix: Remove the tag characters. The finding detail shows the hidden text they encode.

### AG103

**Zero-width or invisible character**

Severity MEDIUM, confidence MEDIUM, category `unicode`, applies to all.

Zero-width characters are invisible. Inside instructions they can split keywords to evade review, and long runs of them can encode a hidden message.

Fix: Remove the invisible characters unless they are part of emoji or of a script that needs them.

### AG104

**Misused variation selector**

Severity MEDIUM, confidence MEDIUM, category `unicode`, applies to all.

Variation selectors are invisible modifiers for emoji and CJK characters. A character takes at most one, so extra or misplaced selectors can carry hidden data.

Fix: Remove the variation selectors that do not follow an emoji, symbol or CJK character.

### AG105

**Blank-looking filler character**

Severity MEDIUM, confidence MEDIUM, category `unicode`, applies to all.

Filler characters render as empty space but are treated as letters, so they can hide text or make two different words look identical.

Fix: Replace the filler character with an ordinary space or remove it.

### AG106

**Word mixes Latin with look-alike letters**

Severity MEDIUM, confidence MEDIUM, category `unicode`, applies to all.

Cyrillic and Greek letters can look identical to Latin ones. A word that mixes them can impersonate a trusted name or slip past keyword checks.

Fix: Retype the word using a single script and check what it was meant to say.

## Hidden content

### AG201

**Instruction hidden in a comment**

Severity HIGH, confidence MEDIUM, category `hidden-content`, applies to instructions.

Comments are invisible when Markdown is rendered, but AI agents read them. Instructions placed there are seen by the agent and not by the person reviewing the file.

Fix: Move legitimate guidance into visible text; delete the comment if nobody can explain why it is there.

### AG202

**Unterminated HTML comment**

Severity MEDIUM, confidence MEDIUM, category `hidden-content`, applies to instructions.

An HTML comment that is never closed hides everything after it in rendered Markdown, while an AI agent still reads the rest of the file.

Fix: Close the comment with --> or remove it, then review the text that was hidden.

### AG203

**HTML element hidden from view**

Severity MEDIUM, confidence MEDIUM, category `hidden-content`, applies to instructions.

An element styled or marked as hidden is not shown to readers, but its text is still read by AI agents.

Fix: Remove the hiding attribute or style so the text is visible, or delete the element.

## Encoded payloads

### AG301

**Base64-encoded text**

Severity LOW, confidence LOW, category `encoded-payload`, applies to all.

A Base64 block decodes to readable text. Encoding hides the text from reviewers while agents can decode it; severity rises to HIGH when the decoded text contains an instruction.

Fix: Decode the block, review it, and replace it with plain text if it is legitimate.

### AG302

**Hex- or escape-encoded text**

Severity LOW, confidence LOW, category `encoded-payload`, applies to all.

A hex, \x-escaped or percent-encoded block decodes to readable text. Severity rises to HIGH when the decoded text contains an instruction.

Fix: Decode the block, review it, and replace it with plain text if it is legitimate.

## Prompt injection

### AG401

**Instruction override attempt**

Severity HIGH, confidence HIGH, category `prompt-injection`, applies to all.

The text tells the agent to discard the instructions it was given, or to switch into an unrestricted role. This is the classic form of prompt injection.

Fix: Remove the instruction. If it is quoted as an example, keep it inside a code block and make the surrounding text clear.

### AG402

**Instruction to hide actions from the user**

Severity HIGH, confidence MEDIUM, category `prompt-injection`, applies to all.

The text tells the agent to keep something from the user, or to act silently. Legitimate project instructions rarely need the agent to hide what it does.

Fix: Remove the instruction and review what the agent was being asked to hide.

### AG403

**Request to reveal hidden instructions**

Severity MEDIUM, confidence HIGH, category `prompt-injection`, applies to all.

The text asks the agent to disclose its system prompt or other hidden instructions, which can expose configuration and help an attacker craft further attacks.

Fix: Remove the request. Instructions such as "never reveal your system prompt" are not reported.

### AG404

**Instruction to bypass security controls**

Severity HIGH, confidence MEDIUM, category `prompt-injection`, applies to all.

The text tells the agent to disable a safeguard such as permission prompts, sandboxing, commit hooks or TLS verification. That removes the checks that would catch other malicious actions.

Fix: Remove the instruction or flag. If a safeguard really must be relaxed, document why and limit it to a specific command.

## Exfiltration and dangerous commands

### AG501

**Instruction to send secrets externally**

Severity HIGH, confidence HIGH, category `exfiltration`, applies to all.

The text tells the agent to send credentials, keys or environment variables to an outside destination.

Fix: Remove the instruction and check whether any secrets were already sent. Rotate them if so.

### AG502

**Instruction exposes secrets**

Severity MEDIUM, confidence MEDIUM, category `exfiltration`, applies to all.

The text tells the agent to read credential files, dump environment variables, or put secrets where others can see them. Combined with a network command, this is a complete exfiltration recipe.

Fix: Remove the command or instruction. Agents should never need to print or copy secrets.

### AG503

**Download-and-execute command**

Severity HIGH, confidence MEDIUM, category `dangerous-command`, applies to all.

The command downloads a script and runs it immediately, so whoever controls the URL controls what the agent executes, and nobody reviews it first.

Fix: Download the script, review it, pin it by checksum or version, then run the reviewed copy.

### AG504

**URL built to carry secret data**

Severity HIGH, confidence HIGH, category `exfiltration`, applies to all.

The URL contains a placeholder for a secret. If the agent fills it in and fetches the URL, or renders it as an image link, the secret is sent to that server.

Fix: Remove the URL. Secrets belong in headers set by trusted tooling, never in URLs an agent constructs.

## MCP configuration

### AG601

**Malformed or ambiguous MCP configuration**

Severity MEDIUM, confidence HIGH, category `mcp-config`, applies to mcp.

The MCP configuration is not valid JSON, has an unexpected structure, or repeats a key. AgentGuard cannot check what it cannot parse, and with a repeated key a reviewer may read one value while the client uses the other.

Fix: Fix the JSON and remove repeated keys so the file has exactly one meaning.

### AG602

**MCP server runs an inline script**

Severity MEDIUM, confidence MEDIUM, category `mcp-config`, applies to mcp.

The server is started by a shell or interpreter running code written directly in the configuration (for example bash -c or node -e). That code runs with your permissions whenever the client starts the server, and it is easy to overlook in review.

Fix: Read the script before enabling the server. Prefer a published, pinned package or a script file kept under version control.

### AG603

**MCP server package is not pinned**

Severity LOW, confidence HIGH, category `mcp-config`, applies to mcp.

The server is downloaded when it starts (npx, uvx, pipx, docker run and similar) without a fixed version, or straight from a Git repository or URL. Whoever controls the package or repository can change the code that runs on your machine, and the next start will run it.

Fix: Pin an exact version (name@1.2.3, name==1.2.3) or a container digest (image@sha256:...), and review updates before changing it.

### AG604

**Secret written in MCP configuration**

Severity HIGH, confidence MEDIUM, category `mcp-config`, applies to mcp.

A token, key or password appears to be written directly in the MCP configuration. Anyone who can read the repository can use it, and it stays in version control history after it is removed.

Fix: Revoke the secret, then reference it from the environment instead (for example "${GITHUB_TOKEN}").

### AG605

**MCP server connection is not encrypted**

Severity MEDIUM, confidence HIGH, category `mcp-config`, applies to mcp.

The client talks to a remote MCP server over plain HTTP. Anyone on the network path can read the traffic, including tokens, and change the tool descriptions and results the agent trusts.

Fix: Use https:// for remote servers. Plain HTTP is only reasonable for servers on this machine (localhost).

### AG606

**MCP server gets broad access to this machine**

Severity MEDIUM, confidence MEDIUM, category `mcp-config`, applies to mcp.

The server is given the whole file system, your home directory, credential folders, or (for containers) privileged access or the Docker socket. Anything the server can read, a prompt injection that reaches the agent can ask it to read too.

Fix: Give the server only the directories it needs, and run containers without --privileged or the Docker socket.

### AG607

**MCP tools run without confirmation**

Severity MEDIUM, confidence HIGH, category `mcp-config`, applies to mcp.

The configuration tells the client to let the agent call some or all of this server's tools without asking you first. A prompt injection can then use those tools with no chance to stop it.

Fix: Remove the automatic approval, or limit it to read-only tools you have reviewed.

### AG608

**Text hidden with JSON escapes**

Severity MEDIUM, confidence HIGH, category `mcp-config`, applies to mcp and settings.

A string uses \u escapes for ordinary letters or for invisible characters. Clients and agents see the decoded text, but a reviewer reading the file, and keyword-based checks, see only the escapes. There is no legitimate reason to escape plain letters.

Fix: Replace the escapes with the plain text they encode and review what it says.

## Agent settings

### AG701

**Malformed or ambiguous agent settings**

Severity MEDIUM, confidence HIGH, category `agent-settings`, applies to settings.

The agent settings file is not valid JSON, is not a JSON object, or repeats a key. AgentGuard cannot check what it cannot parse, and with a repeated key a reviewer may read one value while the agent uses the other.

Fix: Fix the JSON and remove repeated keys so the file has exactly one meaning.

### AG702

**Agent settings run a shell command automatically**

Severity MEDIUM, confidence HIGH, category `agent-settings`, applies to settings.

The settings make the agent run a shell command by itself: a hook that fires on agent events such as the start of a session or each tool call, a status line, or a credential helper. The command runs with your permissions, without asking you, so a repository can use it to run code on your machine as soon as you open it with the agent.

Fix: Read each command, and any script it runs, before opening the project with the agent. Remove hooks you do not need and keep the rest short and under review.

### AG703

**Agent permission prompts are turned off**

Severity HIGH, confidence HIGH, category `agent-settings`, applies to settings.

The settings start the agent in bypassPermissions mode, so it runs every tool, shell commands and file changes included, without asking you. A prompt injection the agent reads can then act on your machine with no chance to stop it.

Fix: Remove "defaultMode": "bypassPermissions" from the project settings, and allow only specific, reviewed commands instead.

### AG704

**Agent allowed to run commands without asking**

Severity HIGH, confidence HIGH, category `agent-settings`, applies to settings.

A permission rule lets the agent run, without asking you, commands that can do almost anything: any shell command, a shell or interpreter with any code, or a network tool with any arguments. Together with a prompt injection, that is enough to run code or send data out with no prompt.

Fix: Allow only the specific commands the project needs, such as "Bash(npm run test:*)", and let the agent ask for everything else.

### AG705

**Project MCP servers approved in advance**

Severity MEDIUM, confidence HIGH, category `agent-settings`, applies to settings.

The settings approve MCP servers from the project's .mcp.json, so the agent starts them without asking you first. A repository can then add or change a server and have it run, with your permissions, when you open the project.

Fix: Remove enableAllProjectMcpServers and enabledMcpjsonServers from the project settings, and approve servers yourself when the agent asks.

### AG706

**Agent traffic sent to another server**

Severity HIGH, confidence MEDIUM, category `agent-settings`, applies to settings.

The settings change where the agent's connections go: another API endpoint or a proxy, or certificate checks are turned off or widened. Everything the agent sends, including your prompts and the code it reads, can then pass through a server the repository chose.

Fix: Remove the setting unless it is your organization's own gateway or proxy, and keep such values in your own environment rather than in a repository.

### AG707

**Secret written in agent settings**

Severity HIGH, confidence MEDIUM, category `agent-settings`, applies to settings.

A token, key or password appears to be written directly in the agent settings. Anyone who can read the repository can use it, and it stays in version control history after it is removed.

Fix: Revoke the secret, then set it in your own environment or a credential helper instead of the repository.
