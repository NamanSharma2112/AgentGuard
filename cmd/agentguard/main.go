// Command agentguard scans the files AI coding agents read as instructions
// or configuration for hidden text, prompt injection, data exfiltration and
// risky MCP servers. Run "agentguard --help" for usage.
package main

import (
	"os"

	"github.com/NamanSharma2112/AgentGuard/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
