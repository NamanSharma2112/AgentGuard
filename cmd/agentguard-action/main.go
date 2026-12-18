// Command agentguard-action runs AgentGuard as a GitHub Action step. It
// reads the Action's inputs from the environment; see action.yml. Use the
// agentguard command everywhere else.
package main

import (
	"os"

	"github.com/NamanSharma2112/AgentGuard/internal/action"
)

func main() {
	os.Exit(action.Run(os.Getenv, os.Stdout, os.Stderr))
}
