// Vercel entrypoint for the one-time GitHub App setup page.
package handler

import (
	"net/http"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/serverless"
)

// Setup serves /api/setup.
func Setup(w http.ResponseWriter, r *http.Request) { serverless.Setup(w, r) }
