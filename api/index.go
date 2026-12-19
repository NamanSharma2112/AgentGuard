// Vercel entrypoint for the AgentGuard Cloud API (deploy/vercel/README.md).
package handler

import (
	"net/http"

	"github.com/NamanSharma2112/AgentGuard/cloud/serverless"
)

// Handler serves every API request.
func Handler(w http.ResponseWriter, r *http.Request) { serverless.API(w, r) }
