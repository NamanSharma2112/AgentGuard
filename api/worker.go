// Vercel entrypoint that runs queued scans; called by a scheduler.
package handler

import (
	"net/http"
	"time"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/serverless"
)

// Worker drains the job queue for up to 4.5 minutes (maxDuration is 300s).
func Worker(w http.ResponseWriter, r *http.Request) {
	serverless.Worker(w, r, 270*time.Second)
}
