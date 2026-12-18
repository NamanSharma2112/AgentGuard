package action

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// maxEventSize bounds the event payload read. Pull request payloads are
// tens of kilobytes; the limit only guards against a broken runner.
const maxEventSize = 32 << 20

// Event is what AgentGuard needs from the workflow event.
type Event struct {
	// Name is the event that started the workflow, such as pull_request.
	Name string
	// Base is the commit the changes are compared with: the pull
	// request's base, or the commit before a push. "" when the event has
	// none.
	Base string
	// FromFork is true for a pull request whose head is in another
	// repository. Its workflow runs with a read-only token.
	FromFork bool
}

// eventPayload is the part of GitHub's webhook payload AgentGuard reads.
type eventPayload struct {
	Before      string `json:"before"`
	PullRequest *struct {
		Base struct {
			SHA string `json:"sha"`
		} `json:"base"`
		Head struct {
			Repo *struct {
				FullName string `json:"full_name"`
			} `json:"repo"`
		} `json:"head"`
	} `json:"pull_request"`
	MergeGroup *struct {
		BaseSHA string `json:"base_sha"`
	} `json:"merge_group"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
}

// readEvent reads the event that started the workflow. A missing payload
// is not an error: the base is then unknown, and a changed-files scan
// falls back to a full scan.
func readEvent(env getenv) (Event, error) {
	ev := Event{Name: strings.TrimSpace(env("GITHUB_EVENT_NAME"))}
	path := strings.TrimSpace(env("GITHUB_EVENT_PATH"))
	if path == "" {
		return ev, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return ev, fmt.Errorf("read the event payload: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxEventSize+1))
	if err != nil {
		return ev, fmt.Errorf("read the event payload: %w", err)
	}
	if len(data) > maxEventSize {
		return ev, errors.New("the event payload is too large")
	}
	var p eventPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return ev, fmt.Errorf("the event payload is not valid JSON: %w", err)
	}

	switch ev.Name {
	case "pull_request", "pull_request_target":
		if p.PullRequest != nil {
			ev.Base = p.PullRequest.Base.SHA
			// A head repository that is missing has been deleted; treat
			// it as a fork, the cautious choice.
			head := p.PullRequest.Head.Repo
			ev.FromFork = head == nil || !strings.EqualFold(head.FullName, p.Repository.FullName)
		}
	case "merge_group":
		if p.MergeGroup != nil {
			ev.Base = p.MergeGroup.BaseSHA
		}
	case "push":
		ev.Base = p.Before
	}
	return ev, nil
}
