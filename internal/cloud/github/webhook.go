package github

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/store"
	"strings"
)

// VerifySignature checks a webhook's X-Hub-Signature-256 header against
// the body, using a constant-time comparison, as GitHub documents.
func VerifySignature(secret string, body []byte, header string) bool {
	if secret == "" {
		return false
	}
	hexSig, ok := strings.CutPrefix(header, "sha256=")
	if !ok {
		return false
	}
	got, err := hex.DecodeString(hexSig)
	if err != nil {
		return false
	}
	return hmac.Equal(got, Sign(secret, body))
}

// Sign returns the HMAC-SHA256 of body (used by tests and the mock).
func Sign(secret string, body []byte) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(body)
	return m.Sum(nil)
}

// SignatureHeader formats a signature header value.
func SignatureHeader(secret string, body []byte) string {
	return "sha256=" + hex.EncodeToString(Sign(secret, body))
}

// Webhook payload shapes, limited to the fields AgentGuard uses.

// InstallationEvent is an "installation" event.
type InstallationEvent struct {
	Action       string           `json:"action"`
	Installation installationJSON `json:"installation"`
	Repositories []repoJSON       `json:"repositories"`
}

// InstallationReposEvent is an "installation_repositories" event.
type InstallationReposEvent struct {
	Action              string           `json:"action"`
	Installation        installationJSON `json:"installation"`
	RepositoriesAdded   []repoJSON       `json:"repositories_added"`
	RepositoriesRemoved []repoJSON       `json:"repositories_removed"`
}

// RepositoryEvent is a "repository" event.
type RepositoryEvent struct {
	Action       string   `json:"action"`
	Repository   repoJSON `json:"repository"`
	Installation struct {
		ID int64 `json:"id"`
	} `json:"installation"`
}

// PushEvent is a "push" event.
type PushEvent struct {
	Ref          string   `json:"ref"`
	After        string   `json:"after"`
	Deleted      bool     `json:"deleted"`
	Repository   repoJSON `json:"repository"`
	Installation struct {
		ID int64 `json:"id"`
	} `json:"installation"`
}

// Info exposes an installation payload as store data.
func (e InstallationEvent) Info() InstallationInfoWithRepos {
	out := InstallationInfoWithRepos{Info: e.Installation.info()}
	for _, r := range e.Repositories {
		if validFullName(r.FullName) {
			out.Repos = append(out.Repos, r.info())
		}
	}
	return out
}

// InstallationInfoWithRepos pairs installation data with repositories.
type InstallationInfoWithRepos struct {
	Info  storeInstallationInfo
	Repos []storeRepoInfo
}

// RepoInfos converts payload repositories.
func RepoInfos(rs []repoJSON) []storeRepoInfo {
	var out []storeRepoInfo
	for _, r := range rs {
		if validFullName(r.FullName) {
			out = append(out, r.info())
		}
	}
	return out
}

// RepoInfo converts one payload repository.
func (e RepositoryEvent) RepoInfo() (storeRepoInfo, bool) {
	return e.Repository.info(), validFullName(e.Repository.FullName)
}

// RepoInfo converts the push event's repository.
func (e PushEvent) RepoInfo() (storeRepoInfo, bool) {
	return e.Repository.info(), validFullName(e.Repository.FullName)
}

type (
	storeInstallationInfo = store.InstallationInfo
	storeRepoInfo         = store.RepoInfo
)
