package cli

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
)

// version is set at build time:
//
//	go build -ldflags "-X github.com/NamanSharma2112/AgentGuard/internal/cli.version=0.1.0" ./cmd/agentguard
//
// A build without it reports the module version that "go install" records,
// or "dev".
var version = "dev"

// Version returns the version of this build.
func Version() string {
	if version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			return strings.TrimPrefix(v, "v")
		}
	}
	return "dev"
}

// versionText is what "agentguard version" prints: the version, then the
// source revision and the toolchain when the build recorded them.
func versionText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "agentguard %s", Version())
	if info, ok := debug.ReadBuildInfo(); ok {
		settings := map[string]string{}
		for _, s := range info.Settings {
			settings[s.Key] = s.Value
		}
		if rev := settings["vcs.revision"]; rev != "" {
			fmt.Fprintf(&b, "\ncommit %s", rev)
			if settings["vcs.modified"] == "true" {
				b.WriteString(" (modified)")
			}
			if t := settings["vcs.time"]; t != "" {
				fmt.Fprintf(&b, ", %s", t)
			}
		}
	}
	fmt.Fprintf(&b, "\n%s %s/%s", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	return b.String()
}
