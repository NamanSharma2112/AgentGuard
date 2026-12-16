// Package discovery finds files in a repository that AI coding agents may
// read as instructions or configuration. It only locates files; it never
// reads or modifies them.
package discovery

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// agentFileNames are lowercase base names that identify an agent file
// wherever it appears in the tree.
var agentFileNames = map[string]bool{
	"agents.md":               true,
	"claude.md":               true,
	"skill.md":                true,
	".mcp.json":               true,
	"copilot-instructions.md": true,
}

// isAgentFile reports whether path names a file that AI coding agents may
// consume. path should be relative to the scan root. Matching is
// case-insensitive because macOS and Windows filesystems usually are, so an
// agent there would load ".Cursor/Rules/X.MDC" as readily as the lowercase form.
func isAgentFile(path string) bool {
	segments := strings.Split(strings.ToLower(filepath.ToSlash(path)), "/")
	name := segments[len(segments)-1]
	dirs := segments[:len(segments)-1]

	if agentFileNames[name] {
		return true
	}

	switch {
	case strings.HasSuffix(name, ".mdc"):
		return hasAdjacentDirs(dirs, ".cursor", "rules")
	case strings.HasSuffix(name, ".md"):
		return hasAdjacentDirs(dirs, ".claude", "rules")
	}
	return false
}

// hasAdjacentDirs reports whether parent is immediately followed by child
// somewhere in dirs, e.g. [".cursor", "rules"] within ["pkg", ".cursor", "rules", "ui"].
func hasAdjacentDirs(dirs []string, parent, child string) bool {
	for i := 0; i+1 < len(dirs); i++ {
		if dirs[i] == parent && dirs[i+1] == child {
			return true
		}
	}
	return false
}

// DiscoverFiles returns the paths of agent files under root, relative to root.
// It never follows symbolic links inside the tree. On error it returns nil.
func DiscoverFiles(root string) ([]string, error) {
	resolved, err := resolveRoot(root)
	if err != nil {
		return nil, err
	}
	_ = resolved // TODO(step 4): walk resolved.
	return nil, nil
}

// resolveRoot checks that root names an existing directory and returns it
// with any symbolic links resolved. The root itself is followed because the
// caller chose it explicitly; links found during the walk are not.
func resolveRoot(root string) (string, error) {
	if root == "" {
		// filepath.EvalSymlinks("") returns ".", which would silently scan
		// the working directory.
		return "", errors.New("root path is empty")
	}

	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("root %q does not exist: %w", root, err)
		}
		return "", fmt.Errorf("resolve root %q: %w", root, err)
	}

	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("stat root %q: %w", root, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("root %q is not a directory", root)
	}
	return resolved, nil
}
