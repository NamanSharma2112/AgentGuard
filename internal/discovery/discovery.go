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
	"sort"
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

// DefaultExcludedDirs returns the directory names skipped when Options do
// not say otherwise. Each call returns a new slice.
func DefaultExcludedDirs() []string {
	return []string{".git", "node_modules", "vendor"}
}

// Options control a walk. The zero value uses the defaults.
type Options struct {
	// ExcludedDirs are directory names skipped wherever they appear below
	// the root. Matching is exact and case-sensitive on purpose: exclusions
	// hide files from the scan, so they should match as little as possible.
	// Nil means DefaultExcludedDirs; an empty, non-nil slice excludes nothing.
	ExcludedDirs []string
}

// IsAgentFile reports whether path, relative to a scan root, names a file
// that AI coding agents may consume.
func IsAgentFile(path string) bool { return isAgentFile(path) }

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

// Result is what discovery found under a root.
type Result struct {
	// Root is the scan root with symbolic links resolved. Open files
	// relative to it, so reading looks at the same directory as the walk.
	Root string
	// Files are agent files, relative to Root and sorted.
	Files []string
	// Links are symbolic links where agent files or folders are expected,
	// relative to Root and sorted. They are never followed, so their
	// targets are not scanned; an agent following them would still load
	// whatever they point to.
	Links []string
}

// Discover walks root and returns the agent files and the symbolic links
// it found. It never follows symbolic links inside the tree and skips the
// excluded directories (by default .git, node_modules and vendor). It returns an error if any
// part of the tree cannot be read, so an unreadable directory never looks
// like a clean one.
func Discover(root string, opts Options) (*Result, error) {
	resolved, err := resolveRoot(root)
	if err != nil {
		return nil, err
	}
	if opts.ExcludedDirs == nil {
		opts.ExcludedDirs = DefaultExcludedDirs()
	}
	excluded := make(map[string]bool, len(opts.ExcludedDirs))
	for _, name := range opts.ExcludedDirs {
		excluded[name] = true
	}

	result := &Result{Root: resolved}
	err = filepath.WalkDir(resolved, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// Fail closed: an unreadable directory must not look like a clean one.
			return err
		}
		if d.IsDir() {
			if path != resolved && excluded[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() && d.Type()&fs.ModeSymlink == 0 {
			return nil // sockets, devices and pipes are never agent files
		}

		rel, err := filepath.Rel(resolved, path)
		if err != nil {
			return err
		}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			if isAgentLink(rel) {
				result.Links = append(result.Links, rel)
			}
		case isAgentFile(rel):
			result.Files = append(result.Files, rel)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %q: %w", root, err)
	}

	sortPaths(result.Files)
	sortPaths(result.Links)
	return result, nil
}

// IsAgentLink reports whether a symbolic link at path, relative to a scan
// root, sits where agents look for instructions, so that discovery would
// report it.
func IsAgentLink(path string) bool { return isAgentLink(path) }

// isAgentLink reports whether a symbolic link sits where agents look for
// instructions: it has an agent file's name, or it is in (or is) a
// .claude or .cursor folder, or it is the .github folder.
func isAgentLink(path string) bool {
	if isAgentFile(path) {
		return true
	}
	segments := strings.Split(strings.ToLower(filepath.ToSlash(path)), "/")
	for _, s := range segments {
		if s == ".claude" || s == ".cursor" {
			return true
		}
	}
	return segments[len(segments)-1] == ".github"
}

// sortPaths sorts paths in place. It compares slash-separated forms so the
// order is the same on every OS: Windows' '\' sorts after letters and
// digits, while '/' sorts before them.
func sortPaths(paths []string) {
	sort.Slice(paths, func(i, j int) bool {
		return filepath.ToSlash(paths[i]) < filepath.ToSlash(paths[j])
	})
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
