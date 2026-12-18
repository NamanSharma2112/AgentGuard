// Package gitdiff finds the files that differ between a base commit and
// the checked-out commit, so a pull request can be scanned for what it
// changes rather than the whole repository.
//
// It runs the git program, always with a fixed argument list and never
// through a shell. Nothing from the repository or the pull request becomes
// an option: the base is checked to be a commit ID or a plain ref name
// before git sees it, and file names are only ever read from git's output.
//
// The comparison is between two trees (git diff BASE HEAD), not from the
// merge base (BASE...HEAD). That needs only the two commits, not their
// history, so it works in the shallow clones CI systems make, and it never
// misses a change the pull request makes: if the base branch has moved on,
// the list also includes files the base branch changed, which only means
// a few more files are scanned.
package gitdiff

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Changes are the files that differ between two commits, as
// slash-separated paths relative to the directory Detect was given.
type Changes struct {
	// Base and Head are the full commit IDs compared.
	Base, Head string
	// Changed are files added, modified or whose type changed (for
	// example a file replaced by a symbolic link). A renamed file appears
	// here under its new name and in Deleted under its old one.
	Changed []string
	// Deleted are files that exist at Base but not at Head. They are
	// never read.
	Deleted []string
}

// ErrNoBase means there is nothing to compare with: no base was given, or
// it is the all-zero ID GitHub sends for a newly pushed branch.
var ErrNoBase = errors.New("no base commit to compare with")

// Limits on git. A diff of a very large change can list many files, but
// not more than this.
const (
	maxOutput      = 64 << 20
	commandTimeout = 2 * time.Minute
)

var (
	commitID = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	zeroID   = regexp.MustCompile(`^0+$`)
	// refName accepts plain ref names such as "main" or "origin/main".
	// Anything that git could read as an option (a leading '-') or as a
	// revision expression ("..", "@{", "^", "~", ":") is refused.
	refName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./-]*$`)
)

// Options configure Detect.
type Options struct {
	// Fetch, if true, fetches a base commit that is not in the local
	// repository from the "origin" remote, as shallow CI checkouts often
	// lack it. Only commit IDs are fetched.
	Fetch bool
	// Git is the git program to run. Empty means "git" from PATH.
	Git string
}

// Detect returns the files that differ between base and HEAD in the git
// repository containing dir. base is a full commit ID or a plain ref name.
// Paths are relative to dir, and files outside dir are left out, so dir
// can be a subdirectory of the repository.
//
// Detect returns an error rather than a partial list whenever git fails,
// so a caller can fall back to scanning everything instead of quietly
// scanning less.
func Detect(ctx context.Context, dir, base string, opts Options) (*Changes, error) {
	g := newRunner(dir, opts)
	baseID, err := g.base(ctx, base, opts.Fetch)
	if err != nil {
		return nil, err
	}
	head, err := g.resolve(ctx, "HEAD")
	if err != nil {
		return nil, fmt.Errorf("find the checked-out commit: %w", err)
	}

	// --no-renames: a rename is reported as a deletion and an addition, so
	// the new name is always scanned, however much the file changed.
	// --relative: paths relative to dir, and nothing outside it.
	// -z: NUL-separated, unquoted paths, so any file name survives.
	out, err := g.run(ctx, "diff", "--name-status", "-z", "--no-renames", "--relative",
		"--no-ext-diff", "--no-textconv", "--ignore-submodules=all", baseID, head, "--")
	if err != nil {
		return nil, fmt.Errorf("compare %s with %s: %w", short(baseID), short(head), err)
	}
	c, err := parseNameStatus(out)
	if err != nil {
		return nil, err
	}
	c.Base, c.Head = baseID, head
	return c, nil
}

// ErrNotFound means a file does not exist at the commit asked for.
var ErrNotFound = errors.New("file not found at that commit")

// ReadFile returns the content of the file at path, relative to dir, as
// it is at the commit base (a commit ID or plain ref name, fetched if
// opts.Fetch is set and it is missing). It reads git's stored copy, not
// the checkout, so a pull request cannot change what it returns. It fails
// if the file is larger than limit bytes or is not a regular file.
func ReadFile(ctx context.Context, dir, base, path string, limit int, opts Options) ([]byte, error) {
	if path == "" || strings.HasPrefix(path, "/") || slices.Contains(strings.Split(path, "/"), "..") || strings.ContainsRune(path, 0) {
		return nil, fmt.Errorf("invalid path %q", path)
	}
	g := newRunner(dir, opts)
	baseID, err := g.base(ctx, base, opts.Fetch)
	if err != nil {
		return nil, err
	}
	// "REV:./PATH" names PATH relative to the working directory.
	object := baseID + ":./" + path
	out, err := g.run(ctx, "cat-file", "-t", object)
	if err != nil {
		return nil, fmt.Errorf("%s at %s: %w", path, short(baseID), ErrNotFound)
	}
	if t := strings.TrimSpace(string(out)); t != "blob" {
		return nil, fmt.Errorf("%s at %s is a %s, not a file", path, short(baseID), t)
	}
	g.limit = limit
	data, err := g.run(ctx, "cat-file", "blob", object)
	if err != nil {
		return nil, fmt.Errorf("read %s at %s: %w", path, short(baseID), err)
	}
	return data, nil
}

// base validates base and returns the full commit ID it names, fetching
// the commit from origin first if fetch is set and it is missing.
func (g runner) base(ctx context.Context, base string, fetch bool) (string, error) {
	base = strings.TrimSpace(base)
	switch {
	case base == "" || zeroID.MatchString(base):
		return "", ErrNoBase
	case commitID.MatchString(base):
	case refName.MatchString(base) && !strings.Contains(base, ".."):
	default:
		return "", fmt.Errorf("invalid base %q: want a commit ID or a branch name", base)
	}
	id, err := g.resolve(ctx, base)
	if err != nil && fetch && commitID.MatchString(base) {
		// Shallow checkouts hold only the checked-out commit. Fetch just
		// the base commit, without its history.
		if _, ferr := g.run(ctx, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules",
			"--depth=1", "origin", base); ferr != nil {
			return "", fmt.Errorf("base commit %s is not in the checkout and could not be fetched: %w", base, ferr)
		}
		id, err = g.resolve(ctx, base)
	}
	if err != nil {
		return "", fmt.Errorf("find base commit %q: %w", base, err)
	}
	return id, nil
}

// parseNameStatus reads the output of "git diff --name-status -z
// --no-renames": a status letter, NUL, a path, NUL, repeated.
func parseNameStatus(out []byte) (*Changes, error) {
	c := &Changes{}
	fields := bytes.Split(out, []byte{0})
	// The output ends with a NUL, leaving one empty field at the end.
	if n := len(fields); n > 0 && len(fields[n-1]) == 0 {
		fields = fields[:n-1]
	}
	if len(fields)%2 != 0 {
		return nil, errors.New("unexpected output from git diff: a status without a path")
	}
	for i := 0; i < len(fields); i += 2 {
		status, path := string(fields[i]), string(fields[i+1])
		if status == "" || path == "" {
			return nil, errors.New("unexpected output from git diff: an empty status or path")
		}
		switch status[0] {
		case 'D':
			c.Deleted = append(c.Deleted, path)
		case 'A', 'M', 'T':
			c.Changed = append(c.Changed, path)
		default:
			// Unmerged (U), unknown (X) or anything new. Treating it as
			// changed means the file is scanned if it exists; skipping it
			// could hide a change.
			c.Changed = append(c.Changed, path)
		}
	}
	return c, nil
}

// runner runs git in one directory.
type runner struct {
	git, dir string
	limit    int // largest output accepted; 0 means maxOutput
}

func newRunner(dir string, opts Options) runner {
	g := runner{git: opts.Git, dir: dir}
	if g.git == "" {
		g.git = "git"
	}
	return g
}

// resolve returns the full commit ID that rev names.
func (g runner) resolve(ctx context.Context, rev string) (string, error) {
	out, err := g.run(ctx, "rev-parse", "--verify", "--quiet", "--end-of-options", rev+"^{commit}")
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(out))
	if !commitID.MatchString(id) {
		return "", fmt.Errorf("git rev-parse returned %q", id)
	}
	return id, nil
}

// run runs git with args and returns its standard output.
func (g runner) run(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	// -c options switch off anything that could make a read-only command
	// run another program: an fsmonitor hook, a pager or an external diff.
	full := append([]string{
		"-c", "core.fsmonitor=false",
		"-c", "core.pager=cat",
		"-c", "diff.external=",
		"--no-pager",
	}, args...)
	cmd := exec.CommandContext(ctx, g.git, full...)
	cmd.Dir = g.dir
	cmd.Env = append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0", // never wait for a password
		"GIT_OPTIONAL_LOCKS=0",  // do not write to the index
		"LC_ALL=C",              // messages that do not depend on the locale
	)
	var stdout, stderr limitedBuffer
	stdout.limit, stderr.limit = cmp.Or(g.limit, maxOutput), 4096
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if stdout.overflow {
		return nil, fmt.Errorf("git %s: output larger than %d bytes", args[0], stdout.limit)
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			return nil, fmt.Errorf("git %s: %w", args[0], err)
		}
		return nil, fmt.Errorf("git %s: %w: %s", args[0], err, firstLine(msg))
	}
	return stdout.Bytes(), nil
}

// limitedBuffer keeps at most limit bytes and records whether more came.
// The buffer is a named field, not embedded: an embedded bytes.Buffer
// would bring its ReadFrom method along, and io.Copy (which os/exec uses)
// would call that instead of Write, bypassing the limit.
type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.limit - b.buf.Len(); len(p) > room {
		b.overflow = true
		if room > 0 {
			b.buf.Write(p[:room])
		}
		return len(p), nil // keep draining so git does not block
	}
	return b.buf.Write(p)
}

func (b *limitedBuffer) Bytes() []byte  { return b.buf.Bytes() }
func (b *limitedBuffer) String() string { return b.buf.String() }

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
