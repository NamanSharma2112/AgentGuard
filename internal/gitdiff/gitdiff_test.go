package gitdiff

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// The tests build real git repositories in temporary directories, because
// what matters is how git itself reports renames, deletions and odd file
// names. They never run anything from the files they commit.

func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
}

// git runs a git command in dir with a fixed identity and no user or
// system configuration, and returns its trimmed output.
func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func newRepo(t *testing.T) string {
	t.Helper()
	requireGit(t)
	dir := t.TempDir()
	git(t, dir, "init", "--quiet", "--initial-branch=main")
	git(t, dir, "config", "commit.gpgsign", "false")
	git(t, dir, "config", "core.autocrlf", "false")
	return dir
}

func put(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func commit(t *testing.T, dir, msg string) string {
	t.Helper()
	git(t, dir, "add", "--all")
	git(t, dir, "commit", "--quiet", "--allow-empty", "-m", msg)
	return git(t, dir, "rev-parse", "HEAD")
}

func detect(t *testing.T, dir, base string) *Changes {
	t.Helper()
	c, err := Detect(context.Background(), dir, base, Options{})
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	return c
}

func TestDetectAddedModifiedDeletedRenamed(t *testing.T) {
	dir := newRepo(t)
	put(t, dir, map[string]string{
		"AGENTS.md":            "original\n",
		"CLAUDE.md":            "to be deleted\n",
		"old/SKILL.md":         "a skill that keeps its content when renamed\n",
		"edit/rename/SKILL.md": "a skill that is renamed and edited\n",
		"unchanged/AGENTS.md":  "same\n",
	})
	base := commit(t, dir, "base")

	put(t, dir, map[string]string{
		"AGENTS.md":                          "modified\n",
		"deep/nested/dir/.claude/rules/x.md": "added in a nested directory\n",
	})
	os.Remove(filepath.Join(dir, "CLAUDE.md"))
	for _, d := range []string{"new", "edited"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	git(t, dir, "mv", "old/SKILL.md", "new/SKILL.md")
	git(t, dir, "mv", "edit/rename/SKILL.md", "edited/SKILL.md")
	put(t, dir, map[string]string{"edited/SKILL.md": "renamed and now different\n"})
	head := commit(t, dir, "head")

	c := detect(t, dir, base)
	if c.Base != base || c.Head != head {
		t.Errorf("compared %s..%s, want %s..%s", c.Base, c.Head, base, head)
	}
	wantChanged := []string{"AGENTS.md", "deep/nested/dir/.claude/rules/x.md", "edited/SKILL.md", "new/SKILL.md"}
	wantDeleted := []string{"CLAUDE.md", "edit/rename/SKILL.md", "old/SKILL.md"}
	if !reflect.DeepEqual(c.Changed, wantChanged) {
		t.Errorf("changed %q, want %q", c.Changed, wantChanged)
	}
	if !reflect.DeepEqual(c.Deleted, wantDeleted) {
		t.Errorf("deleted %q, want %q", c.Deleted, wantDeleted)
	}
}

func TestDetectUnusualFileNames(t *testing.T) {
	dir := newRepo(t)
	base := commit(t, dir, "empty base")
	names := []string{
		"with space/AGENTS.md",
		"apostrophe's/AGENTS.md",
		"日本語/CLAUDE.md",
		"-leading-dash/AGENTS.md",
	}
	if runtime.GOOS != "windows" {
		// Characters Windows does not allow in file names.
		names = append(names, "new\nline/AGENTS.md", "back\\slash/AGENTS.md",
			"quote\"d/AGENTS.md", "tab\there/AGENTS.md")
	}
	files := map[string]string{}
	for _, n := range names {
		files[n] = "x\n"
	}
	put(t, dir, files)
	commit(t, dir, "odd names")

	got := detect(t, dir, base).Changed
	want := slices.Clone(names)
	slices.Sort(want)
	slices.Sort(got)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("changed %q, want %q", got, want)
	}
}

func TestDetectTypeChange(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need extra privileges on Windows")
	}
	dir := newRepo(t)
	put(t, dir, map[string]string{"AGENTS.md": "a file\n", "target.md": "x\n"})
	base := commit(t, dir, "base")
	os.Remove(filepath.Join(dir, "AGENTS.md"))
	if err := os.Symlink("target.md", filepath.Join(dir, "AGENTS.md")); err != nil {
		t.Fatal(err)
	}
	commit(t, dir, "file becomes a link")
	if c := detect(t, dir, base); !reflect.DeepEqual(c.Changed, []string{"AGENTS.md"}) || c.Deleted != nil {
		t.Errorf("got %+v, want AGENTS.md changed", c)
	}
}

func TestDetectEmptyChange(t *testing.T) {
	dir := newRepo(t)
	put(t, dir, map[string]string{"AGENTS.md": "x\n"})
	base := commit(t, dir, "base")
	commit(t, dir, "empty commit")

	for _, b := range []string{base, "HEAD", "main"} {
		c := detect(t, dir, b)
		if len(c.Changed) != 0 || len(c.Deleted) != 0 {
			t.Errorf("base %s: got %+v, want no changes", b, c)
		}
	}
}

func TestDetectInSubdirectory(t *testing.T) {
	dir := newRepo(t)
	put(t, dir, map[string]string{"sub/AGENTS.md": "a\n", "AGENTS.md": "a\n"})
	base := commit(t, dir, "base")
	put(t, dir, map[string]string{"sub/AGENTS.md": "b\n", "sub/x/CLAUDE.md": "b\n", "AGENTS.md": "b\n"})
	commit(t, dir, "head")

	c := detect(t, filepath.Join(dir, "sub"), base)
	if want := []string{"AGENTS.md", "x/CLAUDE.md"}; !reflect.DeepEqual(c.Changed, want) {
		t.Errorf("changed %q, want %q: paths relative to sub, nothing outside it", c.Changed, want)
	}
}

func TestDetectNoBase(t *testing.T) {
	for _, base := range []string{"", "  ", "0000000000000000000000000000000000000000"} {
		if _, err := Detect(context.Background(), t.TempDir(), base, Options{}); !errors.Is(err, ErrNoBase) {
			t.Errorf("base %q: got %v, want ErrNoBase", base, err)
		}
	}
}

// A base that git could read as an option or a revision expression is
// refused before git runs: Git names a program that does not exist, so
// reaching it would give a different error.
func TestDetectRefusesUnsafeBase(t *testing.T) {
	for _, base := range []string{
		"-x", "--output=/tmp/pwned", "--upload-pack=touch /tmp/pwned",
		"main..evil", "HEAD~1", "HEAD^", "main@{1}", ":/message",
		"a b", "main\n--exec", "../main", "main;id", "$(id)", "`id`",
	} {
		_, err := Detect(context.Background(), t.TempDir(), base, Options{Git: "/nonexistent/git", Fetch: true})
		if err == nil || !strings.Contains(err.Error(), "invalid base") {
			t.Errorf("base %q: got %v, want an invalid-base error", base, err)
		}
	}
}

func TestDetectUnknownBase(t *testing.T) {
	dir := newRepo(t)
	commit(t, dir, "only commit")
	_, err := Detect(context.Background(), dir, strings.Repeat("ab", 20), Options{})
	if err == nil || !strings.Contains(err.Error(), "find base commit") {
		t.Errorf("got %v, want a missing-base error", err)
	}
	if _, err := Detect(context.Background(), dir, "no-such-branch", Options{}); err == nil {
		t.Error("an unknown branch was accepted")
	}
}

func TestDetectNotARepository(t *testing.T) {
	requireGit(t)
	dir := t.TempDir()
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(dir))
	if _, err := Detect(context.Background(), dir, "main", Options{}); err == nil {
		t.Error("no error outside a git repository")
	}
}

// CI systems usually check out a single commit (a shallow clone), so the
// base commit is missing until it is fetched.
func TestDetectFetchesMissingBaseInShallowClone(t *testing.T) {
	origin := newRepo(t)
	git(t, origin, "config", "uploadpack.allowReachableSHA1InWant", "true")
	put(t, origin, map[string]string{"AGENTS.md": "base\n", "CLAUDE.md": "gone soon\n"})
	base := commit(t, origin, "base")
	put(t, origin, map[string]string{"AGENTS.md": "head\n"})
	os.Remove(filepath.Join(origin, "CLAUDE.md"))
	commit(t, origin, "head")

	clone := filepath.Join(t.TempDir(), "clone")
	git(t, filepath.Dir(clone), "clone", "--quiet", "--depth=1", "file://"+filepath.ToSlash(origin), clone)

	if _, err := Detect(context.Background(), clone, base, Options{}); err == nil {
		t.Fatal("the shallow clone already has the base commit; the test proves nothing")
	}
	c, err := Detect(context.Background(), clone, base, Options{Fetch: true})
	if err != nil {
		t.Fatalf("Detect with fetch: %v", err)
	}
	if !reflect.DeepEqual(c.Changed, []string{"AGENTS.md"}) || !reflect.DeepEqual(c.Deleted, []string{"CLAUDE.md"}) {
		t.Errorf("got %+v", c)
	}
}

func TestParseNameStatus(t *testing.T) {
	c, err := parseNameStatus([]byte("A\x00a\x00M\x00b\x00D\x00c\x00T\x00d\x00U\x00e\x00X\x00f\x00"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"a", "b", "d", "e", "f"}; !reflect.DeepEqual(c.Changed, want) {
		t.Errorf("changed %q, want %q (unknown statuses count as changed)", c.Changed, want)
	}
	if !reflect.DeepEqual(c.Deleted, []string{"c"}) {
		t.Errorf("deleted %q", c.Deleted)
	}
	if c, err := parseNameStatus(nil); err != nil || c.Changed != nil || c.Deleted != nil {
		t.Errorf("empty output: %+v, %v", c, err)
	}
	for _, bad := range []string{"M\x00", "M\x00a\x00D", "\x00a\x00", "M\x00\x00"} {
		if _, err := parseNameStatus([]byte(bad)); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func TestLimitedBufferThroughCopy(t *testing.T) {
	b := limitedBuffer{limit: 4}
	if _, ok := any(&b).(io.ReaderFrom); ok {
		t.Fatal("limitedBuffer implements io.ReaderFrom, so io.Copy would bypass Write")
	}
	io.Copy(&b, strings.NewReader("abcdefgh"))
	if b.String() != "abcd" || !b.overflow {
		t.Errorf("got %q, overflow %v", b.String(), b.overflow)
	}
}

func TestLimitedBuffer(t *testing.T) {
	b := limitedBuffer{limit: 4}
	b.Write([]byte("ab"))
	if n, err := b.Write([]byte("cdef")); n != 4 || err != nil {
		t.Errorf("Write returned %d, %v; want the full length and no error", n, err)
	}
	if b.String() != "abcd" || !b.overflow {
		t.Errorf("got %q, overflow %v", b.String(), b.overflow)
	}
}

func TestReadFile(t *testing.T) {
	dir := newRepo(t)
	put(t, dir, map[string]string{"ci/config.yaml": "base version\n", "big.txt": strings.Repeat("x", 100)})
	base := commit(t, dir, "base")
	put(t, dir, map[string]string{"ci/config.yaml": "pull request version\n", "ci/new.yaml": "new\n"})
	commit(t, dir, "head")

	ctx := context.Background()
	data, err := ReadFile(ctx, dir, base, "ci/config.yaml", 1000, Options{})
	if err != nil || string(data) != "base version\n" {
		t.Errorf("got %q, %v; want the base commit's copy", data, err)
	}
	data, err = ReadFile(ctx, filepath.Join(dir, "ci"), base, "config.yaml", 1000, Options{})
	if err != nil || string(data) != "base version\n" {
		t.Errorf("relative to a subdirectory: %q, %v", data, err)
	}
	if _, err := ReadFile(ctx, dir, base, "ci/new.yaml", 1000, Options{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("file added later: %v, want ErrNotFound", err)
	}
	if _, err := ReadFile(ctx, dir, base, "ci", 1000, Options{}); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("directory: %v, want a not-a-file error", err)
	}
	if d, err := ReadFile(ctx, dir, base, "big.txt", 10, Options{}); err == nil {
		t.Errorf("no error for a file over the limit: %q", d)
	}
	for _, bad := range []string{"", "/etc/passwd", "../x", "a/../../x", "a\x00b"} {
		if _, err := ReadFile(ctx, dir, base, bad, 1000, Options{}); err == nil || !strings.Contains(err.Error(), "invalid path") {
			t.Errorf("path %q: %v", bad, err)
		}
	}
	if _, err := ReadFile(ctx, dir, "--output=x", "ci/config.yaml", 1000, Options{}); err == nil {
		t.Error("unsafe base accepted")
	}
}
