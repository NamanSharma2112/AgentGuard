package archive

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type entry struct {
	name, body, link string
	typ              byte
}

func build(t *testing.T, entries []entry) *bytes.Reader {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o644, Size: int64(len(e.body)), Linkname: e.link}
		if typ != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	gz.Close()
	return bytes.NewReader(buf.Bytes())
}

var lim = Limits{MaxEntries: 1000, MaxTotalBytes: 1 << 20, MaxFileBytes: 1024, MaxFiles: 100}

func TestExtractsOnlyAgentFiles(t *testing.T) {
	dest := t.TempDir()
	st, err := ExtractAgentFiles(build(t, []entry{
		{name: "repo-abc/", typ: tar.TypeDir},
		{name: "repo-abc/AGENTS.md", body: "agents"},
		{name: "repo-abc/src/main.go", body: "package main"},
		{name: "repo-abc/.cursor/rules/a.mdc", body: "rule"},
		{name: "repo-abc/docs/CLAUDE.md", body: "claude"},
		{name: "repo-abc/package.json", body: "{}"},
	}), dest, lim)
	if err != nil {
		t.Fatal(err)
	}
	if st.FilesWritten != 3 {
		t.Fatalf("wrote %d files, want 3", st.FilesWritten)
	}
	for _, p := range []string{"AGENTS.md", ".cursor/rules/a.mdc", "docs/CLAUDE.md"} {
		if _, err := os.Stat(filepath.Join(dest, p)); err != nil {
			t.Errorf("%s not extracted: %v", p, err)
		}
	}
	for _, p := range []string{"src/main.go", "package.json"} {
		if _, err := os.Stat(filepath.Join(dest, p)); err == nil {
			t.Errorf("%s (not an agent file) was written to disk", p)
		}
	}
}

func TestRejectsTraversalAndUnsafeEntries(t *testing.T) {
	parent := t.TempDir()
	dest := filepath.Join(parent, "out")
	os.Mkdir(dest, 0o700)
	st, err := ExtractAgentFiles(build(t, []entry{
		{name: "repo/../../AGENTS.md", body: "escape"},
		{name: "/abs/AGENTS.md", body: "abs"},
		{name: "repo/a/../../CLAUDE.md", body: "x"},
		{name: "repo/dev/AGENTS.md", typ: tar.TypeChar},
		{name: "repo/hard/AGENTS.md", typ: tar.TypeLink, link: "repo/x"},
		{name: "repo/back\\slash/AGENTS.md", body: "x"},
	}), dest, lim)
	if err != nil {
		t.Fatal(err)
	}
	if st.FilesWritten != 0 || st.Skipped != 6 {
		t.Fatalf("stats = %+v, want nothing written and 6 skipped", st)
	}
	if _, err := os.Stat(filepath.Join(parent, "AGENTS.md")); err == nil {
		t.Fatal("an entry escaped the destination")
	}
}

func TestSymlinkCannotRedirectWrites(t *testing.T) {
	parent := t.TempDir()
	outside := filepath.Join(parent, "outside")
	os.Mkdir(outside, 0o700)
	dest := filepath.Join(parent, "out")
	os.Mkdir(dest, 0o700)
	st, err := ExtractAgentFiles(build(t, []entry{
		{name: "repo/.claude", typ: tar.TypeSymlink, link: outside},
		{name: "repo/.claude/rules/x.md", body: "through the link"},
		{name: "repo/.claude/skills/SKILL.md", typ: tar.TypeSymlink, link: "/etc/passwd"},
	}), dest, lim)
	if err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("wrote through a symlink into %s: %v", outside, entries)
	}
	if st.LinksWritten != 1 {
		t.Fatalf("stats = %+v; the agent link itself should be kept for the scanner to report", st)
	}
	if fi, err := os.Lstat(filepath.Join(dest, ".claude")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf(".claude should be recreated as a link: %v", err)
	}
}

func TestLimits(t *testing.T) {
	big := strings.Repeat("A", 5000)
	dest := t.TempDir()
	if _, err := ExtractAgentFiles(build(t, []entry{{name: "r/AGENTS.md", body: big}}), dest, lim); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dest, "AGENTS.md"))
	if len(data) != int(lim.MaxFileBytes)+1 {
		t.Fatalf("oversized file kept %d bytes, want %d so the scanner reports it as too large", len(data), lim.MaxFileBytes+1)
	}

	var many []entry
	for i := 0; i < 20; i++ {
		many = append(many, entry{name: "r/f" + strings.Repeat("x", i) + ".txt", body: "x"})
	}
	if _, err := ExtractAgentFiles(build(t, many), t.TempDir(), Limits{MaxEntries: 10, MaxTotalBytes: 1 << 20, MaxFileBytes: 10, MaxFiles: 10}); !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("entry limit: %v", err)
	}

	var heavy []entry
	for i := 0; i < 10; i++ {
		heavy = append(heavy, entry{name: "r/d" + strings.Repeat("y", i) + "/AGENTS.md", body: strings.Repeat("z", 900)})
	}
	if _, err := ExtractAgentFiles(build(t, heavy), t.TempDir(), Limits{MaxEntries: 100, MaxTotalBytes: 2000, MaxFileBytes: 1000, MaxFiles: 100}); !errors.Is(err, ErrTooMuchData) {
		t.Fatalf("total size limit: %v", err)
	}

	if _, err := ExtractAgentFiles(bytes.NewReader([]byte("not gzip")), t.TempDir(), lim); err == nil {
		t.Fatal("accepted a non-gzip archive")
	}
}

func TestGzipBombIsBounded(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	size := int64(200 << 20)
	tw.WriteHeader(&tar.Header{Name: "r/blob.bin", Typeflag: tar.TypeReg, Mode: 0o644, Size: size})
	chunk := make([]byte, 1<<20)
	for i := int64(0); i < size>>20; i++ {
		tw.Write(chunk)
	}
	tw.Close()
	gz.Close()
	_, err := ExtractAgentFiles(bytes.NewReader(buf.Bytes()), t.TempDir(), Limits{MaxEntries: 10, MaxTotalBytes: 1 << 20, MaxFileBytes: 1024, MaxFiles: 10})
	if err == nil {
		t.Fatal("a 200 MiB decompressed archive was read past the decompression budget")
	}
}
