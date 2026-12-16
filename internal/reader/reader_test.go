package reader

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

const mib = 1 << 20

// newReader writes files (name -> content) under a fresh root and opens a
// Reader on it with the given size limit.
func newReader(t *testing.T, maxSize int64, files map[string]string) (*Reader, string) {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r, err := Open(root, maxSize)
	if err != nil {
		t.Fatalf("Open(%q) error = %v", root, err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r, root
}

func TestReadPreservesExactBytes(t *testing.T) {
	// BOM, CRLF, tab, multilingual text and an invisible character must all
	// survive untouched so later line/column positions are accurate.
	content := "\ufeffLine one\r\n\t\u3053\u3093\u306b\u3061\u306f\u200b\r\n"
	r, _ := newReader(t, DefaultMaxFileSize, map[string]string{"AGENTS.md": content})

	f, err := r.Read("AGENTS.md")
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if !bytes.Equal(f.Content, []byte(content)) {
		t.Errorf("Content = %q, want %q", f.Content, content)
	}
	if f.Path != "AGENTS.md" || !f.ValidUTF8 || f.Binary {
		t.Errorf("got Path=%q ValidUTF8=%v Binary=%v, want AGENTS.md true false", f.Path, f.ValidUTF8, f.Binary)
	}
}

func TestReadNestedPath(t *testing.T) {
	r, _ := newReader(t, DefaultMaxFileSize, map[string]string{".cursor/rules/a.mdc": "rule"})

	f, err := r.Read(filepath.FromSlash(".cursor/rules/a.mdc"))
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if string(f.Content) != "rule" {
		t.Errorf("Content = %q, want %q", f.Content, "rule")
	}
}

func TestReadEmptyFile(t *testing.T) {
	r, _ := newReader(t, DefaultMaxFileSize, map[string]string{"CLAUDE.md": ""})

	f, err := r.Read("CLAUDE.md")
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if len(f.Content) != 0 || !f.ValidUTF8 || f.Binary {
		t.Errorf("got len=%d ValidUTF8=%v Binary=%v, want 0 true false", len(f.Content), f.ValidUTF8, f.Binary)
	}
}

func TestReadSizeLimit(t *testing.T) {
	const limit = 16
	tests := []struct {
		name    string
		size    int
		wantErr bool
	}{
		{"below limit", limit - 1, false},
		{"exactly limit", limit, false},
		{"one byte over", limit + 1, true},
		{"far over", limit * 1000, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := newReader(t, limit, map[string]string{"AGENTS.md": string(bytes.Repeat([]byte("a"), tc.size))})

			f, err := r.Read("AGENTS.md")
			if tc.wantErr {
				if !errors.Is(err, ErrTooLarge) {
					t.Fatalf("Read() error = %v, want ErrTooLarge", err)
				}
				if f != nil {
					t.Errorf("Read() file = non-nil, want nil on error")
				}
				return
			}
			if err != nil {
				t.Fatalf("Read() error = %v", err)
			}
			if len(f.Content) != tc.size {
				t.Errorf("len(Content) = %d, want %d", len(f.Content), tc.size)
			}
		})
	}
}

// A huge file must be rejected without loading it: a hostile repository
// could otherwise exhaust memory. The file is sparse, so it costs no disk.
func TestReadBoundsMemoryForHugeFiles(t *testing.T) {
	r, root := newReader(t, 1024, map[string]string{"AGENTS.md": ""})
	if err := os.Truncate(filepath.Join(root, "AGENTS.md"), 64*mib); err != nil {
		t.Fatal(err)
	}

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := r.Read("AGENTS.md")
	runtime.ReadMemStats(&after)

	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Read() error = %v, want ErrTooLarge", err)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > mib {
		t.Errorf("Read() allocated %d bytes for a rejected file, want under %d", allocated, mib)
	}
}

func TestReadBinaryContent(t *testing.T) {
	r, _ := newReader(t, DefaultMaxFileSize, map[string]string{"SKILL.md": "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"})

	f, err := r.Read("SKILL.md")
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if !f.Binary {
		t.Error("Binary = false, want true for content containing NUL bytes")
	}
}

func TestReadInvalidUTF8(t *testing.T) {
	r, _ := newReader(t, DefaultMaxFileSize, map[string]string{"AGENTS.md": "ok \xff\xfe bad"})

	f, err := r.Read("AGENTS.md")
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if f.ValidUTF8 {
		t.Error("ValidUTF8 = true, want false")
	}
	if f.Binary {
		t.Error("Binary = true, want false: invalid UTF-8 alone is not binary")
	}
}

func TestReadMissingFile(t *testing.T) {
	r, _ := newReader(t, DefaultMaxFileSize, nil)

	if _, err := r.Read("AGENTS.md"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Read() error = %v, want fs.ErrNotExist", err)
	}
}

func TestReadRejectsDirectory(t *testing.T) {
	r, _ := newReader(t, DefaultMaxFileSize, map[string]string{"AGENTS.md/inner.txt": "x"})

	if _, err := r.Read("AGENTS.md"); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("Read() error = %v, want ErrNotRegular", err)
	}
}

func TestReadRejectsSymlinks(t *testing.T) {
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("TOKEN=abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, root := newReader(t, DefaultMaxFileSize, map[string]string{"AGENTS.md": "real"})

	links := map[string]string{
		"inside.md":  "AGENTS.md", // stays inside the root
		"outside.md": secret,      // escapes the root
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Skipf("symlinks not supported here: %v", err)
		}
	}
	for name := range links {
		t.Run(name, func(t *testing.T) {
			f, err := r.Read(name)
			if !errors.Is(err, ErrNotRegular) {
				t.Fatalf("Read(%q) error = %v, want ErrNotRegular", name, err)
			}
			if f != nil {
				t.Errorf("Read(%q) returned content %q, want nil", name, f.Content)
			}
		})
	}
}

func TestReadRejectsPathsOutsideRoot(t *testing.T) {
	parent := t.TempDir()
	if err := os.WriteFile(filepath.Join(parent, "secret.txt"), []byte("TOKEN=abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(parent, "repo")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	r, err := Open(root, DefaultMaxFileSize)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	for _, name := range []string{"../secret.txt", filepath.Join(parent, "secret.txt")} {
		if f, err := r.Read(name); err == nil {
			t.Errorf("Read(%q) = %q, want an error for a path outside the root", name, f.Content)
		}
	}
}

func TestReadPermissionDenied(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a non-root Unix user for permission bits to apply")
	}
	r, root := newReader(t, DefaultMaxFileSize, map[string]string{"AGENTS.md": "x"})
	if err := os.Chmod(filepath.Join(root, "AGENTS.md"), 0o000); err != nil {
		t.Fatal(err)
	}

	if _, err := r.Read("AGENTS.md"); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("Read() error = %v, want fs.ErrPermission", err)
	}
}

func TestReadDoesNotModifyFile(t *testing.T) {
	const content = "do not touch"
	r, root := newReader(t, DefaultMaxFileSize, map[string]string{"AGENTS.md": content})
	path := filepath.Join(root, "AGENTS.md")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := r.Read("AGENTS.md"); err != nil {
		t.Fatalf("Read() error = %v", err)
	}

	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != content || !after.ModTime().Equal(before.ModTime()) || after.Mode() != before.Mode() {
		t.Error("file content, modification time or mode changed after Read")
	}
}

func TestOpenValidation(t *testing.T) {
	if _, err := Open(t.TempDir(), 0); err == nil {
		t.Error("Open with max size 0: error = nil, want an error")
	}
	if _, err := Open(filepath.Join(t.TempDir(), "missing"), DefaultMaxFileSize); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Open on missing root: error = %v, want fs.ErrNotExist", err)
	}
}
