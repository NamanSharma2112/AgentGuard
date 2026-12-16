// Package reader loads discovered files into memory for analysis.
//
// Every file is treated as untrusted data. The reader only copies bytes into
// memory: it never executes, evaluates, decodes or modifies them, and it
// refuses anything that is not a regular file inside the scan root.
package reader

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"
)

// DefaultMaxFileSize is the default per-file read limit (1 MiB). Agent
// instruction files are small; anything larger is unusual enough to report
// rather than load.
const DefaultMaxFileSize int64 = 1 << 20

var (
	// ErrTooLarge means the file exceeds the reader's size limit.
	ErrTooLarge = errors.New("file exceeds size limit")
	// ErrNotRegular means the path is a symlink, directory, pipe, device or
	// other non-regular file.
	ErrNotRegular = errors.New("not a regular file")
	// ErrChanged means the file was replaced between inspection and opening.
	ErrChanged = errors.New("file changed while being opened")
)

// File is the content of one file plus facts that detection rules need.
type File struct {
	// Path is the path relative to the scan root, exactly as passed to Read.
	Path string
	// Content holds the exact bytes on disk. It is never normalized, so
	// line and column positions computed from it match the real file.
	Content []byte
	// ValidUTF8 reports whether Content is well-formed UTF-8.
	ValidUTF8 bool
	// Binary reports whether Content contains a NUL byte, the same
	// heuristic Git uses. Text rules should not run on binary content.
	Binary bool
}

// Reader reads files beneath a single root directory.
// It is safe for concurrent use.
type Reader struct {
	root    *os.Root
	maxSize int64
}

// Open returns a Reader for files beneath dir. Files larger than maxSize
// bytes are rejected with ErrTooLarge. Call Close when done.
func Open(dir string, maxSize int64) (*Reader, error) {
	if maxSize <= 0 {
		return nil, fmt.Errorf("max file size must be positive, got %d", maxSize)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open root %q: %w", dir, err)
	}
	return &Reader{root: root, maxSize: maxSize}, nil
}

// Close releases the handle on the root directory.
func (r *Reader) Close() error {
	return r.root.Close()
}

// Read returns the contents of the regular file at path, which must be
// relative to the root. Symbolic links are rejected, never followed.
func (r *Reader) Read(path string) (*File, error) {
	// Inspect the path itself before opening it. Opening a symlink would
	// follow it, and opening a named pipe would block until a writer appears.
	before, err := r.root.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("read %q (%s): %w", path, before.Mode().Type(), ErrNotRegular)
	}
	if before.Size() > r.maxSize {
		return nil, fmt.Errorf("read %q (%d bytes, limit %d): %w", path, before.Size(), r.maxSize, ErrTooLarge)
	}

	f, err := r.root.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	defer f.Close()

	// Confirm we opened the same file we inspected; it could have been
	// swapped for a symlink in between.
	after, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if !os.SameFile(before, after) {
		return nil, fmt.Errorf("read %q: %w", path, ErrChanged)
	}

	// The size from Stat is only a hint: the file can grow after the check.
	// Reading at most maxSize+1 bytes bounds memory and detects growth.
	content, err := io.ReadAll(io.LimitReader(f, r.maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if int64(len(content)) > r.maxSize {
		return nil, fmt.Errorf("read %q (over limit %d): %w", path, r.maxSize, ErrTooLarge)
	}

	return &File{
		Path:      path,
		Content:   content,
		ValidUTF8: utf8.Valid(content),
		Binary:    bytes.IndexByte(content, 0) >= 0,
	}, nil
}
