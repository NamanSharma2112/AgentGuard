//go:build unix

package reader

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Opening a named pipe for reading blocks until a writer appears, so a
// careless reader would hang forever on a FIFO planted in a repository.
func TestReadRejectsNamedPipeWithoutBlocking(t *testing.T) {
	r, root := newReader(t, DefaultMaxFileSize, nil)
	if err := syscall.Mkfifo(filepath.Join(root, "AGENTS.md"), 0o644); err != nil {
		t.Skipf("mkfifo not supported here: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := r.Read("AGENTS.md")
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Fatalf("Read() error = %v, want ErrNotRegular", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read() blocked on a named pipe")
	}
}
