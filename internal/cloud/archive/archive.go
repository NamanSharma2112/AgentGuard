// Package archive extracts the agent files from a repository tarball into
// a temporary directory, treating the archive as hostile.
//
// Only entries the scanner would examine are written: agent files (by
// discovery.IsAgentFile) and symbolic links where agents look for
// instructions (discovery.IsAgentLink), which the scanner reports without
// following. Everything else, which is most of a repository's source, is
// skipped without being written to disk. Writes go through os.Root, so no
// entry name can escape the destination, and the number of entries, the
// bytes written per file and in total are all bounded.
package archive

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"github.com/NamanSharma2112/AgentGuard/internal/discovery"
)

// Limits bound an extraction.
type Limits struct {
	MaxEntries    int   // tar headers examined
	MaxTotalBytes int64 // bytes written to disk
	MaxFileBytes  int64 // bytes kept per file; larger files are truncated to MaxFileBytes+1 so the scanner reports them as too large
	MaxFiles      int   // agent files written
}

// Stats describes an extraction.
type Stats struct {
	Entries      int
	FilesWritten int
	LinksWritten int
	BytesWritten int64
	Skipped      int // unsafe or unsupported entries
}

// Errors for limits.
var (
	ErrTooManyEntries = errors.New("the archive has too many entries")
	ErrTooMuchData    = errors.New("the repository's agent files exceed the extraction size limit")
)

// ExtractAgentFiles reads a gzipped tarball from r and writes the agent
// files into dest, which must be an empty directory. GitHub tarballs put
// everything under one top-level directory, which is stripped.
func ExtractAgentFiles(r io.Reader, dest string, lim Limits) (*Stats, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("not a gzip archive: %w", err)
	}
	defer gz.Close()
	// Bound decompression as well: the compressed size is bounded by the
	// download limit, but a gzip bomb could expand enormously. Tar headers
	// and skipped content still count against this budget.
	budget := lim.MaxTotalBytes*64 + 64<<20
	tr := tar.NewReader(io.LimitReader(gz, budget))

	root, err := os.OpenRoot(dest)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	st := &Stats{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return st, nil
		}
		if err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return st, fmt.Errorf("the archive is truncated or larger than the decompression limit")
			}
			return st, fmt.Errorf("read archive: %w", err)
		}
		st.Entries++
		if st.Entries > lim.MaxEntries {
			return st, ErrTooManyEntries
		}

		name, ok := cleanName(hdr.Name)
		if !ok {
			st.Skipped++
			continue
		}

		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeRegA: //nolint:staticcheck // TypeRegA appears in old archives
			if !discovery.IsAgentFile(name) {
				continue
			}
			if st.FilesWritten >= lim.MaxFiles {
				return st, ErrTooMuchData
			}
			n, err := writeFile(root, dest, name, tr, lim.MaxFileBytes+1)
			if err != nil {
				if errors.Is(err, fs.ErrExist) || errors.Is(err, errUnsafeParent) {
					st.Skipped++ // duplicate entry: keep the first
					continue
				}
				return st, err
			}
			st.FilesWritten++
			st.BytesWritten += n
			if st.BytesWritten > lim.MaxTotalBytes {
				return st, ErrTooMuchData
			}
		case tar.TypeSymlink:
			if !discovery.IsAgentLink(name) {
				continue
			}
			// The link is recreated so the scanner can report it (AG005)
			// exactly as it would in a checkout. The scanner never follows
			// links, and nothing else reads this directory.
			if len(hdr.Linkname) > 4096 {
				st.Skipped++
				continue
			}
			if err := mkdirs(root, dest, path.Dir(name)); err != nil {
				st.Skipped++
				continue
			}
			if err := os.Symlink(hdr.Linkname, joinRoot(dest, name)); err != nil {
				st.Skipped++
				continue
			}
			st.LinksWritten++
		default:
			// Directories are created as needed; hard links, devices,
			// FIFOs and other types are never materialized.
			if hdr.Typeflag != tar.TypeDir && hdr.Typeflag != tar.TypeXGlobalHeader {
				st.Skipped++
			}
		}
	}
}

// cleanName strips GitHub's top-level directory and rejects names that
// are absolute, contain "..", NUL or backslashes, or are too long.
func cleanName(name string) (string, bool) {
	if len(name) > 4096 || strings.ContainsAny(name, "\x00\\") || strings.HasPrefix(name, "/") {
		return "", false
	}
	_, rest, ok := strings.Cut(name, "/")
	if !ok || rest == "" {
		return "", false
	}
	rest = strings.TrimSuffix(rest, "/")
	if strings.HasPrefix(rest, "/") {
		return "", false
	}
	for _, seg := range strings.Split(rest, "/") {
		if seg == ".." || seg == "." || seg == "" {
			return "", false
		}
	}
	return rest, true
}

func joinRoot(dest, name string) string {
	return dest + string(os.PathSeparator) + strings.ReplaceAll(name, "/", string(os.PathSeparator))
}

var errUnsafeParent = errors.New("a parent of the entry is not a plain directory")

// mkdirs creates dir and its parents inside root, and checks that every
// component is a real directory, not a symbolic link planted by an
// earlier entry: os.Symlink, unlike os.Root, would follow such a link.
func mkdirs(root *os.Root, dest, dir string) error {
	if dir == "." || dir == "" {
		return nil
	}
	cur := ""
	for _, seg := range strings.Split(dir, "/") {
		if cur == "" {
			cur = seg
		} else {
			cur += "/" + seg
		}
		if err := root.Mkdir(cur, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return errUnsafeParent
		}
		info, err := os.Lstat(joinRoot(dest, cur))
		if err != nil || !info.IsDir() || info.Mode()&fs.ModeSymlink != 0 {
			return errUnsafeParent
		}
	}
	return nil
}

func writeFile(root *os.Root, dest, name string, r io.Reader, keep int64) (int64, error) {
	if err := mkdirs(root, dest, path.Dir(name)); err != nil {
		return 0, err
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(f, io.LimitReader(r, keep))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return n, err
}
