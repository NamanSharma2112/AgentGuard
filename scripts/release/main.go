// Command release builds AgentGuard's release assets:
//
//	go run ./scripts/release -version 1.2.0 -out dist
//
// For each supported platform it cross-compiles cmd/agentguard and packs
// the binary, LICENSE and README.md into an archive (.zip for Windows,
// .tar.gz elsewhere). It then writes:
//
//   - SHA256SUMS: one "<sha256>  <archive>" line per archive, the format
//     sha256sum -c and shasum -a 256 -c read;
//   - checksums.json: the same hashes plus each binary's own hash, which
//     the npm package embeds so it can verify what it downloads and what it
//     later runs from its cache;
//   - npm/: a copy of the npm package with the version and checksums.json
//     filled in, ready for "npm pack" or "npm publish";
//   - npm-platforms/agentguard-<os>-<cpu>/: one npm package per platform
//     holding that platform's binary. The main package lists them as
//     optionalDependencies, so npm installs only the one for the machine.
//
// Archives are reproducible: entries are sorted, owned by 0:0 and dated
// SOURCE_DATE_EPOCH (or 2000-01-01), so the same source and Go version
// produce byte-identical files that anyone can rebuild and compare.
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Platform is one release target.
type Platform struct {
	OS, Arch string
}

// Platforms are the targets every release builds. Each is smoke-tested on a
// native runner by .github/workflows/release.yml before a release is made.
var Platforms = []Platform{
	{"linux", "amd64"}, {"linux", "arm64"},
	{"darwin", "amd64"}, {"darwin", "arm64"},
	{"windows", "amd64"}, {"windows", "arm64"},
}

// Exe is the binary's name on p.
func (p Platform) Exe() string {
	if p.OS == "windows" {
		return "agentguard.exe"
	}
	return "agentguard"
}

// NodeOS and NodeCPU are p's names in Node (process.platform, process.arch)
// and in package.json "os" and "cpu" fields.
func (p Platform) NodeOS() string {
	if p.OS == "windows" {
		return "win32"
	}
	return p.OS
}

func (p Platform) NodeCPU() string {
	if p.Arch == "amd64" {
		return "x64"
	}
	return p.Arch
}

// NPMPackage is the name of the npm package that carries p's binary.
func (p Platform) NPMPackage() string {
	return "agentguard-" + p.NodeOS() + "-" + p.NodeCPU()
}

// Archive is the file name of p's archive for version.
func (p Platform) Archive(version string) string {
	ext := ".tar.gz"
	if p.OS == "windows" {
		ext = ".zip"
	}
	return fmt.Sprintf("agentguard_%s_%s_%s%s", version, p.OS, p.Arch, ext)
}

// Asset describes one archive in checksums.json.
type Asset struct {
	Archive      string `json:"archive"`
	SHA256       string `json:"sha256"`
	Binary       string `json:"binary"`
	BinarySHA256 string `json:"binarySha256"`
}

// Manifest is checksums.json.
type Manifest struct {
	Version string           `json:"version"`
	Assets  map[string]Asset `json:"assets"` // key: "<os>_<arch>"
}

var versionFormat = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?$`)

func main() {
	version := flag.String("version", "", "version to build, such as 1.2.0 (no leading v)")
	out := flag.String("out", "dist", "output directory; it must not exist or be empty")
	only := flag.String("only", "", "build only these comma-separated os_arch targets (for local testing)")
	flag.Parse()
	if err := run(*version, *out, *only); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func run(version, out, only string) error {
	if !versionFormat.MatchString(version) {
		return fmt.Errorf("-version %q is not a semantic version such as 1.2.0", version)
	}
	if entries, err := os.ReadDir(out); err == nil && len(entries) > 0 {
		return fmt.Errorf("%s is not empty", out)
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	mtime, err := sourceDate()
	if err != nil {
		return err
	}
	targets, err := selectPlatforms(only)
	if err != nil {
		return err
	}

	manifest := Manifest{Version: version, Assets: map[string]Asset{}}
	extra := []string{"LICENSE", "README.md"}
	for _, p := range targets {
		bin := filepath.Join(out, "build", p.OS+"_"+p.Arch, p.Exe())
		fmt.Fprintf(os.Stderr, "building %s/%s\n", p.OS, p.Arch)
		if err := build(p, version, bin); err != nil {
			return err
		}
		if err := stagePlatformPackage(filepath.Join(out, "npm-platforms", p.NPMPackage()), p, version, bin); err != nil {
			return fmt.Errorf("stage %s: %w", p.NPMPackage(), err)
		}
		archive := filepath.Join(out, p.Archive(version))
		files := append([]string{bin}, extra...)
		if p.OS == "windows" {
			err = writeZip(archive, files, mtime)
		} else {
			err = writeTarGz(archive, files, mtime)
		}
		if err != nil {
			return fmt.Errorf("pack %s: %w", archive, err)
		}
		a, err := hashFile(archive)
		if err != nil {
			return err
		}
		b, err := hashFile(bin)
		if err != nil {
			return err
		}
		manifest.Assets[p.OS+"_"+p.Arch] = Asset{Archive: p.Archive(version), SHA256: a, Binary: p.Exe(), BinarySHA256: b}
	}
	if err := os.RemoveAll(filepath.Join(out, "build")); err != nil {
		return err
	}
	if err := writeSums(filepath.Join(out, "SHA256SUMS"), manifest); err != nil {
		return err
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "checksums.json"), append(data, '\n'), 0o644); err != nil {
		return err
	}
	return stageNPM(filepath.Join(out, "npm"), version, data)
}

func selectPlatforms(only string) ([]Platform, error) {
	if only == "" {
		return Platforms, nil
	}
	var out []Platform
	for _, name := range strings.Split(only, ",") {
		found := false
		for _, p := range Platforms {
			if p.OS+"_"+p.Arch == name {
				out, found = append(out, p), true
			}
		}
		if !found {
			return nil, fmt.Errorf("unknown target %q", name)
		}
	}
	return out, nil
}

// sourceDate is the time stamped on archive entries.
func sourceDate() (time.Time, error) {
	if s := os.Getenv("SOURCE_DATE_EPOCH"); s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return time.Time{}, fmt.Errorf("SOURCE_DATE_EPOCH %q: %w", s, err)
		}
		return time.Unix(n, 0).UTC(), nil
	}
	return time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), nil
}

func build(p Platform, version, dest string) error {
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false",
		"-ldflags", "-s -w -buildid= -X github.com/NamanSharma2112/AgentGuard/internal/cli.version="+version,
		"-o", dest, "./cmd/agentguard")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+p.OS, "GOARCH="+p.Arch)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("build %s/%s: %w", p.OS, p.Arch, err)
	}
	return nil
}

// writeTarGz packs files (stored under their base names) into a gzip'd tar.
func writeTarGz(path string, files []string, mtime time.Time) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewWriterLevel(f, gzip.BestCompression)
	if err != nil {
		return err
	}
	gz.ModTime = mtime // the gzip header has a date too
	tw := tar.NewWriter(gz)
	for _, src := range sorted(files) {
		data, mode, err := readEntry(src)
		if err != nil {
			return err
		}
		hdr := &tar.Header{
			Name: filepath.Base(src), Mode: int64(mode), Size: int64(len(data)),
			ModTime: mtime, Typeflag: tar.TypeReg, Format: tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	return f.Close()
}

// writeZip packs files (stored under their base names) into a zip.
func writeZip(path string, files []string, mtime time.Time) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for _, src := range sorted(files) {
		data, mode, err := readEntry(src)
		if err != nil {
			return err
		}
		hdr := &zip.FileHeader{Name: filepath.Base(src), Method: zip.Deflate, Modified: mtime}
		hdr.SetMode(mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return f.Close()
}

// readEntry reads a file to archive, with 0755 for the binary and 0644 for
// the rest.
func readEntry(path string) ([]byte, fs.FileMode, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	mode := fs.FileMode(0o644)
	if b := filepath.Base(path); b == "agentguard" || b == "agentguard.exe" {
		mode = 0o755
	}
	return data, mode, nil
}

func sorted(files []string) []string {
	out := append([]string(nil), files...)
	sort.Slice(out, func(i, j int) bool { return filepath.Base(out[i]) < filepath.Base(out[j]) })
	return out
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeSums(path string, m Manifest) error {
	var lines []string
	for _, a := range m.Assets {
		lines = append(lines, a.SHA256+"  "+a.Archive)
	}
	sort.Strings(lines)
	return os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

// stageNPM copies the npm package into dir with its version set and the
// checksums embedded. Only the files the package publishes are copied.
// devVersion is the placeholder version in the checkout's npm/package.json.
const devVersion = "0.0.0-dev"

func sortedKeys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// platformPackage is the package.json of a per-platform npm package.
type platformPackage struct {
	Name            string            `json:"name"`
	Version         string            `json:"version"`
	Description     string            `json:"description"`
	Homepage        string            `json:"homepage"`
	Repository      map[string]string `json:"repository"`
	License         string            `json:"license"`
	OS              []string          `json:"os"`
	CPU             []string          `json:"cpu"`
	Files           []string          `json:"files"`
	PreferUnplugged bool              `json:"preferUnplugged"`
}

// stagePlatformPackage writes the npm package that carries p's binary.
func stagePlatformPackage(dir string, p Platform, version, bin string) error {
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		return err
	}
	data, err := os.ReadFile(bin)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "bin", p.Exe()), data, 0o755); err != nil {
		return err
	}
	pkg := platformPackage{
		Name:        p.NPMPackage(),
		Version:     version,
		Description: fmt.Sprintf("The AgentGuard binary for %s %s. Install the \"agentguard\" package, which uses this one.", p.NodeOS(), p.NodeCPU()),
		Homepage:    "https://github.com/NamanSharma2112/AgentGuard#readme",
		Repository: map[string]string{
			"type": "git", "url": "git+https://github.com/NamanSharma2112/AgentGuard.git",
		},
		License:         "Apache-2.0",
		OS:              []string{p.NodeOS()},
		CPU:             []string{p.NodeCPU()},
		Files:           []string{"bin"},
		PreferUnplugged: true,
	}
	js, err := json.MarshalIndent(pkg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "package.json"), append(js, '\n'), 0o644); err != nil {
		return err
	}
	readme := fmt.Sprintf("# %s\n\nThe [AgentGuard](https://github.com/NamanSharma2112/AgentGuard) binary for %s %s.\n\n"+
		"Don't install this package directly. Install `agentguard`, which depends on it and checks this binary's SHA-256 before running it:\n\n"+
		"```bash\nnpm install -g agentguard\n```\n", p.NPMPackage(), p.NodeOS(), p.NodeCPU())
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte(readme), 0o644); err != nil {
		return err
	}
	return copyTree("LICENSE", filepath.Join(dir, "LICENSE"))
}

func stageNPM(dir, version string, checksums []byte) error {
	src := "npm"
	pkgPath := filepath.Join(src, "package.json")
	raw, err := os.ReadFile(pkgPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", pkgPath, err)
	}
	var pkg struct {
		Version  string            `json:"version"`
		Files    []string          `json:"files"`
		Optional map[string]string `json:"optionalDependencies"`
	}
	if err := json.Unmarshal(raw, &pkg); err != nil {
		return fmt.Errorf("%s: %w", pkgPath, err)
	}
	if len(pkg.Files) == 0 {
		return errors.New("npm/package.json must list its files")
	}
	if pkg.Version != devVersion {
		return fmt.Errorf("npm/package.json version must be %q, got %q", devVersion, pkg.Version)
	}
	// optionalDependencies must name exactly the platform packages.
	want := map[string]bool{}
	for _, p := range Platforms {
		want[p.NPMPackage()] = true
	}
	for name, v := range pkg.Optional {
		if !want[name] || v != devVersion {
			return fmt.Errorf("npm/package.json: unexpected optional dependency %s@%s", name, v)
		}
		delete(want, name)
	}
	if len(want) > 0 {
		return fmt.Errorf("npm/package.json: optionalDependencies is missing %v", sortedKeys(want))
	}
	// Set the versions by editing the text, so key order and layout stay.
	out := []byte(strings.ReplaceAll(string(raw), `"`+devVersion+`"`, strconv.Quote(version)))
	for _, rel := range append([]string{"README.md"}, pkg.Files...) {
		if rel == "checksums.json" {
			continue
		}
		if err := copyTree(filepath.Join(src, rel), filepath.Join(dir, rel)); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "package.json"), out, 0o644); err != nil {
		return err
	}
	if err := copyTree("LICENSE", filepath.Join(dir, "LICENSE")); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "checksums.json"), append(checksums, '\n'), 0o644)
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, info.Mode().Perm())
	})
}
