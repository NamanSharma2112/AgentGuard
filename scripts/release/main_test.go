package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func fixtureFiles(t *testing.T) []string {
	t.Helper()
	dir := t.TempDir()
	var files []string
	for name, body := range map[string]string{"agentguard": "binary", "LICENSE": "licence", "README.md": "readme"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		files = append(files, p)
	}
	return files
}

func TestArchiveNames(t *testing.T) {
	cases := map[Platform]string{
		{"linux", "amd64"}:   "agentguard_1.2.0_linux_amd64.tar.gz",
		{"darwin", "arm64"}:  "agentguard_1.2.0_darwin_arm64.tar.gz",
		{"windows", "arm64"}: "agentguard_1.2.0_windows_arm64.zip",
	}
	for p, want := range cases {
		if got := p.Archive("1.2.0"); got != want {
			t.Errorf("%v: got %s, want %s", p, got, want)
		}
	}
	if (Platform{"windows", "amd64"}).Exe() != "agentguard.exe" || (Platform{"linux", "amd64"}).Exe() != "agentguard" {
		t.Error("wrong executable names")
	}
}

func TestTarGzIsReproducibleWithFixedOwnersAndModes(t *testing.T) {
	files := fixtureFiles(t)
	mtime := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	a, b := filepath.Join(t.TempDir(), "a.tar.gz"), filepath.Join(t.TempDir(), "b.tar.gz")
	if err := writeTarGz(a, files, mtime); err != nil {
		t.Fatal(err)
	}
	// Reverse the input order and touch the files: output must not change.
	rev := []string{files[2], files[1], files[0]}
	for _, f := range files {
		_ = os.Chtimes(f, time.Now(), time.Now())
	}
	if err := writeTarGz(b, rev, mtime); err != nil {
		t.Fatal(err)
	}
	da, _ := os.ReadFile(a)
	db, _ := os.ReadFile(b)
	if !bytes.Equal(da, db) {
		t.Fatal("tar.gz output differs between runs")
	}
	gz, err := gzip.NewReader(bytes.NewReader(da))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		if h.Uid != 0 || h.Gid != 0 || !h.ModTime.Equal(mtime) || h.Typeflag != tar.TypeReg {
			t.Errorf("%s: uid %d gid %d mtime %v type %c", h.Name, h.Uid, h.Gid, h.ModTime, h.Typeflag)
		}
		want := int64(0o644)
		if h.Name == "agentguard" {
			want = 0o755
		}
		if h.Mode != want {
			t.Errorf("%s: mode %o, want %o", h.Name, h.Mode, want)
		}
	}
	if strings.Join(names, ",") != "LICENSE,README.md,agentguard" {
		t.Errorf("entries %v", names)
	}
}

func TestZipIsReproducible(t *testing.T) {
	files := fixtureFiles(t)
	mtime := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	a, b := filepath.Join(t.TempDir(), "a.zip"), filepath.Join(t.TempDir(), "b.zip")
	if err := writeZip(a, files, mtime); err != nil {
		t.Fatal(err)
	}
	if err := writeZip(b, files, mtime); err != nil {
		t.Fatal(err)
	}
	da, _ := os.ReadFile(a)
	db, _ := os.ReadFile(b)
	if !bytes.Equal(da, db) {
		t.Fatal("zip output differs between runs")
	}
	zr, err := zip.NewReader(bytes.NewReader(da), int64(len(da)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		if strings.ContainsAny(f.Name, `/\`) {
			t.Errorf("entry %q has a directory part", f.Name)
		}
	}
}

func TestSumsFormat(t *testing.T) {
	p := filepath.Join(t.TempDir(), "SHA256SUMS")
	m := Manifest{Version: "1.0.0", Assets: map[string]Asset{
		"b": {Archive: "b.zip", SHA256: strings.Repeat("b", 64)},
		"a": {Archive: "a.tar.gz", SHA256: strings.Repeat("a", 64)},
	}}
	if err := writeSums(p, m); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	want := strings.Repeat("a", 64) + "  a.tar.gz\n" + strings.Repeat("b", 64) + "  b.zip\n"
	if string(got) != want {
		t.Errorf("got %q", got)
	}
}

func TestSelectPlatformsAndVersion(t *testing.T) {
	if ps, err := selectPlatforms(""); err != nil || len(ps) != 6 {
		t.Fatalf("all platforms: %v %v", ps, err)
	}
	if ps, err := selectPlatforms("linux_amd64,windows_arm64"); err != nil || len(ps) != 2 {
		t.Fatalf("subset: %v %v", ps, err)
	}
	if _, err := selectPlatforms("plan9_386"); err == nil {
		t.Error("unknown target accepted")
	}
	for _, v := range []string{"1.2", "v1.2.0", "1.2.0;rm", "1.2.0/../x"} {
		if err := run(v, t.TempDir(), "linux_amd64"); err == nil || !strings.Contains(err.Error(), "semantic version") {
			t.Errorf("version %q accepted: %v", v, err)
		}
	}
}

func TestStageNPMSetsVersionAndKeepsLayout(t *testing.T) {
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "npm", "bin"), 0o755))
	must(os.MkdirAll(filepath.Join(root, "npm", "test"), 0o755))
	var deps []string
	for _, p := range Platforms {
		deps = append(deps, fmt.Sprintf("    %q: \"0.0.0-dev\"", p.NPMPackage()))
	}
	pkg := "{\n  \"name\": \"agentguard\",\n  \"version\": \"0.0.0-dev\",\n  \"files\": [\"bin\", \"checksums.json\"],\n" +
		"  \"optionalDependencies\": {\n" + strings.Join(deps, ",\n") + "\n  },\n  \"engines\": {\"node\": \">=18\"}\n}\n"
	must(os.WriteFile(filepath.Join(root, "npm", "package.json"), []byte(pkg), 0o644))
	must(os.WriteFile(filepath.Join(root, "npm", "README.md"), []byte("readme"), 0o644))
	must(os.WriteFile(filepath.Join(root, "npm", "bin", "agentguard.js"), []byte("js"), 0o755))
	must(os.WriteFile(filepath.Join(root, "npm", "test", "x.test.js"), []byte("test"), 0o644))
	must(os.WriteFile(filepath.Join(root, "LICENSE"), []byte("licence"), 0o644))
	t.Chdir(root)

	out := filepath.Join(root, "dist", "npm")
	must(stageNPM(out, "1.4.2", []byte(`{"version":"1.4.2"}`)))
	got, _ := os.ReadFile(filepath.Join(out, "package.json"))
	if want := strings.ReplaceAll(pkg, "0.0.0-dev", "1.4.2"); string(got) != want {
		t.Errorf("package.json:\n%s", got)
	}
	for _, f := range []string{"README.md", "LICENSE", "checksums.json", "bin/agentguard.js"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	if _, err := os.Stat(filepath.Join(out, "test")); err == nil {
		t.Error("tests were copied into the package")
	}

	// optionalDependencies must match the platform list exactly.
	for _, bad := range []string{
		strings.Replace(pkg, `"agentguard-linux-x64": "0.0.0-dev",`, "", 1),
		strings.Replace(pkg, `"agentguard-linux-x64": "0.0.0-dev"`, `"agentguard-linux-x64": "1.0.0"`, 1),
		strings.Replace(pkg, `"agentguard-linux-x64"`, `"evil-package"`, 1),
		strings.Replace(pkg, `"version": "0.0.0-dev"`, `"version": "1.0.0"`, 1),
	} {
		must(os.WriteFile(filepath.Join(root, "npm", "package.json"), []byte(bad), 0o644))
		if err := stageNPM(filepath.Join(t.TempDir(), "npm"), "1.4.2", nil); err == nil {
			t.Errorf("accepted package.json:\n%s", bad)
		}
	}
}

func TestPlatformPackage(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "LICENSE"), []byte("licence"), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "agentguard.exe")
	if err := os.WriteFile(bin, []byte("MZ"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	p := Platform{"windows", "arm64"}
	dir := filepath.Join(root, "out", p.NPMPackage())
	if err := stagePlatformPackage(dir, p, "1.4.2", bin); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "package.json"))
	var pkg platformPackage
	if err := json.Unmarshal(raw, &pkg); err != nil {
		t.Fatal(err)
	}
	if pkg.Name != "agentguard-win32-arm64" || pkg.Version != "1.4.2" || pkg.OS[0] != "win32" || pkg.CPU[0] != "arm64" {
		t.Errorf("package.json: %+v", pkg)
	}
	if strings.Contains(string(raw), `"scripts"`) || strings.Contains(string(raw), `"bin"`+":") {
		t.Error("platform package must have no scripts and no bin entry")
	}
	if data, _ := os.ReadFile(filepath.Join(dir, "bin", "agentguard.exe")); string(data) != "MZ" {
		t.Error("binary not copied")
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(filepath.Join(dir, "bin", "agentguard.exe")); st.Mode().Perm() != 0o755 {
			t.Errorf("binary mode %v", st.Mode())
		}
	}
}
