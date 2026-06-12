package gounarj

import (
	"bytes"
	"os"
	"testing"
)

// TestSymlinks — symtest.arj contains regular files and symbolic links (UNIX
// special files, ARJT_UXSPECIAL). We check both the link targets and the file
// contents.
func TestSymlinks(t *testing.T) {
	r := openVols(t, "symtest.arj")

	wantLinks := map[string]string{
		"rel_link": "file.txt",
		"abs_link": "/etc/hostname",
		"dir_link": "sub",
	}
	gotLinks := map[string]string{}
	for _, f := range r.Files() {
		if f.IsSymlink() {
			gotLinks[f.Name] = f.LinkTarget
		}
	}
	for name, want := range wantLinks {
		if gotLinks[name] != want {
			t.Errorf("symlink %s → %q, expected %q", name, gotLinks[name], want)
		}
	}
	if len(gotLinks) != len(wantLinks) {
		t.Errorf("symlinks: %d, expected %d (%v)", len(gotLinks), len(wantLinks), gotLinks)
	}

	// regular files alongside symlinks extract normally
	wantFiles := map[string]string{
		"file.txt":      "sx_file.txt.golden",
		"script.sh":     "sx_script.sh.golden",
		"sub/inner.txt": "sx_inner.txt.golden",
	}
	for name, golden := range wantFiles {
		got := extractByName(t, r, name)
		want, _ := os.ReadFile("testdata/" + golden)
		if !bytes.Equal(got, want) {
			t.Errorf("%s did not match golden", name)
		}
	}

	// script.sh permissions — the executable bit is preserved (unix host)
	for _, f := range r.Files() {
		if f.Name == "script.sh" && f.Mode&0o111 == 0 {
			t.Errorf("script.sh: expected the executable bit, mode=%o", f.Mode)
		}
	}
}
