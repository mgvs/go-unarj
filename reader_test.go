package gounarj

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// goldenLicense is the reference content of the LICENSE file in every fixture.
func goldenLicense(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "LICENSE.golden"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	return b
}

func openFixture(t *testing.T, name string) *Reader {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	r, err := NewReader(data)
	if err != nil {
		t.Fatalf("NewReader(%s): %v", name, err)
	}
	return r
}

// TestExtractAllMethods — each fixture holds one LICENSE file compressed with a
// different method; extraction must match the golden byte for byte.
func TestExtractAllMethods(t *testing.T) {
	want := goldenLicense(t)
	cases := []struct {
		file   string
		method int
	}{
		{"stored.arj", mStored},
		{"method1.arj", mMost},
		{"method2.arj", mNormal},
		{"method3.arj", mFaster},
		{"method4.arj", mFastest},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			r := openFixture(t, c.file)
			files := r.Files()
			if len(files) != 1 {
				t.Fatalf("entries: %d, expected 1", len(files))
			}
			f := files[0]
			if f.Name != "LICENSE" {
				t.Errorf("name: %q, expected LICENSE", f.Name)
			}
			if len(f.pieces) != 1 || f.pieces[0].method != c.method {
				t.Errorf("method: %v, expected %d", f.pieces, c.method)
			}
			if f.Size != int64(len(want)) {
				t.Errorf("size: %d, expected %d", f.Size, len(want))
			}
			var buf bytes.Buffer
			if err := r.Extract(f, &buf); err != nil {
				t.Fatalf("Extract: %v", err)
			}
			if !bytes.Equal(buf.Bytes(), want) {
				t.Errorf("content does not match golden (got %d bytes)", buf.Len())
			}
		})
	}
}

// TestWrongCRC — a fixture with a corrupted CRC must produce an ErrCRC.
func TestWrongCRC(t *testing.T) {
	r := openFixture(t, "wrongcrc32.arj")
	files := r.Files()
	if len(files) != 1 {
		t.Fatalf("entries: %d, expected 1", len(files))
	}
	err := r.Extract(files[0], &bytes.Buffer{})
	if err == nil {
		t.Fatal("expected a CRC error, got nil")
	}
}

// TestArchiveName checks reading the archive name from the main header.
func TestArchiveName(t *testing.T) {
	r := openFixture(t, "method1.arj")
	if r.Name() != "method2.arj" {
		t.Errorf("archive name: %q, expected method2.arj", r.Name())
	}
}
