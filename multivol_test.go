package gounarj

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func readGolden(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return b
}

func extractByName(t *testing.T, r *Reader, name string) []byte {
	t.Helper()
	for _, f := range r.Files() {
		if f.Name == name {
			got, err := r.ExtractBytes(f)
			if err != nil {
				t.Fatalf("ExtractBytes(%s): %v", name, err)
			}
			return got
		}
	}
	t.Fatalf("entry %q not found; have: %v", name, fileNames(r))
	return nil
}

func fileNames(r *Reader) []string {
	var n []string
	for _, f := range r.Files() {
		n = append(n, f.Name)
	}
	return n
}

func openVols(t *testing.T, names ...string) *Reader {
	t.Helper()
	var vols [][]byte
	for _, n := range names {
		vols = append(vols, readGolden(t, n))
	}
	r, err := NewMultiReader(vols)
	if err != nil {
		t.Fatalf("NewMultiReader(%v): %v", names, err)
	}
	return r
}

// TestMultiVolume_StoredSplit — big.bin (stored) is split across three volumes.
func TestMultiVolume_StoredSplit(t *testing.T) {
	r := openVols(t, "multi.arj", "multi.a01", "multi.a02")
	want := readGolden(t, "big.bin.golden")
	got := extractByName(t, r, "big.bin")
	if !bytes.Equal(got, want) {
		t.Errorf("big.bin: %d bytes, expected %d", len(got), len(want))
	}
	// the last volume holds whole LICENSE and hello.txt files
	if !bytes.Equal(extractByName(t, r, "LICENSE"), readGolden(t, "LICENSE.golden")) {
		t.Error("LICENSE from the multi-volume set did not match")
	}
}

// TestMultiVolume_CompressedSplit — bigtext.dat (method 1) is split across two
// volumes, each piece compressed independently.
func TestMultiVolume_CompressedSplit(t *testing.T) {
	r := openVols(t, "msplit.arj", "msplit.a01")
	want := readGolden(t, "bigtext.golden")
	got := extractByName(t, r, "bigtext.dat")
	if !bytes.Equal(got, want) {
		t.Errorf("bigtext.dat: %d bytes, expected %d", len(got), len(want))
	}
}

// TestEncrypted — enc.arj is password-encrypted (legacy garble v1).
func TestEncrypted(t *testing.T) {
	r := openVols(t, "enc.arj")
	if !r.HasEncrypted() {
		t.Fatal("HasEncrypted = false, expected true")
	}
	// without a password — an error
	for _, f := range r.Files() {
		if f.Name == "hello.txt" {
			if _, err := r.ExtractBytes(f); err != ErrEncrypted {
				t.Errorf("without password: err=%v, expected ErrEncrypted", err)
			}
		}
	}
	r.SetPassword("Secret123")
	cases := map[string]string{
		"hello.txt":      "hello.txt.golden",
		"LICENSE":        "LICENSE.golden",
		"repeat.txt":     "repeat.txt.golden",
		"sub/nested.txt": "nested.txt.golden",
	}
	for name, golden := range cases {
		got := extractByName(t, r, name)
		if !bytes.Equal(got, readGolden(t, golden)) {
			t.Errorf("%s: decrypted output did not match golden (%d bytes)", name, len(got))
		}
	}
}

// TestWrongPassword — a wrong password breaks the CRC.
func TestWrongPassword(t *testing.T) {
	r := openVols(t, "enc.arj")
	r.SetPassword("wrong")
	for _, f := range r.Files() {
		if f.Name == "LICENSE" {
			if _, err := r.ExtractBytes(f); err == nil {
				t.Error("wrong password: expected an error, got nil")
			}
		}
	}
}

// TestTree — a nested directory tree.
func TestTree(t *testing.T) {
	r := openVols(t, "tree.arj")
	got := extractByName(t, r, "sub/nested.txt")
	if !bytes.Equal(got, readGolden(t, "nested.txt.golden")) {
		t.Error("sub/nested.txt did not match")
	}
}
