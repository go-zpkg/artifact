package artifact

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"testing"
)

// Entries that carry no file bytes (directories, symlinks, empty files) cost an
// inode each and are invisible to the byte budget: 5000 of each extracted under
// a 1-byte budget with a nil error before the entry bound existed.
func TestExtractLimitsEntryCountRefused(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i := 0; i < 5000; i++ {
		if err := tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("d%d/", i), Mode: 0o755, Typeflag: tar.TypeDir}); err != nil {
			t.Fatal(err)
		}
		if err := tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("f%d", i), Mode: 0o644, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()

	old := maxExtractEntries
	maxExtractEntries = 100
	defer func() { maxExtractEntries = old }()

	dest := t.TempDir()
	err := Extract(tar.NewReader(bytes.NewReader(raw)), dest, 0)
	if !errors.Is(err, ErrExtractTooManyEntries) {
		t.Fatalf("Extract err = %v, want ErrExtractTooManyEntries", err)
	}
	// Refused at the 101st header: nothing past the bound was created.
	if n := countEntries(t, dest); n > 100 {
		t.Fatalf("%d entries on disk, bound is 100", n)
	}
}

func countEntries(t *testing.T, dir string) int {
	t.Helper()
	n := 0
	err := filepath.WalkDir(dir, func(string, fs.DirEntry, error) error { n++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	return n - 1 // the root itself
}

// A caller can lower the ceilings and never raise them.
func TestExtractLimitsCallerLowersCeiling(t *testing.T) {
	tarOf := func() *tar.Reader {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		body := bytes.Repeat([]byte{'x'}, 2<<10)
		for _, n := range []string{"a", "b"} {
			if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(body); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		return tar.NewReader(bytes.NewReader(buf.Bytes()))
	}

	t.Run("bytes lowered", func(t *testing.T) {
		dest := t.TempDir()
		err := ExtractWithLimits(tarOf(), dest, 0, ExtractLimits{MaxBytes: 1 << 10})
		if !errors.Is(err, ErrExtractTooLarge) {
			t.Fatalf("err = %v, want ErrExtractTooLarge", err)
		}
		if n := dirBytes(t, dest); n != 0 {
			t.Fatalf("%d bytes on disk, the first 2 KiB entry exceeds 1 KiB", n)
		}
	})
	t.Run("entries lowered", func(t *testing.T) {
		err := ExtractWithLimits(tarOf(), t.TempDir(), 0, ExtractLimits{MaxEntries: 1})
		if !errors.Is(err, ErrExtractTooManyEntries) {
			t.Fatalf("err = %v, want ErrExtractTooManyEntries", err)
		}
	})
	t.Run("raising is ignored", func(t *testing.T) {
		old := maxExtractBytes
		maxExtractBytes = 1 << 10
		defer func() { maxExtractBytes = old }()
		err := ExtractWithLimits(tarOf(), t.TempDir(), 0, ExtractLimits{MaxBytes: 1 << 40})
		if !errors.Is(err, ErrExtractTooLarge) {
			t.Fatalf("err = %v, a limit above the ceiling must not raise it", err)
		}
	})
	t.Run("zero means the ceiling", func(t *testing.T) {
		if err := ExtractWithLimits(tarOf(), t.TempDir(), 0, ExtractLimits{}); err != nil {
			t.Fatalf("err = %v", err)
		}
	})
}
