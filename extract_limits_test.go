package artifact

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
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

// tarOfNEmpty is n empty regular files.
func tarOfNEmpty(t *testing.T, n int) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i := 0; i < n; i++ {
		if err := tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("f%d", i), Mode: 0o644, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// The entry bound has two edges and each needs an archive on it: exactly AT the
// bound extracts, one PAST it refuses. A test of only "far over" survives
// `entries <= 0` for `entries < 0`.
func TestExtractLimitsEntryBoundEdges(t *testing.T) {
	const bound = 7
	for _, via := range []string{"ExtractLimits", "package ceiling"} {
		t.Run(via, func(t *testing.T) {
			run := func(n int) (string, error) {
				dest := t.TempDir()
				tr := tar.NewReader(bytes.NewReader(tarOfNEmpty(t, n)))
				if via == "ExtractLimits" {
					return dest, ExtractWithLimits(tr, dest, 0, ExtractLimits{MaxEntries: bound})
				}
				old := maxExtractEntries
				maxExtractEntries = bound
				defer func() { maxExtractEntries = old }()
				return dest, Extract(tr, dest, 0)
			}
			dest, err := run(bound)
			if err != nil {
				t.Fatalf("%d entries at a bound of %d: %v", bound, bound, err)
			}
			if n := countEntries(t, dest); n != bound {
				t.Fatalf("%d entries on disk at the bound, want %d", n, bound)
			}
			dest, err = run(bound + 1)
			if !errors.Is(err, ErrExtractTooManyEntries) {
				t.Fatalf("%d entries at a bound of %d: err = %v, want ErrExtractTooManyEntries", bound+1, bound, err)
			}
			if n := countEntries(t, dest); n != bound {
				t.Fatalf("%d entries on disk after the refusal, want %d", n, bound)
			}
		})
	}
}

// Every test above assigns the seam VARIABLES, so none reads the compiled
// default: changing the constants left the suite green while the README
// published the old numbers. This reads the constants, the variables seeded
// from them, and the numbers the README prose publishes.
func TestExtractCeilingsAreThePublishedOnes(t *testing.T) {
	if MaxExtractBytes != 64<<30 {
		t.Errorf("MaxExtractBytes = %d, want 64 GiB", int64(MaxExtractBytes))
	}
	if MaxExtractEntries != 4<<20 {
		t.Errorf("MaxExtractEntries = %d, want 4 Mi", int64(MaxExtractEntries))
	}
	if maxExtractBytes != MaxExtractBytes || maxExtractEntries != MaxExtractEntries {
		t.Errorf("seams start at %d / %d, not at the constants", maxExtractBytes, maxExtractEntries)
	}
	if got := (ExtractLimits{}).bytes(); got != MaxExtractBytes {
		t.Errorf("zero ExtractLimits.bytes() = %d, want MaxExtractBytes", got)
	}
	if got := (ExtractLimits{}).entries(); got != MaxExtractEntries {
		t.Errorf("zero ExtractLimits.entries() = %d, want MaxExtractEntries", got)
	}

	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		re   string
		unit int64
		want int64
	}{
		{"`MaxExtractBytes` \\((\\d+) GiB\\)", 1 << 30, MaxExtractBytes},
		{"`MaxExtractEntries` \\((\\d+) Mi\\)", 1 << 20, MaxExtractEntries},
	} {
		m := regexp.MustCompile(tc.re).FindAllSubmatch(readme, -1)
		if len(m) == 0 {
			t.Errorf("README.md no longer publishes the ceiling %q", tc.re)
			continue
		}
		for _, one := range m {
			n, err := strconv.ParseInt(string(one[1]), 10, 64)
			if err != nil || n*tc.unit != tc.want {
				t.Errorf("README.md says %s, the constant is %d", one[0], tc.want)
			}
		}
	}
}
