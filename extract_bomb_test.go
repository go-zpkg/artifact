package artifact

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// A decompression bomb inside an artifact: a gzip stream of zeros declaring
// entries far larger than the budget. The archive is generated through a pipe, so
// the test itself holds kilobytes, and Extract is lowered to a 1 MiB budget so a
// regression writes tens of MiB, not terabytes. Run under GOMEMLIMIT and
// ulimit -v like the other bombs (see .github/workflows/ci.yml).

// bombTar streams a .tar.gz holding entries of the given sizes (zeros).
func bombTar(t *testing.T, sizes ...int64) io.Reader {
	t.Helper()
	pr, pw := io.Pipe()
	// A refusal stops reading mid-stream; closing the read end unblocks the
	// writer goroutine instead of leaking it, blocked on the pipe.
	t.Cleanup(func() { _ = pr.Close() })
	go func() {
		gz := gzip.NewWriter(pw)
		tw := tar.NewWriter(gz)
		zeros := make([]byte, 64<<10)
		for i, n := range sizes {
			name := string(rune('a'+i)) + ".bin"
			if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: n, Typeflag: tar.TypeReg}); err != nil {
				pw.CloseWithError(err)
				return
			}
			for left := n; left > 0; {
				c := int64(len(zeros))
				if c > left {
					c = left
				}
				if _, err := tw.Write(zeros[:c]); err != nil {
					pw.CloseWithError(err)
					return
				}
				left -= c
			}
		}
		if err := tw.Close(); err != nil {
			pw.CloseWithError(err)
			return
		}
		if err := gz.Close(); err != nil {
			pw.CloseWithError(err)
			return
		}
		pw.Close()
	}()
	return pr
}

func dirBytes(t *testing.T, dir string) int64 {
	t.Helper()
	var total int64
	err := filepath.Walk(dir, func(_ string, fi os.FileInfo, err error) error {
		if err == nil && fi.Mode().IsRegular() {
			total += fi.Size()
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return total
}

func TestExtractBombRefused(t *testing.T) {
	old := maxExtractBytes
	maxExtractBytes = 1 << 20
	t.Cleanup(func() { maxExtractBytes = old })

	// onDisk is the EXACT byte count that may be present afterwards: the
	// refusal comes before the offending entry writes anything.
	cases := map[string]struct {
		sizes  []int64
		onDisk int64
	}{
		"one entry over the budget":    {[]int64{32 << 20}, 0},
		"entries each under, sum over": {[]int64{600 << 10, 600 << 10}, 600 << 10},
	}
	for name, tc := range cases {
		sizes := tc.sizes
		t.Run(name, func(t *testing.T) {
			// Through the installer's own path: Decompressor, then untar.
			dec, closeDec, err := Decompressor(ExtTarGz, bombTar(t, sizes...))
			if err != nil {
				t.Fatal(err)
			}
			defer closeDec()
			dest := t.TempDir()
			err = untar(dec, dest)
			if !errors.Is(err, ErrExtractTooLarge) {
				t.Fatalf("untar err = %v, want ErrExtractTooLarge", err)
			}
			if got := dirBytes(t, dest); got != tc.onDisk {
				t.Fatalf("%d bytes on disk, want exactly %d (budget %d)", got, tc.onDisk, maxExtractBytes)
			}
		})
	}
}

// A negative declared size is a corrupt header, not a big archive: its own
// sentinel, and nothing written. archive/tar refuses one itself, so the budget
// is driven directly.
func TestExtractBudgetNegativeSizeIsBadSize(t *testing.T) {
	b := &extractBudget{left: 1 << 20}
	err := b.charge("x", -1)
	if !errors.Is(err, ErrExtractBadSize) || errors.Is(err, ErrExtractTooLarge) {
		t.Fatalf("charge(-1) = %v, want ErrExtractBadSize only", err)
	}
	if b.left != 1<<20 {
		t.Fatalf("a refused charge debited the budget: %d left", b.left)
	}
}

// A hard link whose link(2) is refused becomes a COPY, and each copy writes the
// source's bytes again: many links to one file multiply it. The copies are
// charged to the same budget.
func TestExtractBombHardLinkCopiesAreCharged(t *testing.T) {
	old, oldLink := maxExtractBytes, extLink
	maxExtractBytes = 1 << 20
	extLink = func(string, string) error { return errors.New("link(2) refused") }
	t.Cleanup(func() { maxExtractBytes, extLink = old, oldLink })

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "a", Mode: 0o644, Size: 400 << 10, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(make([]byte, 400<<10)); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"b", "c"} {
		if err := tw.WriteHeader(&tar.Header{Name: n, Linkname: "a", Typeflag: tar.TypeLink}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	err := Extract(tar.NewReader(&buf), dest, 0)
	if !errors.Is(err, ErrExtractTooLarge) {
		t.Fatalf("Extract err = %v, want ErrExtractTooLarge", err)
	}
	// a (400 KiB) + the copy b (400 KiB); the copy c is refused unwritten.
	if got := dirBytes(t, dest); got != 800<<10 {
		t.Fatalf("%d bytes on disk, want exactly %d", got, 800<<10)
	}
}

func TestExtractBombWithinBudgetStillExtracts(t *testing.T) {
	old := maxExtractBytes
	maxExtractBytes = 1 << 20
	t.Cleanup(func() { maxExtractBytes = old })
	dec, closeDec, err := Decompressor(ExtTarGz, bombTar(t, 400<<10, 400<<10))
	if err != nil {
		t.Fatal(err)
	}
	defer closeDec()
	dest := t.TempDir()
	if err := untar(dec, dest); err != nil {
		t.Fatal(err)
	}
	if got := dirBytes(t, dest); got != 800<<10 {
		t.Fatalf("%d bytes written, want %d", got, 800<<10)
	}
}
