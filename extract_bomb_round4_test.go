package artifact

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Round 4 of go-zpkg/artifact#284. These tests assert BYTES ALLOCATED and BYTES
// DECODED, never time: the machine load is not under the test's control, the
// counts are.

// TestExtractBombNameLengthIsRefusedByName: archive/tar accepts a pax `path` of
// any length, and the ancestor walks cost quadratic CPU and allocation in it
// (measured at the previous head: 262143 bytes allocated 35.4 GB). The refusal is
// by name, before any walk, so the allocation stays at the size of the name.
func TestExtractBombNameLengthIsRefusedByName(t *testing.T) {
	for _, size := range []int{MaxExtractNameBytes + 1, 262143, 1<<20 - 1024} {
		name := strings.Repeat("a/", (size-1)/2) + "a"
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: 1, Format: tar.FormatPAX}); err != nil {
			t.Fatalf("%d bytes: write header: %.200v", size, err.Error()[len(err.Error())-min(200, len(err.Error())):])
		}
		_, _ = tw.Write([]byte("x"))
		_ = tw.Close()
		data := buf.Bytes()
		dest := t.TempDir()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		err := extract(data, dest, 0)
		runtime.ReadMemStats(&after)
		if !errors.Is(err, ErrExtractNameTooLong) {
			t.Fatalf("%d bytes: got %v, want ErrExtractNameTooLong", size, err)
		}
		if got := after.TotalAlloc - before.TotalAlloc; got > 32<<20 {
			t.Errorf("%d bytes: %d bytes allocated, want at most the order of the name", size, got)
		}
		wantTree(t, dest)
	}
}

// A link target is a name too.
func TestExtractBombLinkTargetLengthIsRefusedByName(t *testing.T) {
	target := strings.Repeat("a/", MaxExtractNameBytes/2) + "aa"
	data := buildExtractTar(t, []tarEntry{{name: "h", typ: tar.TypeLink, link: target}})
	if err := extract(data, t.TempDir(), 0); !errors.Is(err, ErrExtractNameTooLong) {
		t.Fatalf("got %v, want ErrExtractNameTooLong", err)
	}
}

// The limit is on the name, not below what real names need: one of exactly
// MaxExtractNameBytes is not refused for its length.
func TestExtractBombNameAtTheLimitIsNotRefusedForItsLength(t *testing.T) {
	name := strings.Repeat("a", MaxExtractNameBytes)
	data := buildExtractTar(t, []tarEntry{{name: name, typ: tar.TypeReg, mode: 0o644, body: "x"}})
	if err := extract(data, t.TempDir(), 0); errors.Is(err, ErrExtractNameTooLong) {
		t.Fatalf("a %d-byte name was refused for its length: %v", MaxExtractNameBytes, err)
	}
}

// byteCounter counts what the tar reader pulls from the stream.
type byteCounter struct {
	r io.Reader
	n int64
}

func (c *byteCounter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// bodyTar streams one header of the given type and size followed by size zero
// bytes, through a pipe: the test holds kilobytes.
func bodyTar(t *testing.T, name string, typ byte, size int64) io.Reader {
	t.Helper()
	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pr.Close() })
	go func() {
		tw := tar.NewWriter(pw)
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: size, Typeflag: typ}); err != nil {
			pw.CloseWithError(err)
			return
		}
		zeros := make([]byte, 64<<10)
		for left := size; left > 0; {
			c := min(left, int64(len(zeros)))
			if _, err := tw.Write(zeros[:c]); err != nil {
				pw.CloseWithError(err)
				return
			}
			left -= c
		}
		_ = tw.Close()
		pw.Close()
	}()
	return pr
}

// TestExtractBombSkippedBodiesAreCharged: an entry nothing is written for still
// has its body decoded by archive/tar to reach the next header. With MaxBytes: 1
// a 64 MiB body returned nil with the whole body decoded before; now the refusal
// comes after the header, with the body unread.
func TestExtractBombSkippedBodiesAreCharged(t *testing.T) {
	const size = 64 << 20
	cases := []struct {
		name  string
		entry string
		typ   byte
		strip int
	}{
		{"dot", ".", tar.TypeReg, 0},
		{"consumed by strip", "top", tar.TypeReg, 1},
		{"unsupported type", "x", 'Z', 0},
		{"typeflag 7", "x", tar.TypeCont, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bc := &byteCounter{r: bodyTar(t, c.entry, c.typ, size)}
			dest := t.TempDir()
			err := ExtractWithLimits(tar.NewReader(bc), dest, c.strip, ExtractLimits{MaxBytes: 1, MaxEntries: 1})
			if !errors.Is(err, ErrExtractTooLarge) {
				t.Fatalf("got %v after %d bytes decoded, want ErrExtractTooLarge", err, bc.n)
			}
			if bc.n >= size/2 {
				t.Errorf("%d bytes decoded before the refusal", bc.n)
			}
			wantTree(t, dest)
		})
	}
}

// Header-only types carry a Size nothing reads: it is not charged.
func TestExtractBombHeaderOnlyTypesAreNotCharged(t *testing.T) {
	for _, typ := range []byte{tar.TypeDir, tar.TypeSymlink, tar.TypeFifo} {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		if err := tw.WriteHeader(&tar.Header{Name: "x", Typeflag: typ, Mode: 0o755, Linkname: "y"}); err != nil {
			t.Fatal(err)
		}
		_ = tw.Close()
		err := ExtractWithLimits(tar.NewReader(&buf), t.TempDir(), 0, ExtractLimits{MaxBytes: 1})
		if err != nil {
			t.Errorf("typeflag %q: %v", typ, err)
		}
	}
}

// TestExtractBudgetTypeContIsARegularFile: pax says an implementation without
// the high-performance extension treats typeflag 7 as a regular file.
func TestExtractBudgetTypeContIsARegularFile(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "c", Typeflag: tar.TypeCont, Mode: 0o644, Size: 3}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write([]byte("abc"))
	_ = tw.Close()
	dest := t.TempDir()
	if err := Extract(tar.NewReader(&buf), dest, 0); err != nil {
		t.Fatal(err)
	}
	wantTree(t, dest, "c:3")
}

// TestExtractBudgetRefusalLeavesAnEarlierSymlink: the byte budget is checked
// before the symlink standing at the target is unlinked, as for a hard link.
func TestExtractBudgetRefusalLeavesAnEarlierSymlink(t *testing.T) {
	dest := t.TempDir()
	entries := []tarEntry{
		{name: "g", typ: tar.TypeSymlink, link: "elsewhere"},
		{name: "g", typ: tar.TypeReg, mode: 0o644, body: "ABCDEFGH"},
	}
	err := ExtractWithLimits(tar.NewReader(bytes.NewReader(buildExtractTar(t, entries))), dest, 0, ExtractLimits{MaxBytes: 1})
	if !errors.Is(err, ErrExtractTooLarge) {
		t.Fatalf("got %v, want ErrExtractTooLarge", err)
	}
	fi, lerr := os.Lstat(filepath.Join(dest, "g"))
	if lerr != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the earlier symlink was destroyed by the refusal: %v, %v", fi, lerr)
	}
}
