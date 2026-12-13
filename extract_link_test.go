package artifact

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Hard-link entries are attacker-controlled: the source of a link is a name in
// the archive, and an earlier entry may have made that name a symlink to
// anything. Both tests below drive the real Extract, and assert on the error,
// on what landed on disk, and on the file outside dest.

type linkEntry struct {
	hdr  tar.Header
	body string
}

func tarOfLinkEntries(t *testing.T, es ...linkEntry) *tar.Reader {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range es {
		h := e.hdr
		h.Size = int64(len(e.body))
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return tar.NewReader(&buf)
}

func skipNoSymlinks(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" || runtime.GOOS == "js" || runtime.GOOS == "wasip1" {
		t.Skip("needs symlinks and /dev/zero")
	}
}

// A hard link whose source is a symlink to a device that stats as 0 bytes and
// never ends: charged 0, then copied forever. The copy seam is stopped at 8x the
// budget only so that a regression terminates instead of filling the disk.
func TestExtractHardLinkToSymlinkIsRefused(t *testing.T) {
	skipNoSymlinks(t)
	for _, refuseLink := range []bool{false, true} {
		name := "real link(2)"
		if refuseLink {
			name = "link(2) refused"
		}
		t.Run(name, func(t *testing.T) {
			oldMax, oldLink, oldCopy := maxExtractBytes, extLink, extCopy
			maxExtractBytes = 1 << 20
			if refuseLink {
				extLink = func(string, string) error { return errors.New("link(2) refused") }
			}
			extCopy = func(dst io.Writer, src io.Reader) (int64, error) {
				n, err := io.CopyN(dst, src, 8<<20)
				if err == io.EOF {
					err = nil
				}
				return n, err
			}
			t.Cleanup(func() { maxExtractBytes, extLink, extCopy = oldMax, oldLink, oldCopy })

			dest := t.TempDir()
			err := Extract(tarOfLinkEntries(t,
				linkEntry{hdr: tar.Header{Name: "z", Linkname: "/dev/zero", Typeflag: tar.TypeSymlink}},
				linkEntry{hdr: tar.Header{Name: "b", Linkname: "z", Typeflag: tar.TypeLink}},
			), dest, 0)
			if !errors.Is(err, ErrInsecurePath) {
				t.Fatalf("Extract err = %v, want ErrInsecurePath", err)
			}
			if got := dirBytes(t, dest); got > maxExtractBytes {
				t.Fatalf("%d bytes written, budget %d", got, maxExtractBytes)
			}
		})
	}
}

// A hard link to a symlink that points at a file outside dest, then a regular
// entry of the link's name: with a link(2) that follows symlinks the two names
// share the VICTIM's inode, and the regular entry overwrites it.
func TestExtractHardLinkCannotReachOutsideDest(t *testing.T) {
	skipNoSymlinks(t)
	for _, refuseLink := range []bool{false, true} {
		name := "real link(2)"
		if refuseLink {
			name = "link(2) refused"
		}
		t.Run(name, func(t *testing.T) {
			if refuseLink {
				old := extLink
				extLink = func(string, string) error { return errors.New("link(2) refused") }
				t.Cleanup(func() { extLink = old })
			}
			victim := filepath.Join(t.TempDir(), "victim")
			const original = "ORIGINAL"
			if err := os.WriteFile(victim, []byte(original), 0o644); err != nil {
				t.Fatal(err)
			}
			dest := t.TempDir()
			err := Extract(tarOfLinkEntries(t,
				linkEntry{hdr: tar.Header{Name: "z", Linkname: victim, Typeflag: tar.TypeSymlink}},
				linkEntry{hdr: tar.Header{Name: "b", Linkname: "z", Typeflag: tar.TypeLink}},
				linkEntry{hdr: tar.Header{Name: "b", Mode: 0o644, Typeflag: tar.TypeReg}, body: "PWNED"},
			), dest, 0)
			if !errors.Is(err, ErrInsecurePath) {
				t.Fatalf("Extract err = %v, want ErrInsecurePath", err)
			}
			got, rerr := os.ReadFile(victim)
			if rerr != nil || string(got) != original {
				t.Fatalf("victim outside dest = %q (%v), want %q untouched", got, rerr, original)
			}
			if b, rerr := os.ReadFile(filepath.Join(dest, "b")); rerr == nil {
				t.Fatalf("link name b exists in dest holding %q after a refusal", b)
			}
		})
	}
}
