package artifact

import (
	"archive/tar"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// go-zpkg/artifact#284, round 5: a refusal did not free the bytes it refused.
// An archive whose first entry is a directory of mode 0o300 (no owner read),
// then files past the budget, made untar refuse with ErrExtractTooLarge, and
// the installer's os.RemoveAll then failed with "permission denied" on the
// directory it could not read, with its error dropped. These tests assert the
// EFFECT -- bytes and inodes left under the store -- never the error value
// alone, and carry the 0o700 case as the ablated control.

// modesAreEnforced MEASURES whether this filesystem refuses the CALLER the
// access a directory's mode bits deny. The guard here used to be a hand-picked
// list of ports -- `runtime.GOOS == "windows" || os.Geteuid() == 0` -- and a
// hand-picked list IS the defect: wasip1/wasm carries the mode bits and
// enforces none of them, so the ablated control "0o300 plain RemoveAll"
// REMOVED the tree it exists to fail on and the lane went red (run
// 49092420871, job 151011733418, three tests). A probe answers for every port,
// the ones nobody listed included, and for root, which defeats the modes on
// every POSIX system. It is deliberately not a skip of its own: a TempDir that
// cannot hold a 0o300 directory is a red, not an exemption.
func modesAreEnforced(t *testing.T) bool {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "probe")
	if err := os.Mkdir(dir, 0o300); err != nil {
		t.Fatalf("mode probe: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	_, err := os.ReadDir(dir)
	return errors.Is(err, fs.ErrPermission)
}

// stagingArchive: a directory of the given mode, then three 1 MiB files in it.
func stagingArchive(t *testing.T, dirMode int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "d/", Typeflag: tar.TypeDir, Mode: dirMode}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"d/a", "d/b", "d/c"} {
		if err := tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: 1 << 20}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(make([]byte, 1<<20)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// leftover counts the regular-file bytes and the inodes (root excluded) under
// root. It restores owner rwx on a directory it cannot read, which is fine
// here: it runs after the removal under test, never before.
func leftover(t *testing.T, root string) (bytesOnDisk, inodes int64) {
	t.Helper()
	var walk func(dir string)
	walk = func(dir string) {
		ents, err := os.ReadDir(dir)
		if err != nil {
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatalf("measure %s: %v", dir, err)
			}
			if ents, err = os.ReadDir(dir); err != nil {
				t.Fatalf("measure %s: %v", dir, err)
			}
		}
		for _, e := range ents {
			inodes++
			p := filepath.Join(dir, e.Name())
			if e.IsDir() {
				walk(p)
				continue
			}
			if fi, err := e.Info(); err == nil && fi.Mode().IsRegular() {
				bytesOnDisk += fi.Size()
			}
		}
	}
	walk(root)
	return bytesOnDisk, inodes
}

func TestRefusalFreesTheBytesItRefused(t *testing.T) {
	enforced := modesAreEnforced(t)
	const budget = 2 << 20
	old := maxExtractBytes
	maxExtractBytes = budget
	t.Cleanup(func() { maxExtractBytes = old })

	cases := []struct {
		name string
		mode int64
		// needsModes: the row only states something where the mode bits are
		// enforced. The fixed rows hold on every port and keep running there.
		needsModes bool
		discard    func(tmp string, err error) error
		wantBytes  int64
		wantLeft   bool // some inodes remain
	}{
		{"0o700 fixed", 0o700, false, discardStaging, 0, false},
		{"0o300 fixed", 0o300, false, discardStaging, 0, false},
		// Ablated controls: the removal this code used to do.
		{"0o700 plain RemoveAll", 0o700, false, func(tmp string, err error) error { _ = os.RemoveAll(tmp); return err }, 0, false},
		{"0o300 plain RemoveAll", 0o300, true, func(tmp string, err error) error { _ = os.RemoveAll(tmp); return err }, budget, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.needsModes && !enforced {
				t.Skip("measured: this filesystem does not enforce a directory's mode bits against the caller, so plain RemoveAll succeeds and there is no failure to ablate")
			}
			store := t.TempDir() // ZPKG_DIR
			tmp, err := os.MkdirTemp(store, ".tmp-")
			if err != nil {
				t.Fatal(err)
			}
			err = untar(bytes.NewReader(stagingArchive(t, c.mode)), tmp)
			if !errors.Is(err, ErrExtractTooLarge) {
				t.Fatalf("untar: got %v, want ErrExtractTooLarge", err)
			}
			err = c.discard(tmp, err)
			if !errors.Is(err, ErrExtractTooLarge) {
				t.Fatalf("the refusal was lost: %v", err)
			}
			b, n := leftover(t, store)
			t.Logf("%s: %d of %d budget bytes, %d inodes left under ZPKG_DIR", c.name, b, int64(budget), n)
			if b != c.wantBytes {
				t.Errorf("%d bytes left, want %d", b, c.wantBytes)
			}
			if (n > 0) != c.wantLeft {
				t.Errorf("%d inodes left, want left=%v", n, c.wantLeft)
			}
		})
	}
}

// A staging tree that cannot be removed is REPORTED, joined to the error it
// accompanies, and the refusal stays matchable.
func TestDiscardStagingReportsWhatItCannotRemove(t *testing.T) {
	parent := t.TempDir()
	tmp := filepath.Join(parent, ".tmp-x")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	// Nothing to report when nothing failed, and the tree is gone: that half
	// holds on every port, so it runs before the probe, not behind it.
	if got := discardStaging(tmp, nil); got != nil {
		t.Errorf("clean removal reported %v", got)
	}
	if _, err := os.Stat(tmp); err == nil {
		t.Errorf("control: %s survived a clean removal", tmp)
	}
	if !modesAreEnforced(t) {
		t.Skip("measured: this filesystem does not enforce a directory's mode bits against the caller, so no staging tree can be made unremovable")
	}
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o500); err != nil { // tmp itself cannot be unlinked
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })
	got := discardStaging(tmp, ErrExtractTooLarge)
	if !errors.Is(got, ErrExtractTooLarge) {
		t.Errorf("the extraction error was lost: %v", got)
	}
	var pe *fs.PathError
	if !errors.As(got, &pe) {
		t.Errorf("the removal failure is not reported: %v", got)
	}
	if _, err := os.Stat(tmp); err != nil {
		t.Fatalf("control: tmp should still exist: %v", err)
	}
}

// extSafeParents refuses, with ErrInsecurePath, a path component it cannot
// inspect. The seam makes the archive's own parent unsearchable (mode 0o200)
// right after its child directory exists, so Lstat of a/b fails with EACCES.
// Both sides of the guard are asserted: the entry is refused as insecure and
// nothing is written under it; without the guard the nil FileInfo is
// dereferenced.
func TestExtractRefusesAComponentItCannotInspect(t *testing.T) {
	if !modesAreEnforced(t) {
		t.Skip("measured: this filesystem does not enforce a directory's mode bits against the caller, so no component can be made uninspectable")
	}
	old := extMkdirAll
	extMkdirAll = func(p string, perm os.FileMode) error {
		if err := old(p, perm); err != nil {
			return err
		}
		if filepath.Base(p) == "b" {
			return os.Chmod(filepath.Dir(p), 0o200)
		}
		return nil
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "a/b/", Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "a/b/f", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write([]byte("x"))
	_ = tw.Close()
	dest := t.TempDir()
	t.Cleanup(func() { extMkdirAll = old; _ = os.Chmod(filepath.Join(dest, "a"), 0o700) })
	err := Extract(tar.NewReader(&buf), dest, 0)
	if !errors.Is(err, ErrInsecurePath) || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("got %v, want ErrInsecurePath wrapping a permission error", err)
	}
	_ = os.Chmod(filepath.Join(dest, "a"), 0o700)
	if _, serr := os.Lstat(filepath.Join(dest, "a", "b", "f")); serr == nil {
		t.Errorf("a/b/f was written despite the refusal")
	}
}
