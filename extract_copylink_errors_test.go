package artifact

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"testing"
)

// The error branches of extCopyLink and extWriteFile. Each test asserts the
// EFFECT: the error reaches the caller and the whole directory is exactly
// what it was before, found by walking it (not by asking after one path).

// treeOf walks root and returns every entry as "relative/path:size" (size is
// "dir" for a directory), sorted.
func treeOf(t *testing.T, root string) []string {
	t.Helper()
	var got []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if p == root {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		if d.IsDir() {
			got = append(got, rel+":dir")
			return nil
		}
		fi, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		got = append(got, rel+":"+strconv.FormatInt(fi.Size(), 10))
		return nil
	})
	if err != nil {
		t.Fatalf("walking %s: %v", root, err)
	}
	slices.Sort(got)
	return got
}

func wantTree(t *testing.T, root string, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := treeOf(t, root); !slices.Equal(got, want) {
		t.Fatalf("directory changed: got %v, want %v", got, want)
	}
}

func TestExtCopyLinkMissingSourceCreatesNothing(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "t")
	err := extCopyLink(filepath.Join(dir, "absent"), target)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("got %v, want the Lstat error (not exist)", err)
	}
	wantTree(t, dir)
}

func TestExtCopyLinkUnreadableSourceCreatesNothing(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "wasip1" || runtime.GOOS == "js" || os.Geteuid() == 0 {
		t.Skip("file modes are not enforced here")
	}
	dir := t.TempDir()
	source := filepath.Join(dir, "s")
	if err := os.WriteFile(source, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(source, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(source, 0o644) })
	target := filepath.Join(dir, "t")
	err := extCopyLink(source, target)
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("got %v, want the open error (permission)", err)
	}
	wantTree(t, dir, "s:6")
}

func TestExtWriteFileOpenFailureWritesNothing(t *testing.T) {
	// The real open, the real copy: the target is an existing directory, so
	// the open fails for real. The reader proves nothing was read, and the
	// error is the open's own, not the invalid-file error a nil *os.File
	// would give on write.
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "t"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := &countingReader{}
	err := extWriteFile(filepath.Join(dir, "t"), 0o644, r)
	if err == nil || errors.Is(err, os.ErrInvalid) {
		t.Fatalf("got %v, want the open error itself", err)
	}
	if r.n != 0 {
		t.Fatalf("the source was read %d time(s) after the open failed", r.n)
	}
	wantTree(t, dir, "t:dir")
}
