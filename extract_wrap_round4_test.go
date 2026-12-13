package artifact

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// TestExtractSafeParentsKeepsTheErrno holds the two %w wraps of extSafeParents:
// an uninspectable component keeps its errno reachable through the chain, and
// the plain ENOTDIR report keeps the errno but not the *PathError that names
// the intermediate component.
func TestExtractSafeParentsKeepsTheErrno(t *testing.T) {
	t.Run("uninspectable-keeps-eacces", func(t *testing.T) {
		if runtime.GOOS == "windows" || runtime.GOOS == "wasip1" || runtime.GOOS == "js" || os.Geteuid() == 0 {
			t.Skip("needs POSIX permissions and a non-root user")
		}
		root := t.TempDir()
		locked := filepath.Join(root, "a")
		if err := os.Mkdir(locked, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
		err := extSafeParents(root, filepath.Join(root, "a", "b", "c"))
		if !errors.Is(err, ErrInsecurePath) {
			t.Fatalf("got %v, want ErrInsecurePath", err)
		}
		if !errors.Is(err, syscall.EACCES) {
			t.Fatalf("got %v, want the EACCES errno reachable with errors.Is", err)
		}
	})
	t.Run("enotdir-keeps-errno-drops-pathname", func(t *testing.T) {
		skipOnWASI(t, wasiNoSymlink)
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "a"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		err := extSafeParents(root, filepath.Join(root, "a", "b", "c"))
		if err == nil {
			t.Fatal("got nil, want an error for a file where a directory is wanted")
		}
		if errors.Is(err, ErrInsecurePath) {
			t.Fatalf("got %v: a malformed archive is not an insecure path", err)
		}
		if !errors.Is(err, syscall.ENOTDIR) {
			t.Fatalf("got %v, want the ENOTDIR errno reachable with errors.Is", err)
		}
		if strings.Contains(err.Error(), "lstat") {
			t.Fatalf("got %q: the *PathError of the intermediate component leaked", err.Error())
		}
	})
}
