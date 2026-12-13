package artifact

import (
	"archive/tar"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// TestExtractVerbKeepsTheErrnoOfSafeParents drives the two wraps of
// extSafeParents through the exported Extract, not through the helper: the
// value Extract returns is what a caller sees.
func TestExtractVerbKeepsTheErrnoOfSafeParents(t *testing.T) {
	entry := []tarEntry{{name: "a/b/c", typ: tar.TypeReg, mode: 0o644, body: "x"}}
	t.Run("uninspectable-keeps-eacces", func(t *testing.T) {
		if runtime.GOOS == "windows" || runtime.GOOS == "wasip1" || runtime.GOOS == "js" || os.Geteuid() == 0 {
			t.Skip("needs POSIX permissions and a non-root user")
		}
		dest := t.TempDir()
		locked := filepath.Join(dest, "a")
		if err := os.Mkdir(locked, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
		err := Extract(tar.NewReader(bytes.NewReader(buildExtractTar(t, entry))), dest, 0)
		if !errors.Is(err, ErrInsecurePath) {
			t.Fatalf("Extract returned %v, want ErrInsecurePath", err)
		}
		if !errors.Is(err, syscall.EACCES) {
			t.Fatalf("Extract returned %v, want the EACCES errno reachable", err)
		}
	})
	t.Run("enotdir-keeps-errno-drops-pathname", func(t *testing.T) {
		skipOnWASI(t, wasiNoSymlink)
		dest := t.TempDir()
		if err := os.WriteFile(filepath.Join(dest, "a"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		err := Extract(tar.NewReader(bytes.NewReader(buildExtractTar(t, entry))), dest, 0)
		if err == nil {
			t.Fatal("Extract returned nil for a file where a directory is wanted")
		}
		if errors.Is(err, ErrInsecurePath) {
			t.Fatalf("Extract returned %v: a malformed archive is not an insecure path", err)
		}
		if !errors.Is(err, syscall.ENOTDIR) {
			t.Fatalf("Extract returned %v, want the ENOTDIR errno reachable", err)
		}
		if strings.Contains(err.Error(), "lstat") {
			t.Fatalf("Extract returned %q: the *PathError leaked", err.Error())
		}
	})
}
