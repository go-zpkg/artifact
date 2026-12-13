package artifact

import (
	"archive/tar"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestExtractRefusesASymlinkedParentWhateverTheDestSpelling is the test the
// clean-t.TempDir() suite could not be: extSafeParents trimmed the RAW
// `dest + "/"` off a CLEANED target, so an unclean dest made the first Lstat
// miss and the whole symlink-parent walk return nil. The proof is the victim,
// not the error: a file outside dest with known content, read back after.
func TestExtractRefusesASymlinkedParentWhateverTheDestSpelling(t *testing.T) {
	skipOnWASI(t, wasiNoSymlink)

	const victimBody = "VICTIM-ORIGINAL"
	spellings := []struct {
		name  string
		dest  func(root string) string
		chdir bool
	}{
		{"trailing-slash", func(r string) string { return filepath.Join(r, "dest") + "/" }, false},
		{"dot-segment", func(r string) string { return r + "/./dest" }, false},
		{"double-slash", func(r string) string { return r + "//dest" }, false},
		{"leading-dot-slash", func(string) string { return "./dest" }, true},
		{"all-at-once", func(string) string { return ".//./dest//./" }, true},
	}
	entries := []struct {
		name  string
		entry tarEntry
	}{
		{"regular", tarEntry{name: "a/b", typ: tar.TypeReg, mode: 0o644, body: "ESCAPED"}},
		{"hardlink", tarEntry{name: "a/b", typ: tar.TypeLink, link: "seed"}},
		{"dir", tarEntry{name: "a/b", typ: tar.TypeDir, mode: 0o755}},
	}
	for _, sp := range spellings {
		for _, en := range entries {
			t.Run(sp.name+"/"+en.name, func(t *testing.T) {
				root := t.TempDir()
				dest := filepath.Join(root, "dest")
				out := filepath.Join(root, "outside")
				for _, d := range []string{dest, out} {
					if err := os.MkdirAll(d, 0o755); err != nil {
						t.Fatal(err)
					}
				}
				victim := filepath.Join(out, "b")
				if err := os.WriteFile(victim, []byte(victimBody), 0o644); err != nil {
					t.Fatal(err)
				}
				if sp.chdir {
					t.Chdir(root)
				}
				data := buildExtractTar(t, []tarEntry{
					{name: "seed", typ: tar.TypeReg, mode: 0o644, body: "x"},
					{name: "a", typ: tar.TypeSymlink, link: out},
					en.entry,
				})
				err := extract(data, sp.dest(root), 0)
				if !errors.Is(err, ErrInsecurePath) {
					t.Fatalf("extract with dest %q: got %v, want ErrInsecurePath", sp.dest(root), err)
				}
				got, rerr := os.ReadFile(victim)
				if rerr != nil {
					t.Fatalf("victim gone: %v", rerr)
				}
				if string(got) != victimBody {
					t.Fatalf("victim outside dest now holds %q, want %q", got, victimBody)
				}
				ents, rerr := os.ReadDir(out)
				if rerr != nil {
					t.Fatal(rerr)
				}
				if len(ents) != 1 {
					t.Fatalf("outside dir holds %d entries, want only the victim", len(ents))
				}
			})
		}
	}
}

// TestExtractSafeParentsFailsClosed calls the walk directly: a target that is
// not under dest, and a component that cannot be inspected, are refusals. Each
// used to be `return nil`.
func TestExtractSafeParentsFailsClosed(t *testing.T) {
	t.Run("target-not-under-dest", func(t *testing.T) {
		root := t.TempDir()
		for _, target := range []string{
			filepath.Join(root, "elsewhere", "a", "b"),
			"relative/a/b",
			root, // dest itself has no parent walk to do, but is not UNDER dest
		} {
			if err := extSafeParents(filepath.Join(root, "dest"), target); !errors.Is(err, ErrInsecurePath) {
				t.Errorf("target %q: got %v, want ErrInsecurePath", target, err)
			}
		}
	})
	t.Run("unclean-dest-is-cleaned", func(t *testing.T) {
		skipOnWASI(t, wasiNoSymlink)
		root := t.TempDir()
		if err := os.Symlink(root, filepath.Join(root, "a")); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(root, "a", "b")
		for _, dest := range []string{root + "/", root + "//", root + "/./"} {
			if err := extSafeParents(dest, target); !errors.Is(err, ErrInsecurePath) {
				t.Errorf("dest %q: got %v, want ErrInsecurePath", dest, err)
			}
		}
	})
	t.Run("uninspectable-component", func(t *testing.T) {
		if runtime.GOOS == "windows" || runtime.GOOS == "wasip1" || runtime.GOOS == "js" || os.Geteuid() == 0 {
			t.Skip("needs POSIX permissions and a non-root user")
		}
		root := t.TempDir()
		locked := filepath.Join(root, "a")
		if err := os.Mkdir(locked, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
		// Lstat(root/a) succeeds; Lstat(root/a/b) is EACCES, not ENOENT.
		err := extSafeParents(root, filepath.Join(root, "a", "b", "c"))
		if !errors.Is(err, ErrInsecurePath) {
			t.Fatalf("got %v, want ErrInsecurePath", err)
		}
	})
}
