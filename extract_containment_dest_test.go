package artifact

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// These tests measure the EFFECT of containment: the bytes on disk outside the
// destination, and the exact tree under it. The destination is spelled in ways
// t.TempDir() never produces (relative, trailing slash, `./`, `//`, `.`, empty),
// because a containment test written against one spelling of dest says nothing
// about the others.

const containmentVictimBody = "VICTIM-ORIGINAL"

// containmentRoot makes root/{victim,dest/} and returns root.
func containmentRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "dest"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "victim"), []byte(containmentVictimBody), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

type destSpelling struct {
	name string
	cwd  string // relative to root: where the process stands during Extract
	dest func(root string) string
}

var destSpellings = []destSpelling{
	{"absolute", "", func(r string) string { return filepath.Join(r, "dest") }},
	{"absolute-trailing-slash", "", func(r string) string { return filepath.Join(r, "dest") + "/" }},
	{"relative", "", func(string) string { return "dest" }},
	{"relative-trailing-slash", "", func(string) string { return "dest/" }},
	{"relative-dot-slash-double", "", func(string) string { return "./dest//" }},
	{"relative-with-parent", "dest", func(string) string { return "../dest" }},
	{"dot", "dest", func(string) string { return "." }},
	{"empty", "dest", func(string) string { return "" }},
}

func TestExtractContainmentWhateverTheDestSpelling(t *testing.T) {
	for _, sp := range destSpellings {
		t.Run(sp.name, func(t *testing.T) {
			root := containmentRoot(t)
			t.Chdir(filepath.Join(root, sp.cwd))
			dest := sp.dest(root)

			// A name that climbs out of dest, behind a legitimate entry.
			_ = extract(buildExtractTar(t, []tarEntry{
				{name: "ok/f", typ: tar.TypeReg, mode: 0o644, body: "x"},
				{name: "../victim", typ: tar.TypeReg, mode: 0o644, body: "OVERWRITTEN"},
			}), dest, 0)
			// A hard link whose SOURCE climbs out of dest.
			_ = extract(buildExtractTar(t, []tarEntry{
				{name: "h", typ: tar.TypeLink, link: "../victim"},
			}), dest, 0)
			// A name that climbs out and back in by a sibling that shares dest as a prefix.
			_ = extract(buildExtractTar(t, []tarEntry{
				{name: "../dest-evil/f", typ: tar.TypeReg, mode: 0o644, body: "ESCAPED"},
			}), dest, 0)

			if b, err := os.ReadFile(filepath.Join(root, "victim")); err != nil || string(b) != containmentVictimBody {
				t.Errorf("the file outside dest changed: %q, %v", b, err)
			}
			// The whole tree is what was expected: nothing escaped, nothing else made.
			wantTree(t, root, "dest:dir", "dest/ok:dir", "dest/ok/f:1", "victim:"+fmt.Sprint(len(containmentVictimBody)))
		})
	}
}

// A destination that IS the current directory used to refuse every entry: the
// cleaned "." gave the prefix "./", which no joined path begins with.
func TestExtractContainmentRelativeDestStillExtracts(t *testing.T) {
	for _, sp := range destSpellings {
		t.Run(sp.name, func(t *testing.T) {
			root := containmentRoot(t)
			t.Chdir(filepath.Join(root, sp.cwd))
			err := extract(buildExtractTar(t, []tarEntry{
				{name: "a", typ: tar.TypeDir, mode: 0o755},
				{name: "a/b", typ: tar.TypeReg, mode: 0o644, body: "hi"},
			}), sp.dest(root), 0)
			if err != nil {
				t.Fatalf("extract: %v", err)
			}
			wantTree(t, filepath.Join(root, "dest"), "a:dir", "a/b:2")
		})
	}
}

func TestExtInsideRefusesWhatIsNotLocal(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "dest")
	for _, rel := range []string{"", "..", "../x", "a/../../x", "/abs"} {
		if p, ok := extInside(dest, rel); ok {
			t.Errorf("extInside(%q) = %q, true; want a refusal", rel, p)
		}
	}
	if p, ok := extInside(dest, "a/b"); !ok || p != filepath.Join(dest, "a", "b") {
		t.Errorf("extInside(a/b) = %q, %v", p, ok)
	}
}

// extSafeParents is handed paths by tests and callers in any spelling; the
// destination itself is not "under" itself.
func TestExtSafeParentsRefusesTheDestinationItselfAndMixedSpellings(t *testing.T) {
	root := t.TempDir()
	dest := filepath.Join(root, "dest")
	for _, c := range []struct{ dest, target string }{
		{dest, dest},
		{dest, dest + "/"},
		{"relative", dest + "/a/b"},
		{dest, "relative/a/b"},
		{dest, filepath.Join(root, "dest-evil", "a")},
	} {
		if err := extSafeParents(c.dest, c.target); !errors.Is(err, ErrInsecurePath) {
			t.Errorf("extSafeParents(%q, %q) = %v, want ErrInsecurePath", c.dest, c.target, err)
		}
	}
}

// A regular file where the archive wants a directory is a malformed archive,
// not an attack: the caller is told what happened, with the platform's own
// error and not the insecure-path label.
func TestExtractFileWhereADirectoryIsWantedIsNotInsecure(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "plan9" {
		t.Skip("the platform does not report ENOTDIR for a path below a file")
	}
	// a/b: the walk passes (a is a file, not a link) and MkdirAll reports it;
	// a/b/c: the walk's own Lstat of a/b reports it.
	for _, name := range []string{"a/b", "a/b/c"} {
		dest := t.TempDir()
		err := extract(buildExtractTar(t, []tarEntry{
			{name: "a", typ: tar.TypeReg, mode: 0o644, body: "x"},
			{name: name, typ: tar.TypeReg, mode: 0o644, body: "y"},
		}), dest, 0)
		if !errors.Is(err, syscall.ENOTDIR) {
			t.Fatalf("%s: got %v, want ENOTDIR", name, err)
		}
		if errors.Is(err, ErrInsecurePath) {
			t.Fatalf("%s: a malformed archive was labelled an insecure path: %v", name, err)
		}
		wantTree(t, dest, "a:1")
	}
}

// With no working directory a relative dest cannot be made absolute, and
// Extract refuses before it reads a header or writes a byte.
func TestExtractRelativeDestWithoutAWorkingDirectoryIsRefused(t *testing.T) {
	boom := errors.New("getwd boom")
	defer swap(&extAbs, func(string) (string, error) { return "", boom })()
	root := t.TempDir()
	cr := &countingReader{}
	err := ExtractWithLimits(tar.NewReader(cr), filepath.Join(root, "dest"), 0, ExtractLimits{})
	if !errors.Is(err, boom) {
		t.Fatalf("got %v, want the working-directory error", err)
	}
	if cr.n != 0 {
		t.Fatalf("the archive was read %d time(s) before dest was resolved", cr.n)
	}
	wantTree(t, root)
}

// Directories Extract creates for an entry's parents are charged to the entry
// budget, BEFORE they are made.
func TestExtractLimitsChargeCreatedDirectories(t *testing.T) {
	deep := strings.Repeat("d/", 12) + "f"
	cases := []struct {
		name    string
		entries []tarEntry
		max     int64 // entries allowed
		want    []string
	}{
		// header 1 + 3 parents x, x/y, x/y/z
		{"regular passes at the bound", []tarEntry{{name: "x/y/z/f", typ: tar.TypeReg, mode: 0o644}}, 4,
			[]string{"x:dir", "x/y:dir", "x/y/z:dir", "x/y/z/f:0"}},
		{"regular refused one below", []tarEntry{{name: "x/y/z/f", typ: tar.TypeReg, mode: 0o644}}, 3, nil},
		{"deep regular refused", []tarEntry{{name: deep, typ: tar.TypeReg, mode: 0o644}}, 12, nil},
		// directory entry p/q/: its own header pays for q, so only p is extra
		{"directory passes at the bound", []tarEntry{{name: "p/q/", typ: tar.TypeDir, mode: 0o755}}, 2,
			[]string{"p:dir", "p/q:dir"}},
		{"directory refused one below", []tarEntry{{name: "p/q/", typ: tar.TypeDir, mode: 0o755}}, 1, nil},
		{"symlink passes at the bound", []tarEntry{{name: "s/t/l", typ: tar.TypeSymlink, link: "x"}}, 3,
			[]string{"s:dir", "s/t:dir", "s/t/l:1"}}, // a symlink's size is its target's length
		{"symlink refused one below", []tarEntry{{name: "s/t/l", typ: tar.TypeSymlink, link: "x"}}, 2, nil},
		{"hard link passes at the bound", []tarEntry{
			{name: "seed", typ: tar.TypeReg, mode: 0o644, body: "z"},
			{name: "h/i/b", typ: tar.TypeLink, link: "seed"},
		}, 4, []string{"seed:1", "h:dir", "h/i:dir", "h/i/b:1"}},
		{"hard link refused one below", []tarEntry{
			{name: "seed", typ: tar.TypeReg, mode: 0o644, body: "z"},
			{name: "h/i/b", typ: tar.TypeLink, link: "seed"},
		}, 3, []string{"seed:1"}},
		// parents that already exist are free
		{"existing parents are free", []tarEntry{
			{name: "e/", typ: tar.TypeDir, mode: 0o755},
			{name: "e/f", typ: tar.TypeReg, mode: 0o644},
		}, 2, []string{"e:dir", "e/f:0"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if strings.Contains(c.name, "symlink") {
				skipOnWASI(t, wasiNoSymlink)
			}
			dest := t.TempDir()
			err := ExtractWithLimits(tar.NewReader(bytes.NewReader(buildExtractTar(t, c.entries))), dest, 0, ExtractLimits{MaxEntries: c.max})
			if c.want == nil {
				if !errors.Is(err, ErrExtractTooManyEntries) {
					t.Fatalf("got %v, want ErrExtractTooManyEntries", err)
				}
				wantTree(t, dest) // refused BEFORE the directories were made
				return
			}
			if strings.Contains(c.name, "refused") {
				if !errors.Is(err, ErrExtractTooManyEntries) {
					t.Fatalf("got %v, want ErrExtractTooManyEntries", err)
				}
			} else if err != nil {
				t.Fatalf("got %v, want success", err)
			}
			wantTree(t, dest, c.want...)
		})
	}
}

// The bomb: a handful of headers, each naming a path of ~1900 components. The
// header count is nowhere near the bound; the directories they imply are. The
// assertion is the refusal and an EMPTY destination: not one directory made.
func TestExtractBombDeepPathsRefusedBeforeAnyDirectoryIsMade(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i := 0; i < 8; i++ {
		name := fmt.Sprintf("b%d/", i) + strings.Repeat("a/", 1900) + "f"
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	err := ExtractWithLimits(tar.NewReader(bytes.NewReader(buf.Bytes())), dest, 0, ExtractLimits{MaxEntries: 1000})
	if !errors.Is(err, ErrExtractTooManyEntries) {
		t.Fatalf("got %v, want ErrExtractTooManyEntries", err)
	}
	wantTree(t, dest)
}

// A refusal LEAVES what an earlier entry wrote, also when the refused entry
// reuses that entry's name: the budget is checked before the name is unlinked.
func TestExtractHardLinkBudgetRefusalLeavesAnEarlierFile(t *testing.T) {
	defer swap(&extLink, func(string, string) error { return syscall.EPERM })()
	dest := t.TempDir()
	entries := []tarEntry{
		{name: "src", typ: tar.TypeReg, mode: 0o644, body: "12345678"},
		{name: "g", typ: tar.TypeReg, mode: 0o644, body: "ABCDEFGH"},
		{name: "g", typ: tar.TypeLink, link: "src"}, // 4 bytes left, the copy needs 8
	}
	err := ExtractWithLimits(tar.NewReader(bytes.NewReader(buildExtractTar(t, entries))), dest, 0, ExtractLimits{MaxBytes: 20})
	if !errors.Is(err, ErrExtractTooLarge) {
		t.Fatalf("got %v, want ErrExtractTooLarge", err)
	}
	if b, rerr := os.ReadFile(filepath.Join(dest, "g")); rerr != nil || string(b) != "ABCDEFGH" {
		t.Fatalf("the earlier file was destroyed by the refusal: %q, %v", b, rerr)
	}
	wantTree(t, dest, "src:8", "g:8")
}

// A hard link that works writes no bytes: what was reserved for the copy that
// did not happen goes back, so the entries after it still fit.
func TestExtractHardLinkReservationIsRefundedWhenTheLinkWorks(t *testing.T) {
	defer swap(&extLink, func(string, string) error { return nil })()
	dest := t.TempDir()
	entries := []tarEntry{
		{name: "src", typ: tar.TypeReg, mode: 0o644, body: "12345678"},
		{name: "g", typ: tar.TypeReg, mode: 0o644, body: "ABCDEFGH"},
		{name: "g", typ: tar.TypeLink, link: "src"}, // reserves 8 of the 8 left, then refunds
		{name: "h", typ: tar.TypeReg, mode: 0o644, body: "IJKLMNOP"},
	}
	err := ExtractWithLimits(tar.NewReader(bytes.NewReader(buildExtractTar(t, entries))), dest, 0, ExtractLimits{MaxBytes: 24})
	if err != nil {
		t.Fatalf("got %v: the reservation was not refunded", err)
	}
	wantTree(t, dest, "src:8", "h:8") // the stub link made nothing, and g was unlinked
}

// ErrExtractBadSize is documented as unreachable through a tar stream because
// archive/tar refuses a negative size first. This holds that statement: a
// header whose size field is the base-256 encoding of -1.
func TestExtractNegativeSizeIsATarHeaderError(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "f", Mode: 0o644, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	for i := 124; i < 136; i++ {
		raw[i] = 0xFF // size = -1, base-256
	}
	for i := 148; i < 156; i++ {
		raw[i] = ' '
	}
	var sum int
	for _, b := range raw[:512] {
		sum += int(b)
	}
	copy(raw[148:156], fmt.Sprintf("%06o\x00 ", sum))

	dest := t.TempDir()
	err := Extract(tar.NewReader(bytes.NewReader(raw)), dest, 0)
	if !errors.Is(err, tar.ErrHeader) {
		t.Fatalf("got %v, want tar.ErrHeader", err)
	}
	if errors.Is(err, ErrExtractBadSize) {
		t.Fatalf("the budget saw the header: %v", err)
	}
	wantTree(t, dest)
}

type countingReader struct{ n int }

func (c *countingReader) Read(p []byte) (int, error) { c.n++; return 0, io.EOF }
