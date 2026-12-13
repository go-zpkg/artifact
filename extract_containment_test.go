package artifact

import (
	"archive/tar"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The lexical containment checks in extSafeTarget and extLinkSource are the
// first line of defence; extSafeParents is the second for targets only. A
// hard-link SOURCE has no second line, so these tests assert the effect on
// disk: the victim outside dest is unchanged and nothing was created.

func TestExtSafeTargetAndLinkSourceRefuseNamesOutsideDest(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "dest")
	for _, name := range []string{"../x", "a/../../x", "a/b/../../../x"} {
		if tgt, ok, err := extSafeTarget(dest, name, 0); !errors.Is(err, ErrInsecurePath) || ok || tgt != "" {
			t.Errorf("extSafeTarget(%q) = %q, %v, %v; want a refusal", name, tgt, ok, err)
		}
		if src, err := extLinkSource(dest, name, 0); !errors.Is(err, ErrInsecurePath) || src != "" {
			t.Errorf("extLinkSource(%q) = %q, %v; want a refusal", name, src, err)
		}
	}
	// the sibling that merely shares dest as a string prefix is outside too
	if _, ok, err := extSafeTarget(dest, "../dest-evil/x", 0); !errors.Is(err, ErrInsecurePath) || ok {
		t.Errorf("sibling sharing the prefix accepted: ok=%v err=%v", ok, err)
	}
	if _, err := extLinkSource(dest, "../dest-evil/x", 0); !errors.Is(err, ErrInsecurePath) {
		t.Errorf("link source in a sibling sharing the prefix accepted: %v", err)
	}
	if _, ok, err := extSafeTarget(dest, "a/b", 0); err != nil || !ok {
		t.Errorf("a name inside dest was refused: ok=%v err=%v", ok, err)
	}
	if _, err := extLinkSource(dest, "a/b", 0); err != nil {
		t.Errorf("a link source inside dest was refused: %v", err)
	}
}

func TestExtractNamesOutsideDestTouchNothingOutside(t *testing.T) {
	cases := []struct {
		name    string
		entries []tarEntry
	}{
		{"regular file", []tarEntry{{name: "../victim", typ: tar.TypeReg, mode: 0o644, body: "OVERWRITTEN"}}},
		{"nested traversal", []tarEntry{{name: "a/../../victim", typ: tar.TypeReg, mode: 0o644, body: "OVERWRITTEN"}}},
		{"hard link source", []tarEntry{{name: "b", typ: tar.TypeLink, link: "../victim"}}},
		{"hard link source nested", []tarEntry{{name: "b", typ: tar.TypeLink, link: "a/../../victim"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			parent := t.TempDir()
			dest := filepath.Join(parent, "dest")
			if err := os.Mkdir(dest, 0o755); err != nil {
				t.Fatal(err)
			}
			victim := filepath.Join(parent, "victim")
			if err := os.WriteFile(victim, []byte("VICTIM-ORIGINAL"), 0o644); err != nil {
				t.Fatal(err)
			}
			err := extract(buildExtractTar(t, c.entries), dest, 0)
			// The EFFECT first: bytes and paths on disk.
			if b, rerr := os.ReadFile(victim); rerr != nil || string(b) != "VICTIM-ORIGINAL" {
				t.Errorf("the file outside dest changed: %q, %v", b, rerr)
			}
			if ents, _ := os.ReadDir(dest); len(ents) != 0 {
				t.Errorf("dest is not empty after the refusal: %d entries", len(ents))
			}
			if ents, _ := os.ReadDir(parent); len(ents) != 2 {
				t.Errorf("the parent directory gained or lost entries: %d", len(ents))
			}
			if !errors.Is(err, ErrInsecurePath) {
				t.Errorf("got %v, want ErrInsecurePath", err)
			}
		})
	}
}

// TestExtractHardLinkParentMkdirFailureStopsBeforeTheLink holds the guard on
// the MkdirAll of a hard link's parent. Without the guard the failure is
// swallowed, extLink is attempted into a directory that was never made and the
// error that surfaces comes from somewhere else, so TestExtractSeamErrors
// (which only asks for SOME error) cannot tell. This test asserts the EFFECT:
// the caller gets the mkdir error itself, neither link primitive is called,
// and nothing of the link or its parent exists on disk.
func TestExtractHardLinkParentMkdirFailureStopsBeforeTheLink(t *testing.T) {
	boom := errors.New("mkdir boom")
	data := buildExtractTar(t, []tarEntry{
		{name: "a", typ: tar.TypeReg, mode: 0o644, body: "x"},
		{name: "sub/b", typ: tar.TypeLink, link: "a"},
	})
	dest := t.TempDir()

	var linkCalls, copyCalls int
	defer swap(&extLink, func(string, string) error { linkCalls++; return nil })()
	defer swap(&extCopyLink, func(string, string) error { copyCalls++; return nil })()
	defer swap(&extMkdirAll, func(p string, m os.FileMode) error {
		if filepath.Base(p) == "sub" {
			return boom
		}
		return os.MkdirAll(p, m)
	})()

	err := extract(data, dest, 0)
	if !errors.Is(err, boom) {
		t.Fatalf("extract returned %v, want the mkdir error itself", err)
	}
	if linkCalls != 0 || copyCalls != 0 {
		t.Fatalf("the link was attempted after its parent failed: link=%d copy=%d", linkCalls, copyCalls)
	}
	if _, serr := os.Lstat(filepath.Join(dest, "sub")); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("sub exists on disk after the refusal: %v", serr)
	}
	if b, rerr := os.ReadFile(filepath.Join(dest, "a")); rerr != nil || string(b) != "x" {
		t.Fatalf("the first entry should be intact, got %q, %v", b, rerr)
	}
}
