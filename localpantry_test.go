package artifact

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func writePantryFile(t *testing.T, dir, project, name, body string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(project), name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func setPantries(t *testing.T, overlay, base string) {
	t.Helper()
	o, p := PantryOverlay, PantryBase
	t.Cleanup(func() { PantryOverlay, PantryBase = o, p })
	PantryOverlay, PantryBase = overlay, base
}

func TestLocalPantryHit(t *testing.T) {
	base := t.TempDir()
	writePantryFile(t, base, "a.org", "package.yml", "dependencies:\n  zlib.net: 1\n")
	setPantries(t, "", base)
	body, err := fetchRecipe("a.org")
	if err != nil || !strings.Contains(string(body), "zlib.net") {
		t.Fatalf("local base: %s, %v", body, err)
	}
}

// The overlay is consulted first and a miss falls back to the base, exactly as
// it does over HTTP; HCL wins over YAML inside one directory.
func TestLocalPantryOverlayFallsBackToBase(t *testing.T) {
	over, base := t.TempDir(), t.TempDir()
	writePantryFile(t, over, "a.org", "package.hcl", "dependencies = { \"openssl.org\" = \"^3\" }\n")
	writePantryFile(t, base, "a.org", "package.yml", "dependencies:\n  openssl.org: ^1.1\n")
	writePantryFile(t, base, "b.org", "package.yml", "dependencies:\n  zlib.net: 1\n")
	setPantries(t, over, base)
	body, err := fetchRecipe("a.org")
	if err != nil || !strings.Contains(string(body), "^3") {
		t.Fatalf("overlay must win: %s, %v", body, err)
	}
	body, err = fetchRecipe("b.org")
	if err != nil || !strings.Contains(string(body), "zlib.net") {
		t.Fatalf("fall back to base: %s, %v", body, err)
	}
	if _, err := fetchRecipe("nowhere.org"); err == nil {
		t.Fatal("a project in neither tree must be an error")
	}
	// FetchService reads the same two directories.
	writePantryFile(t, over, "svc.org", "package.hcl", "service \"svc\" { command = \"svc\" }\n")
	if s, err := FetchService("b.org"); err != nil || s != nil {
		t.Fatalf("FetchService without a block: %v, %v", s, err)
	}
	if s, err := FetchService("svc.org"); err != nil || s == nil || s.Command != "svc" {
		t.Fatalf("FetchService overlay hit: %v, %v", s, err)
	}
}

func TestLocalPantryMissIsNotFound(t *testing.T) {
	dir := t.TempDir()
	_, err := pantryGet(dir, "a.org", "package.hcl")
	if !isNotFound(err) {
		t.Fatalf("a missing file must read as a 404, got %v", err)
	}
}

func TestLocalPantryMissingDirectoryIsAnError(t *testing.T) {
	_, err := pantryGet(filepath.Join(t.TempDir(), "gone"), "a.org", "package.hcl")
	if err == nil || isNotFound(err) {
		t.Fatalf("a missing pantry directory is a misconfiguration, got %v", err)
	}
}

func TestLocalPantryTraversalRefused(t *testing.T) {
	outer := t.TempDir()
	base := filepath.Join(outer, "pantry")
	writePantryFile(t, outer, "secret.org", "package.hcl", "x = 1\n")
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"../secret.org", "a.org/../../secret.org", "/etc", "..", ""} {
		if _, err := pantryGet(base, name, "package.hcl"); err == nil || isNotFound(err) {
			t.Errorf("project %q: want a refusal, got %v", name, err)
		}
	}
	// fetchSide refuses the name before it reaches the disk.
	if _, _, err := fetchSide(base, "../secret.org"); err == nil {
		t.Error("fetchSide must refuse a traversing name")
	}
	// A symlink out of the directory is refused by os.Root, not followed.
	if err := os.Symlink(filepath.Join(outer, "secret.org"), filepath.Join(base, "link.org")); err == nil {
		if b, err := pantryGet(base, "link.org", "package.hcl"); err == nil || isNotFound(err) {
			t.Errorf("a symlink out of the pantry was followed: %q, %v", b, err)
		}
	}
}

// Anything but a missing file is an error: reading a permission failure as an
// absence would resolve the recipe the overlay exists to replace, in silence.
func TestLocalPantryPermissionErrorIsNotAbsence(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("file modes are not enforced here")
	}
	dir := t.TempDir()
	writePantryFile(t, dir, "a.org", "package.hcl", "x = 1\n")
	p := filepath.Join(dir, "a.org", "package.hcl")
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(p, 0o644)
	if _, err := os.ReadFile(p); err == nil {
		t.Skip("this platform (wasip1, for one) does not enforce file modes")
	}
	_, err := pantryGet(dir, "a.org", "package.hcl")
	if err == nil || isNotFound(err) {
		t.Fatalf("a permission error must stay an error, got %v", err)
	}
	// and through fetchSide: no fall-through to the next file or pantry.
	if _, ok, err := fetchSide(dir, "a.org"); err == nil || ok {
		t.Fatalf("fetchSide: ok=%v err=%v", ok, err)
	}
}

func TestLocalPantryDirectoryInPlaceOfFileIsAnError(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "a.org", "package.hcl"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := pantryGet(dir, "a.org", "package.hcl"); err == nil || isNotFound(err) {
		t.Fatalf("got %v", err)
	}
}

func TestLocalPantryReadIsBounded(t *testing.T) {
	dir := t.TempDir()
	writePantryFile(t, dir, "a.org", "package.hcl", strings.Repeat("#", maxLocalRecipeBytes+1))
	if _, err := pantryGet(dir, "a.org", "package.hcl"); err == nil || isNotFound(err) {
		t.Fatalf("an oversize file must be refused, got %v", err)
	}
	writePantryFile(t, dir, "b.org", "package.hcl", strings.Repeat("#", maxLocalRecipeBytes))
	if _, err := pantryGet(dir, "b.org", "package.hcl"); err != nil {
		t.Fatalf("a file at the bound is accepted: %v", err)
	}
}

func TestApplyEnvLocalPantry(t *testing.T) {
	o, p := PantryOverlay, PantryBase
	defer func() { PantryOverlay, PantryBase = o, p }()
	base, over := t.TempDir(), t.TempDir()
	applyEnv(func(k string) string {
		switch k {
		case "ZPKG_RECIPES":
			return base + "/"
		case "ZPKG_RECIPES_OVERLAY":
			return over
		}
		return ""
	})
	if PantryBase != base || PantryOverlay != over {
		t.Fatalf("PantryBase=%q PantryOverlay=%q", PantryBase, PantryOverlay)
	}
	if !isLocalPantry(PantryBase) || !isLocalPantry(PantryOverlay) {
		t.Error("an absolute path is a local pantry")
	}
	for _, u := range []string{"https://x.example/projects", "http://h/p", "file:///pantry", "relative/dir", ""} {
		if isLocalPantry(u) {
			t.Errorf("%q must not be a local pantry", u)
		}
	}
}

func FuzzLocalPantryRead(f *testing.F) {
	for _, s := range []string{"a.org", "../x", "a/../../x", "/abs", "a\x00b", "..", "a/./b", strings.Repeat("../", 40)} {
		f.Add(s)
	}
	outer := f.TempDir()
	base := filepath.Join(outer, "pantry")
	if err := os.MkdirAll(base, 0o755); err != nil {
		f.Fatal(err)
	}
	const secret = "SECRET-OUTSIDE"
	if err := os.WriteFile(filepath.Join(outer, "package.hcl"), []byte(secret), 0o644); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, project string) {
		b, err := pantryGet(base, project, "package.hcl")
		if err == nil && strings.Contains(string(b), secret) {
			t.Fatalf("project %q read outside the pantry", project)
		}
	})
}
