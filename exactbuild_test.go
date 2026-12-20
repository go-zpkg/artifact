package artifact

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// twoBuilds installs two builds of acme.org/tool 1.0.0 by hand, the first
// carrying the seed marker, and returns the store and the two prefixes.
func twoBuilds(t *testing.T) (dir, seeded, other string) {
	t.Helper()
	dir = t.TempDir()
	v := ParseVer("1.0.0")
	seeded = StoreBuildPrefix(dir, "acme.org/tool", v, hashOf("seed"))
	other = StoreBuildPrefix(dir, "acme.org/tool", v, hashOf("source"))
	for _, p := range []string{seeded, other} {
		if err := os.MkdirAll(filepath.Join(p, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "bin", "tool"), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := markSeedPrefix(seeded, "sha256:seed"); err != nil {
		t.Fatal(err)
	}
	return dir, seeded, other
}

func withSeedInForce(t *testing.T) {
	t.Helper()
	seedMu.Lock()
	old := seedSource
	seedSource = "seed.test/registry"
	seedMu.Unlock()
	t.Cleanup(func() {
		seedMu.Lock()
		seedSource = old
		seedMu.Unlock()
	})
}

func exactFixture() map[string]fakePkg {
	return map[string]fakePkg{
		"acme.org/tool": {versions: []string{"1.0.0"}, yaml: "provides:\n  - bin/tool\n", files: map[string]string{"bin/tool": "x"}},
		"gnu.org/glibc": {versions: []string{"2.44.0"}, yaml: "provides:\n  - bin/ldd\n", files: map[string]string{"lib/glibc-2.44/libc.so.6": "x"}},
	}
}

// The defect: with two builds of one version installed, nothing named a
// prefix and every consumer dropped the project without a word.
func TestTwoBuildsOfOneVersionAreAmbiguousToAnUnboundVersion(t *testing.T) {
	dir, _, _ := twoBuilds(t)
	if p, ok := ResolveBuild(dir, "acme.org/tool", ParseVer("1.0.0")); ok {
		t.Fatalf("ResolveBuild picked %s among two builds", p)
	}
	closure := []Resolved{{"acme.org/tool", ParseVer("1.0.0")}}
	if got := PrefixOf("acme.org/tool", closure, dir); got != "" {
		if _, err := os.Stat(got); err == nil {
			t.Fatalf("an ambiguous version resolved to %s", got)
		}
	}
	err := RequireBuilds(closure, dir)
	if err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("RequireBuilds = %v, want an ambiguity refusal", err)
	}
}

func TestRequireBuildsTellsNotInstalledFromAmbiguous(t *testing.T) {
	err := RequireBuilds([]Resolved{{"acme.org/tool", ParseVer("1.0.0")}}, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "not installed") || strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("RequireBuilds on an empty store = %v, want not installed", err)
	}
}

func TestCompleteClosureBindsTheSeedBuildAmongTwo(t *testing.T) {
	defer fakeServer(t, exactFixture())()
	dir, seeded, other := twoBuilds(t)
	withSeedInForce(t)
	closure, err := CompleteClosure(map[string]string{"acme.org/tool": "*"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	got := PrefixOf("acme.org/tool", closure, dir)
	if got != seeded {
		t.Fatalf("PrefixOf = %q, want the seeded build %q (not %q)", got, seeded, other)
	}
	for _, p := range prefixesOf(closure, dir) {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("prefix of a completed closure does not exist: %v", err)
		}
	}
	// No third build was fetched.
	if n := len(buildsOf(dir, "acme.org/tool", ParseVer("1.0.0"))); n != 2 {
		t.Errorf("%d builds installed, want the 2 that were there", n)
	}
}

func TestCompleteClosureInstallsAndBindsTheFetchedBuildWithoutASeed(t *testing.T) {
	defer fakeServer(t, exactFixture())()
	dir, seeded, other := twoBuilds(t)
	closure, err := CompleteClosure(map[string]string{"acme.org/tool": "*"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	got := PrefixOf("acme.org/tool", closure, dir)
	if got == "" || got == seeded || got == other {
		t.Fatalf("PrefixOf = %q, want the fetched build, distinct from %q and %q", got, seeded, other)
	}
	if _, err := os.Stat(got); err != nil {
		t.Fatalf("bound prefix does not exist: %v", err)
	}
	// The registry key is untouched: a completed closure fetches by the
	// published tag, not by an on-disk hash.
	for _, r := range closure {
		if r.Project == "acme.org/tool" && r.Version.Variant != "" {
			t.Errorf("Variant = %q, want it left empty", r.Version.Variant)
		}
	}
	// A second run finds the build and fetches nothing new.
	again, err := CompleteClosure(map[string]string{"acme.org/tool": "*"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if PrefixOf("acme.org/tool", again, dir) != got {
		t.Errorf("second completion bound a different build")
	}
	if n := len(buildsOf(dir, "acme.org/tool", ParseVer("1.0.0"))); n != 3 {
		t.Errorf("%d builds installed, want 3", n)
	}
}

func TestSeedBuildOfNeedsExactlyOneMarker(t *testing.T) {
	dir, _, other := twoBuilds(t)
	r := Resolved{"acme.org/tool", ParseVer("1.0.0")}
	if _, ok := seedBuildOf(dir, r); ok {
		t.Error("seedBuildOf answered with no seed in force")
	}
	withSeedInForce(t)
	if h, ok := seedBuildOf(dir, r); !ok || h != hashOf("seed") {
		t.Errorf("seedBuildOf = %q, %v; want the seeded build", h, ok)
	}
	if err := markSeedPrefix(other, "sha256:other"); err != nil {
		t.Fatal(err)
	}
	if h, ok := seedBuildOf(dir, r); ok {
		t.Errorf("two seeded builds are ambiguous, seedBuildOf = %q", h)
	}
	if _, ok := seedBuildOf(dir, Resolved{"acme.org/tool", ParseVer("1.0.0").WithBuild(hashOf("seed"))}); ok {
		t.Error("a version already bound must not be re-chosen")
	}
}
