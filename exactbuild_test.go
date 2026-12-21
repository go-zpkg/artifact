package artifact

import (
	"errors"
	"io"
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

// A member that installed to nothing must refuse the whole completion, in the
// words of the problem, instead of reaching consumers that skip it.
func TestCompleteClosureRefusesAMemberWithNoPrefix(t *testing.T) {
	defer fakeServer(t, exactFixture())()
	old := closureInstall
	closureInstall = func(r Resolved, _, _, _ string) (Resolved, bool, error) { return r, true, nil }
	defer func() { closureInstall = old }()
	_, err := CompleteClosure(map[string]string{"acme.org/tool": "*"}, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("CompleteClosure = %v, want a not-installed refusal", err)
	}
}

// An install failure is reported as itself, not as the "not installed" that
// RequireBuilds would say a moment later.
func TestCompleteClosureReportsTheInstallFailureItself(t *testing.T) {
	defer fakeServer(t, map[string]fakePkg{
		"x/y": {versions: []string{"1.0.0"}, yaml: "provides:\n  - bin/y\n", noArtifact: map[string]bool{"1.0.0": true}},
	})()
	_, err := CompleteClosure(map[string]string{"x/y": "*"}, t.TempDir())
	if err == nil || strings.Contains(err.Error(), "not installed under") {
		t.Fatalf("CompleteClosure = %v, want the install error", err)
	}
}

// The seam's error is the one returned, unwrapped by nothing later: a dropped
// install error would surface, if at all, as some other complaint.
func TestCompleteClosureReturnsTheSeamInstallError(t *testing.T) {
	defer fakeServer(t, exactFixture())()
	boom := errors.New("install exploded")
	old := closureInstall
	closureInstall = func(r Resolved, _, _, _ string) (Resolved, bool, error) { return r, false, boom }
	defer func() { closureInstall = old }()
	_, err := CompleteClosure(map[string]string{"acme.org/tool": "*"}, t.TempDir())
	if !errors.Is(err, boom) {
		t.Fatalf("CompleteClosure = %v, want the seam's install error", err)
	}
}

// When the build the fetched artifact IS already sits among several builds,
// InstallBuild binds it and extracts nothing over it.
func TestInstallBuildDoesNotReextractAnInstalledBuild(t *testing.T) {
	defer fakeServer(t, exactFixture())()
	osn, arch := HostSlug()
	dir, _, _ := twoBuilds(t)
	r := Resolved{"acme.org/tool", ParseVer("1.0.0")}
	first, installed, err := InstallBuild(r, dir, osn, arch)
	if err != nil || !installed {
		t.Fatalf("first InstallBuild = %v, %v, %v; want a fresh install", first, installed, err)
	}
	p, ok := ResolveBuild(dir, first.Project, first.Version)
	if !ok {
		t.Fatalf("the installed build %v does not resolve", first.Version)
	}
	witness := filepath.Join(p, "witness")
	if err := os.WriteFile(witness, []byte("kept"), 0o644); err != nil {
		t.Fatal(err)
	}
	extractions := 0
	old := installExtract
	installExtract = func(r io.Reader, dest string) error { extractions++; return old(r, dest) }
	defer func() { installExtract = old }()
	again, installed, err := InstallBuild(r, dir, osn, arch)
	if extractions != 0 {
		t.Errorf("the second InstallBuild unpacked the artifact %d time(s), want none", extractions)
	}
	if err != nil || installed {
		t.Fatalf("second InstallBuild = %v, %v, %v; want the existing build, not installed", again, installed, err)
	}
	if again.Version.BuildHash() != first.Version.BuildHash() {
		t.Errorf("second InstallBuild bound %q, want %q", again.Version.BuildHash(), first.Version.BuildHash())
	}
	if _, err := os.Stat(witness); err != nil {
		t.Errorf("the installed build was extracted over: %v", err)
	}
}

// A failed extraction installs nothing: the error is returned as itself and no
// build directory is left behind for a later ResolveBuild to take as whole.
func TestInstallBuildRefusesAFailedExtraction(t *testing.T) {
	defer fakeServer(t, exactFixture())()
	osn, arch := HostSlug()
	dir := t.TempDir()
	boom := errors.New("extraction exploded")
	old := installExtract
	installExtract = func(io.Reader, string) error { return boom }
	defer func() { installExtract = old }()
	r := Resolved{"acme.org/tool", ParseVer("1.0.0")}
	got, installed, err := InstallBuild(r, dir, osn, arch)
	if !errors.Is(err, boom) || installed {
		t.Fatalf("InstallBuild = %v, %v, %v; want the extraction error, not installed", got, installed, err)
	}
	if n := len(buildsOf(dir, r.Project, r.Version)); n != 0 {
		t.Errorf("a failed extraction left %d build(s) in the store, want none", n)
	}
	if st, err := os.Stat(StorePrefix(dir, r.Project, r.Version)); err == nil && st.IsDir() {
		t.Errorf("a failed extraction left the version's prefix in the store")
	}
}

func TestImplicitInstallFailureIsReportedAsItself(t *testing.T) {
	setGoos(t, "linux")
	defer fakeServer(t, map[string]fakePkg{
		"acme.org/tool": {versions: []string{"1.0.0"}, yaml: "provides:\n  - bin/tool\n",
			files: map[string]string{"bin/tool": string(minimalELF([]string{"libc.so.6"}))}},
		"gnu.org/glibc": {versions: []string{"2.44.0"}, yaml: "provides:\n  - bin/ld\n", noArtifact: map[string]bool{"2.44.0": true}},
	})()
	_, err := CompleteClosure(map[string]string{"acme.org/tool": "*"}, t.TempDir())
	if err == nil || strings.Contains(err.Error(), "not installed under") {
		t.Fatalf("CompleteClosure = %v, want the install error", err)
	}
}

// A version carrying a Variant is exact: it picks its build among several.
func TestAVariantPicksItsBuildAmongSeveral(t *testing.T) {
	dir, seeded, _ := twoBuilds(t)
	v := ParseVer("1.0.0")
	v.Variant = hashOf("seed")
	if p, ok := ResolveBuild(dir, "acme.org/tool", v); !ok || p != seeded {
		t.Fatalf("ResolveBuild = %q, %v; want %q", p, ok, seeded)
	}
	v.Variant = hashOf("absent")
	if p, ok := ResolveBuild(dir, "acme.org/tool", v); ok {
		t.Fatalf("ResolveBuild found %q for a variant nobody installed", p)
	}
}

// A bound version whose build is gone answers nothing, even beside exactly one
// sibling build that an unbound version would resolve to.
func TestABoundVersionNeverResolvesToASibling(t *testing.T) {
	dir, seeded, other := twoBuilds(t)
	if err := os.RemoveAll(other); err != nil {
		t.Fatal(err)
	}
	unbound := ParseVer("1.0.0")
	if p, ok := ResolveBuild(dir, "acme.org/tool", unbound); !ok || p != seeded {
		t.Fatalf("control: unbound ResolveBuild = %q, %v; want the one build %q", p, ok, seeded)
	}
	if p, ok := ResolveBuild(dir, "acme.org/tool", unbound.withBuild(hashOf("absent"))); ok {
		t.Fatalf("ResolveBuild handed the sibling %q to a version bound to an absent build", p)
	}
}

// A bound version fetched again must come back as that build; an artifact
// whose digest names another build is refused and nothing is installed.
func TestInstallBuildRefusesAnArtifactOfAnotherBuild(t *testing.T) {
	defer fakeServer(t, exactFixture())()
	osn, arch := HostSlug()
	dir := t.TempDir()
	r := Resolved{"acme.org/tool", ParseVer("1.0.0").withBuild(hashOf("absent"))}
	got, installed, err := InstallBuild(r, dir, osn, arch)
	if err == nil || installed || !strings.Contains(err.Error(), "is bound to build "+hashOf("absent")) {
		t.Fatalf("InstallBuild = %v, %v, %v; want a refusal naming the bound build", got, installed, err)
	}
	if n := len(buildsOf(dir, "acme.org/tool", ParseVer("1.0.0"))); n != 0 {
		t.Errorf("the refused artifact left %d build(s) in the store, want none", n)
	}
}

// One installed build needs no seed rule: ResolveBuild already answers.
func TestSeedBuildOfLeavesASingleBuildToResolveBuild(t *testing.T) {
	dir, _, other := twoBuilds(t)
	if err := os.RemoveAll(other); err != nil {
		t.Fatal(err)
	}
	withSeedInForce(t)
	if h, ok := seedBuildOf(dir, Resolved{"acme.org/tool", ParseVer("1.0.0")}); ok {
		t.Errorf("seedBuildOf = %q with a single build", h)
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
	if _, ok := seedBuildOf(dir, Resolved{"acme.org/tool", ParseVer("1.0.0").withBuild(hashOf("seed"))}); ok {
		t.Error("a version already bound must not be re-chosen")
	}
}
