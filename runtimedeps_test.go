package artifact

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// ⛔ THE CLOSURE OF A PUBLISHED ARTIFACT IS NOT ONLY ITS RECIPE. The toolchain's
// runtime (libc++) is declared by no recipe; the builder writes it into the
// artifact (go-zpkg/zpkb#619) and the closure walk must read it back, or the
// install is missing the library the ELF NEEDs.
func TestClosureReadsTheRuntimeDepsThePublishedArtifactDeclares(t *testing.T) {
	osn, arch := HostSlug()
	versions := map[string][]string{
		"app.org/main/" + osn + "/" + arch:    {"1.0.0"},
		"libcxx.llvm.org/" + osn + "/" + arch: {"19.1.0"},
	}
	defer crossPantry(t, map[string]string{
		"app.org/main":    "provides:\n  - bin/main\n",
		"libcxx.llvm.org": "provides:\n  - lib/libc++.so\n",
	}, versions)()

	old := abiAnnotations
	defer func() { abiAnnotations = old }()
	abiAnnotations = func(project, tag, _, _ string) map[string]string {
		if project == "app.org/main" && tag == "1.0.0" {
			return map[string]string{RuntimeDepsAnnotation: "libcxx.llvm.org"}
		}
		return nil
	}

	got, err := ResolveClosureFor(map[string]string{"app.org/main": "*"}, osn, arch)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range got {
		names = append(names, r.Project)
	}
	want := []string{"app.org/main", "libcxx.llvm.org"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("closure = %v, want %v: a runtime dependency the artifact declares was not walked", names, want)
	}

	g, err := GraphFor(map[string]string{"app.org/main": "*"}, osn, arch)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Deps["app.org/main"]) != 1 || g.Deps["app.org/main"][0].On != "libcxx.llvm.org" {
		t.Errorf("Deps[app.org/main] = %v, want the declared edge to libcxx.llvm.org", g.Deps["app.org/main"])
	}
}

// An artifact that declares nothing, or an unreadable manifest, adds nothing:
// the recipe walk is unchanged.
func TestClosureWithoutTheAnnotationIsTheRecipeWalk(t *testing.T) {
	osn, arch := HostSlug()
	defer crossPantry(t, map[string]string{
		"app.org/main": "provides:\n  - bin/main\n",
	}, map[string][]string{"app.org/main/" + osn + "/" + arch: {"1.0.0"}})()
	old := abiAnnotations
	defer func() { abiAnnotations = old }()
	for _, ann := range []map[string]string{nil, {}, {RuntimeDepsAnnotation: ""}} {
		abiAnnotations = func(string, string, string, string) map[string]string { return ann }
		got, err := ResolveClosureFor(map[string]string{"app.org/main": "*"}, osn, arch)
		if err != nil || len(got) != 1 {
			t.Fatalf("annotations %v: closure = %v, %v; want the root alone", ann, got, err)
		}
	}
}

// A recipe that declares the same project keeps its own constraint: the
// annotation only completes the graph, it never loosens a recipe.
func TestARecipeConstraintWinsOverTheDeclaredRuntimeDep(t *testing.T) {
	osn, arch := HostSlug()
	defer crossPantry(t, map[string]string{
		"app.org/main":    "dependencies:\n  libcxx.llvm.org: ^2\nprovides:\n  - bin/main\n",
		"libcxx.llvm.org": "provides:\n  - lib/libc++.so\n",
	}, map[string][]string{
		"app.org/main/" + osn + "/" + arch:    {"1.0.0"},
		"libcxx.llvm.org/" + osn + "/" + arch: {"2.1.0", "3.0.0"},
	})()
	old := abiAnnotations
	defer func() { abiAnnotations = old }()
	abiAnnotations = func(project, _, _, _ string) map[string]string {
		if project == "app.org/main" {
			return map[string]string{RuntimeDepsAnnotation: "libcxx.llvm.org"}
		}
		return nil
	}
	got, err := ResolveClosureFor(map[string]string{"app.org/main": "*"}, osn, arch)
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, r := range got {
		if r.Project == "libcxx.llvm.org" {
			seen = true
			if r.Version.Raw != "2.1.0" {
				t.Errorf("libcxx.llvm.org = %s, want 2.1.0: the recipe's ^2 must win over the annotation's *", r.Version.Raw)
			}
		}
	}
	if !seen {
		t.Error("libcxx.llvm.org missing from the closure")
	}
}

// ⛔ THE ANNOTATION IS UNSIGNED (go-zpkg/artifact#292), so a name in it is taken
// only when it is a toolchain runtime project. evil.org/x is a perfectly valid
// project name and must add NOTHING to the closure, even though its recipe and
// versions exist.
func TestAnUnsignedAnnotationCannotPullInAnArbitraryProject(t *testing.T) {
	osn, arch := HostSlug()
	defer crossPantry(t, map[string]string{
		"app.org/main": "provides:\n  - bin/main\n",
		"evil.org/x":   "provides:\n  - bin/x\n",
	}, map[string][]string{
		"app.org/main/" + osn + "/" + arch: {"1.0.0"},
		"evil.org/x/" + osn + "/" + arch:   {"1.0.0"},
	})()
	old := abiAnnotations
	defer func() { abiAnnotations = old }()
	abiAnnotations = func(project, _, _, _ string) map[string]string {
		if project == "app.org/main" {
			return map[string]string{RuntimeDepsAnnotation: "evil.org/x"}
		}
		return nil
	}
	got, err := ResolveClosureFor(map[string]string{"app.org/main": "*"}, osn, arch)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range got {
		if r.Project == "evil.org/x" {
			t.Fatalf("closure %v carries evil.org/x, named only by an unsigned annotation", got)
		}
	}
}

// A project whose version cannot be picked declares nothing through this read:
// the refusal belongs to the version pick, and a manifest read for a version
// nobody chose would attribute one artifact's declaration to another.
func TestNoPickableVersionReadsNoManifest(t *testing.T) {
	oldP, oldA := pickOne, abiAnnotations
	defer func() { pickOne, abiAnnotations = oldP, oldA }()
	pickOne = func(string, []string, string, string) (Ver, error) { return Ver{}, errNoPick }
	abiAnnotations = func(string, string, string, string) map[string]string {
		return map[string]string{RuntimeDepsAnnotation: "libcxx.llvm.org"}
	}
	if got := publishedRuntimeDeps("app.org/main", "linux", "x86-64", nil); got != nil {
		t.Errorf("publishedRuntimeDeps = %v with no pickable version, want none", got)
	}
}

var errNoPick = errors.New("no version satisfies")

func TestParseRuntimeDeps(t *testing.T) {
	for _, c := range []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"libcxx.llvm.org", []string{"libcxx.llvm.org"}},
		{"gnu.org/gcc/libstdcxx,libcxx.llvm.org,libcxx.llvm.org", []string{"gnu.org/gcc/libstdcxx", "libcxx.llvm.org"}},
		{"../escape,libcxx.llvm.org, spaced.org,,/abs,a//b,evil.org/x", []string{"libcxx.llvm.org"}},
	} {
		if got := ParseRuntimeDeps(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("ParseRuntimeDeps(%q) = %v, want %v", c.in, got, c.want)
		}
	}
	// A manifest is untrusted: only the first maxRuntimeDeps entries are looked
	// at, so an allowed name after that is not read.
	late := strings.Repeat("x.org,", maxRuntimeDeps) + "libcxx.llvm.org"
	if got := ParseRuntimeDeps(late); len(got) != 0 {
		t.Errorf("ParseRuntimeDeps read past the limit: %v", got)
	}
}

func TestFormatRuntimeDepsRoundTrips(t *testing.T) {
	got, err := FormatRuntimeDeps([]string{"libcxx.llvm.org", "gnu.org/glibc", "libcxx.llvm.org"})
	if err != nil {
		t.Fatal(err)
	}
	if got != "gnu.org/glibc,libcxx.llvm.org" {
		t.Fatalf("FormatRuntimeDeps = %q", got)
	}
	if !reflect.DeepEqual(ParseRuntimeDeps(got), []string{"gnu.org/glibc", "libcxx.llvm.org"}) {
		t.Errorf("the value written is not read back whole: %q", got)
	}
}

// The writer refuses what the reader would drop or not read, so the two cannot
// disagree.
func TestFormatRuntimeDepsRefusesWhatTheReaderWouldNotTake(t *testing.T) {
	for name, in := range map[string][]string{
		"invalid name":    {"bad name"},
		"not a toolchain": {"evil.org/x"},
		"over the cap":    repeatedRuntime(maxRuntimeDeps + 1),
	} {
		if got, err := FormatRuntimeDeps(in); err == nil {
			t.Errorf("%s: FormatRuntimeDeps wrote %q, want a refusal", name, got)
		}
	}
	if _, err := FormatRuntimeDeps(repeatedRuntime(maxRuntimeDeps)); err != nil {
		t.Errorf("exactly the cap was refused: %v", err)
	}
}

// repeatedRuntime is n valid, allowed names (all the same one).
func repeatedRuntime(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "libcxx.llvm.org"
	}
	return out
}

// A refused declaration is REPORTED, and an honest one is not.
func TestARefusedRuntimeDepIsLoggedAndAnAllowedOneIsNot(t *testing.T) {
	oldP, oldA, oldL := pickOne, abiAnnotations, runtimeDepsLog
	defer func() { pickOne, abiAnnotations, runtimeDepsLog = oldP, oldA, oldL }()
	pickOne = func(string, []string, string, string) (Ver, error) { return Ver{}, nil }
	var ann string
	abiAnnotations = func(string, string, string, string) map[string]string {
		return map[string]string{RuntimeDepsAnnotation: ann}
	}
	var log strings.Builder
	runtimeDepsLog = &log

	ann = "libcxx.llvm.org"
	publishedRuntimeDeps("app.org/main", "linux", "x86-64", nil)
	if log.Len() != 0 {
		t.Errorf("an allowed declaration was logged: %q", log.String())
	}
	ann = "libcxx.llvm.org,evil.org/x"
	publishedRuntimeDeps("app.org/main", "linux", "x86-64", nil)
	if !strings.Contains(log.String(), "evil.org/x") || !strings.Contains(log.String(), "REFUSED") {
		t.Errorf("the refusal was not reported: %q", log.String())
	}
}

func FuzzParseRuntimeDeps(f *testing.F) {
	for _, s := range []string{"", "libcxx.llvm.org", "a,b,,c", "../x", "a/b/c/d/e/f/g/h/i", "\x00,\n", strings.Repeat("a,", 500)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := ParseRuntimeDeps(s)
		if len(got) > maxRuntimeDeps {
			t.Fatalf("%d entries", len(got))
		}
		for _, p := range got {
			if err := ValidateProjectName(p); err != nil {
				t.Fatalf("returned an invalid project name %q: %v", p, err)
			}
		}
		for _, p := range got {
			if !runtimeDepAllowed(p) {
				t.Fatalf("returned %q, which is not a toolchain runtime project", p)
			}
		}
		// Idempotent through the writer, which never refuses what the reader took.
		v, err := FormatRuntimeDeps(got)
		if err != nil {
			t.Fatalf("writer refused what the reader returned: %v", err)
		}
		if again := ParseRuntimeDeps(v); !reflect.DeepEqual(again, got) {
			t.Fatalf("round trip: %v -> %v", got, again)
		}
	})
}
