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
		"app.org/main": "dependencies:\n  lib.org/z: ^2\nprovides:\n  - bin/main\n",
		"lib.org/z":    "provides:\n  - lib/libz.so\n",
	}, map[string][]string{
		"app.org/main/" + osn + "/" + arch: {"1.0.0"},
		"lib.org/z/" + osn + "/" + arch:    {"2.1.0", "3.0.0"},
	})()
	old := abiAnnotations
	defer func() { abiAnnotations = old }()
	abiAnnotations = func(project, _, _, _ string) map[string]string {
		if project == "app.org/main" {
			return map[string]string{RuntimeDepsAnnotation: "lib.org/z"}
		}
		return nil
	}
	got, err := ResolveClosureFor(map[string]string{"app.org/main": "*"}, osn, arch)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range got {
		if r.Project == "lib.org/z" && r.Version.Raw != "2.1.0" {
			t.Errorf("lib.org/z = %s, want 2.1.0: the recipe's ^2 must win over the annotation's *", r.Version.Raw)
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
		{"../escape,ok.org, spaced.org,,/abs,a//b", []string{"ok.org"}},
	} {
		if got := ParseRuntimeDeps(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("ParseRuntimeDeps(%q) = %v, want %v", c.in, got, c.want)
		}
	}
	// A manifest is untrusted: the number of entries is bounded.
	var many []string
	for i := 0; i < maxRuntimeDeps*2; i++ {
		many = append(many, "p"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+string(rune('a'+i/26))+".org")
	}
	if got := ParseRuntimeDeps(strings.Join(many, ",")); len(got) > maxRuntimeDeps {
		t.Errorf("ParseRuntimeDeps returned %d entries, limit %d", len(got), maxRuntimeDeps)
	}
}

func TestFormatRuntimeDepsRoundTrips(t *testing.T) {
	got := FormatRuntimeDeps([]string{"libcxx.llvm.org", "bad name", "gnu.org/glibc", "libcxx.llvm.org"})
	if got != "gnu.org/glibc,libcxx.llvm.org" {
		t.Fatalf("FormatRuntimeDeps = %q", got)
	}
	if !reflect.DeepEqual(ParseRuntimeDeps(got), []string{"gnu.org/glibc", "libcxx.llvm.org"}) {
		t.Errorf("the value written is not read back whole: %q", got)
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
		// Idempotent through the writer.
		if again := ParseRuntimeDeps(FormatRuntimeDeps(got)); !reflect.DeepEqual(again, got) {
			t.Fatalf("round trip: %v -> %v", got, again)
		}
	})
}
