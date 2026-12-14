package artifact

import "testing"

// ImplicitSonameProject, isImplicitSoname and implicitRoots read ONE table,
// implicitGroups. For every prefix of every group they must agree.
func TestImplicitSonameProjectAgreesWithImplicitRoots(t *testing.T) {
	for _, g := range implicitGroups() {
		for _, p := range g.sonames {
			soname := p + ".1"
			if got := ImplicitSonameProject(soname); got != g.project {
				t.Errorf("ImplicitSonameProject(%q) = %q, want %q", soname, got, g.project)
			}
			if !isImplicitSoname(soname) {
				t.Errorf("isImplicitSoname(%q) = false", soname)
			}
			if _, ok := implicitRoots(map[string]bool{soname: true})[g.project]; !ok {
				t.Errorf("implicitRoots does not add %q for %q", g.project, soname)
			}
		}
	}
}

// glibc is always added, so the check above is vacuous for it. The other
// groups are added ONLY when something NEEDs them.
func TestImplicitRootsAddsOnlyWhatIsNeeded(t *testing.T) {
	roots := implicitRoots(map[string]bool{"libz.so.1": true})
	if len(roots) != 1 {
		t.Fatalf("libz.so.1 alone: roots = %v, want glibc only", roots)
	}
	if _, ok := roots[GlibcProject]; !ok {
		t.Errorf("glibc missing: %v", roots)
	}
}

func TestImplicitSonameProject(t *testing.T) {
	for soname, want := range map[string]string{
		"libnsl.so.1":   GlibcProject, // glibc's compat libnsl
		"libnsl.so.2":   "",           // libnsl2, a separate project
		"ld64.so.1":     GlibcProject, // the s390x loader
		"libc.so.6":     GlibcProject,
		"libcrypt.so.1": "",
		"libz.so.1":     "",
		"":              "",
		"libc++.so.1":   "libcxx.llvm.org",
	} {
		if got := ImplicitSonameProject(soname); got != want {
			t.Errorf("ImplicitSonameProject(%q) = %q, want %q", soname, got, want)
		}
		if got := isImplicitSoname(soname); got != (want != "") {
			t.Errorf("isImplicitSoname(%q) = %v", soname, got)
		}
	}
}

func TestImplicitSonameProjectIgnoresTheHostSwitch(t *testing.T) {
	old := ImplicitRootsOff
	ImplicitRootsOff = true
	t.Cleanup(func() { ImplicitRootsOff = old })
	if got := ImplicitSonameProject("libc++.so.1"); got != "libcxx.llvm.org" {
		t.Errorf("with ImplicitRootsOff: got %q", got)
	}
}

// Every loader LoaderNameFor names must read as glibc's.
func TestEveryLoaderNameIsImplicit(t *testing.T) {
	if len(loaderNames) == 0 {
		t.Fatal("no loader names to check")
	}
	for arch := range loaderNames {
		name := LoaderNameFor(arch)
		if name == "" {
			t.Errorf("LoaderNameFor(%s) is empty", arch)
			continue
		}
		if ImplicitSonameProject(name) != GlibcProject {
			t.Errorf("LoaderNameFor(%s) = %q is not an implicit glibc soname", arch, name)
		}
	}
}
