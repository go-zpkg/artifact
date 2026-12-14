package artifact

import "testing"

// ImplicitSonameProject must agree with implicitRoots for every soname of every
// implicit group: the one is a gate's question, the other the installer's
// answer, and they read the same tables.
func TestImplicitSonameProjectAgreesWithImplicitRoots(t *testing.T) {
	groups := map[string][]string{
		GlibcProject:            glibcSonames,
		"gnu.org/gcc/libstdcxx": libstdcxxSonames,
		"gnu.org/gcc":           gccSonames,
		"libcxx.llvm.org":       libcxxSonames,
	}
	for want, prefixes := range groups {
		for _, p := range prefixes {
			soname := p + ".1"
			if got := ImplicitSonameProject(soname); got != want {
				t.Errorf("ImplicitSonameProject(%q) = %q, want %q", soname, got, want)
			}
			if _, ok := implicitRoots(map[string]bool{soname: true})[want]; !ok {
				t.Errorf("implicitRoots does not add %q for %q", want, soname)
			}
		}
	}
}

func TestImplicitSonameProjectIgnoresOthers(t *testing.T) {
	for _, s := range []string{"libz.so.1", "libcrypt.so.2", "libssl.so.3", ""} {
		if got := ImplicitSonameProject(s); got != "" {
			t.Errorf("ImplicitSonameProject(%q) = %q, want none", s, got)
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
