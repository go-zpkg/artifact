package artifact

import (
	"sort"
	"strings"
)

// RuntimeDepsAnnotation lists the projects an artifact needs at run time that
// no recipe declares: the toolchain's own runtime (libc++, libunwind, glibc,
// libstdc++), which the compiler links in by flag and not by recipe.
//
// ⛔ DECLARED, NOT GUESSED. Until this key, the only reason a closure carried
// `libcxx.llvm.org` for a clang-built package was `implicitGroups()` (closure.go):
// zpkx saw an ELF NEEDing libc++.so.1 and guessed the provider. A guess cannot
// be modelled by a second reader (go-zpkg/zpkb#618 tried), and it is invisible
// to the recipe graph every other consumer walks. The builder now measures
// DT_NEEDED at publish time and writes the projects it finds here
// (go-zpkg/zpkb#619); the closure walk reads them back (collectGraphGiven).
//
// Value: comma-separated project names, sorted, no constraint (a runtime
// project is taken at whatever version the closure picks). Written one key, so
// there is no legacy spelling to read.
const RuntimeDepsAnnotation = "io.github.go-zpkg.runtime.dependencies"

// maxRuntimeDeps bounds what one annotation may add to a walk: a manifest is
// untrusted input, and each entry costs a recipe read and a registry request.
const maxRuntimeDeps = 64

// FormatRuntimeDeps renders projects as the annotation value: deduplicated,
// sorted, comma-separated. Names that are not valid project names are dropped,
// so what is written is always something ParseRuntimeDeps reads back whole.
func FormatRuntimeDeps(projects []string) string {
	seen := map[string]bool{}
	var out []string
	for _, p := range projects {
		if ValidateProjectName(p) != nil || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// ParseRuntimeDeps reads the annotation value. It is lenient about nothing
// that could name something else: an entry that is not a valid project name is
// SKIPPED (never repaired), duplicates collapse, and at most maxRuntimeDeps are
// returned, in sorted order.
func ParseRuntimeDeps(v string) []string {
	if v == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range strings.Split(v, ",") {
		if ValidateProjectName(p) != nil || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	if len(out) > maxRuntimeDeps {
		out = out[:maxRuntimeDeps]
	}
	return out
}

// publishedRuntimeDeps returns the runtime dependencies the PUBLISHED artifact
// of project declares, for the version the constraints leave it. A project with
// no pickable version, or no annotation, has none: the recipe walk still
// answers for it, and the refusal for an unpickable version belongs to the
// version pick, not to this read.
func publishedRuntimeDeps(project, osn, arch string, constraints []string) []string {
	v, err := pickOne(project, constraints, osn, arch)
	if err != nil {
		return nil
	}
	return ParseRuntimeDeps(Annotation(abiAnnotations(project, v.tag(), osn, arch), RuntimeDepsAnnotation))
}
