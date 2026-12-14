package artifact

import (
	"fmt"
	"io"
	"os"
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

// maxRuntimeDeps bounds how many entries of one annotation are even looked at:
// a manifest is untrusted input. The writer refuses more than this, so what it
// writes is always something the reader takes whole.
const maxRuntimeDeps = 64

// runtimeDepAllowed reports whether a project may be declared through the
// annotation: only the projects of implicitGroups(), the toolchain runtime.
//
// ⛔ THE ANNOTATION IS NOT SIGNED. The signature covers the layer digest, the
// annotation lives on the manifest, which is read by tag (go-zpkg/artifact#292).
// Anyone who can write the tag can write the annotation, so a name read from
// it must never become an install of an arbitrary project: it is taken only
// when it names a project this package already adds by guess.
func runtimeDepAllowed(project string) bool {
	for _, g := range implicitGroups() {
		if g.project == project {
			return true
		}
	}
	return false
}

// FormatRuntimeDeps renders projects as the annotation value: deduplicated,
// sorted, comma-separated. It REFUSES, rather than drops, a name that is not an
// allowed runtime project or more than maxRuntimeDeps names: a writer that
// silently trimmed would publish a declaration the reader reads differently.
func FormatRuntimeDeps(projects []string) (string, error) {
	if len(projects) > maxRuntimeDeps {
		return "", fmt.Errorf("runtime dependencies: %d names, limit %d", len(projects), maxRuntimeDeps)
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range projects {
		if !runtimeDepAllowed(p) {
			return "", fmt.Errorf("runtime dependencies: %q is not a toolchain runtime project", p)
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return strings.Join(out, ","), nil
}

// ParseRuntimeDeps reads the annotation value: the allowed runtime projects it
// names, deduplicated, sorted. Everything else is dropped and never repaired.
func ParseRuntimeDeps(v string) []string {
	ok, _ := parseRuntimeDeps(v)
	return ok
}

// parseRuntimeDeps also returns what it refused, for the log.
func parseRuntimeDeps(v string) (accepted, refused []string) {
	seen := map[string]bool{}
	for i, p := range strings.Split(v, ",") {
		if i >= maxRuntimeDeps {
			refused = append(refused, "(entries past the limit)")
			break
		}
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		if ValidateProjectName(p) != nil || !runtimeDepAllowed(p) {
			refused = append(refused, p)
			continue
		}
		accepted = append(accepted, p)
	}
	sort.Strings(accepted)
	return accepted, refused
}

// runtimeDepsLog is where a refused declaration is reported.
var runtimeDepsLog io.Writer = os.Stderr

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
	ok, refused := parseRuntimeDeps(Annotation(abiAnnotations(project, v.tag(), osn, arch), RuntimeDepsAnnotation))
	if len(refused) > 0 {
		fmt.Fprintf(runtimeDepsLog, "artifact: REFUSED runtime dependencies of %s %s: %q is not a toolchain runtime project\n", project, v.tag(), refused)
	}
	return ok
}
