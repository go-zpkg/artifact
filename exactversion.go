package artifact

import (
	"errors"
	"fmt"
	"strings"
)

// ErrNotExact is returned for a version that is version-SHAPED (it passes
// ValidateVersionString) but does not name one release.
var ErrNotExact = errors.New("not an exact version")

// ValidateExactVersion refuses a version that is not one concrete release.
//
// ParseLock only checks that a version is version-SHAPED, because that is what
// keeps a crafted string off a terminal. Shape is not exactness: `~1`, `latest`
// and `1.x` all pass it, yet a lock that carries one pins nothing. A reader that
// must BUILD only what a lock names (a second build pass) asks this instead.
//
// An exact version is an optional `v`, then a digit, then the rest of the
// ValidateVersionString alphabet, with no dot-separated segment that is a
// wildcard (`x`, `X`). That refuses a range operator (it cannot start a
// version, and `*`, `^`, `<`, `>`, `=`, `@`, `,` and a space are outside the
// alphabet), a dist-tag such as `latest` or `next` (it does not start with a
// digit) and a wildcard segment (`1.x`, `1.X.3`).
func ValidateExactVersion(v string) error {
	if err := ValidateVersionString(v); err != nil {
		return err
	}
	rest := strings.TrimPrefix(v, "v")
	if rest == "" || rest[0] < '0' || rest[0] > '9' {
		return fmt.Errorf("%w: %q does not start with a digit", ErrNotExact, v)
	}
	for _, seg := range strings.Split(v, ".") {
		if seg == "x" || seg == "X" {
			return fmt.Errorf("%w: %q has a wildcard segment", ErrNotExact, v)
		}
	}
	return nil
}

// Exact reports why p does not pin one release, or nil when it does.
func (p LockPin) Exact() error {
	if err := ValidateExactVersion(p.Version); err != nil {
		return fmt.Errorf("%s: %w", p.Project, err)
	}
	return nil
}
