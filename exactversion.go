package artifact

import (
	"errors"
	"fmt"
	"strings"
)

// ErrNotExact is returned for a version that does not name one release.
var ErrNotExact = errors.New("not an exact version")

// ValidateExactVersion refuses a version that is not one concrete release.
//
// ParseLock only checks that a version is version-SHAPED, because that is what
// keeps a crafted string off a terminal. Shape is not exactness: `~1`, `latest`
// and `1.x` all pass it, yet a lock that carries one pins nothing. A reader that
// must BUILD only what a lock names (a second build pass) asks this instead.
//
// THE GRAMMAR, exactly: a non-empty string of at most the ValidateVersionString
// limit whose FIRST byte is an ASCII digit and whose every byte is one of
// `0-9 A-Z a-z . _ + -`, and in which no dot-separated segment is `x` or `X`.
// It holds neither `..` nor `--` (a tag with `--` is a platform tag), does not
// end in `. _ + -`, and does not start with a `0` followed by a digit.
//
// So refused are: an empty string; a leading `v` (`v1.2.3`) or any other leading
// non-digit, which also covers a dist-tag (`latest`, `next`) and a range
// operator (`~1`, `^1`, `>=1`, `=1`, `@~1`); a `~` anywhere (`1~rc1`); a space,
// a comma, `*` or any other byte outside that set; and a wildcard segment
// (`1.x`, `1.X.3`); `1.0.`, `1+`, `1--0` and `01.0`. `1.2.3x`, `4.4.1-rc.2+b5`,
// `1.0.xz`, `0.04` and `2.42.1+1` are exact.
//
// It is no looser than zpkb's own exact-pin test: that one has the same first
// byte and alphabet, and this only refuses more.
func ValidateExactVersion(v string) error {
	if err := ValidateVersionString(v); err != nil {
		// Both sentinels match: it is not exact, and it is not even a version.
		return fmt.Errorf("%w: %w", ErrNotExact, err)
	}
	if v == "" || v[0] < '0' || v[0] > '9' {
		return fmt.Errorf("%w: %q does not start with a digit", ErrNotExact, v)
	}
	if strings.IndexByte(v, '~') >= 0 {
		return fmt.Errorf("%w: %q contains '~'", ErrNotExact, v)
	}
	if strings.IndexByte("._+-", v[len(v)-1]) >= 0 {
		return fmt.Errorf("%w: %q ends in a separator", ErrNotExact, v)
	}
	if strings.Contains(v, "--") {
		return fmt.Errorf("%w: %q holds \"--\"", ErrNotExact, v)
	}
	if len(v) > 1 && v[0] == '0' && v[1] >= '0' && v[1] <= '9' {
		return fmt.Errorf("%w: %q has a leading zero", ErrNotExact, v)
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
