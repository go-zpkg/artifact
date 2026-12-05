package artifact

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateExactVersion(t *testing.T) {
	for _, v := range []string{"1.10.0", "4.4.1-rc.2+b5", "2023.10.25.06.33.25", "0", "1.2.3x", "1.0.xz", "1_2"} {
		if err := ValidateExactVersion(v); err != nil {
			t.Errorf("%q must be exact: %v", v, err)
		}
	}
	for _, v := range []string{"", "~1", "~1.2", "@~1.2", "=", "=1.2", "1.x", "1.X.3", "x", "latest", "next", "v", "vx",
		"v1.2.3", "1~rc1", "^4.4", ">=1", "*", "1, 2", "1.2 ", "1\x1b[2K"} {
		err := ValidateExactVersion(v)
		if err == nil {
			t.Errorf("%q must be refused", v)
		} else if !errors.Is(err, ErrNotExact) {
			t.Errorf("%q: want ErrNotExact, got %v", v, err)
		}
	}
	// A version that is not even version-shaped matches both sentinels.
	for _, v := range []string{"", "1 2", "1\x1b[2K", "1,2", "1*"} {
		if err := ValidateExactVersion(v); !errors.Is(err, ErrBadVersionString) || !errors.Is(err, ErrNotExact) {
			t.Errorf("%q: want both ErrBadVersionString and ErrNotExact, got %v", v, err)
		}
	}
	// A version-shaped one that is not exact is only ErrNotExact.
	if err := ValidateExactVersion("latest"); errors.Is(err, ErrBadVersionString) {
		t.Errorf("latest is version-shaped, got %v", err)
	}
}

// What ParseLock accepts is what a pin's Exact then judges: ParseLock lets
// `~1`, `latest` and `1.x` through, the very reason Exact exists.
func TestLockPinExactJudgesWhatParseLockAccepts(t *testing.T) {
	src := "lockfile_version = 1\nlocked = {\n" +
		"  \"a.org\" = { version = \"1.2.3\", spec = \"s\" }\n" +
		"  \"b.org\" = { version = \"~1\", spec = \"s\" }\n" +
		"  \"c.org\" = { version = \"latest\", spec = \"s\" }\n" +
		"  \"d.org\" = { version = \"1.x\", spec = \"s\" }\n}\n"
	l, err := ParseLock([]byte(src), "t.hcl")
	if err != nil {
		t.Fatal(err)
	}
	bad := ""
	for _, p := range l.Pins {
		if err := p.Exact(); err != nil {
			if !strings.HasPrefix(err.Error(), p.Project+": ") {
				t.Errorf("the error does not name the project: %v", err)
			}
			bad += " " + p.Project
		}
	}
	if bad != " b.org c.org d.org" {
		t.Errorf("unpinned projects = %q, want b.org c.org d.org", bad)
	}
}
