package artifact

import (
	"errors"
	"strings"
	"testing"
)

func TestClosedNamespaceInAnyComponent(t *testing.T) {
	for _, src := range []string{
		"go-pkgx/packages",
		"oci://go-pkgx/seed",
		"oci://Go-PKGX:5000/seed",
		"oci://go-pkgx./seed",
		"oci://user@go-pkgx/seed",
		"oci://http://go-pkgx/seed",
		"oci://https://ghcr.io/go-pkgx/seed",
	} {
		if err := CheckDistSource(src); !errors.Is(err, ErrClosedDistRegistry) {
			t.Errorf("%q: got %v, want ErrClosedDistRegistry", src, err)
		}
	}
	// Components are compared whole: these are other namespaces.
	for _, src := range []string{
		"ghcr.io/go-pkgx-tools/x",
		"oci://ghcr.io/go-pkgx-x/packages",
		"oci://ghcr.io/go-pkgx.x/packages",
		"oci://go-pkgx-x/seed",
		"oci://go-pkgx.x/seed",
		"oci://http://127.0.0.1:5111/go-zpkg/packages",
		"oci://[::1]:5000/go-zpkg/packages",
		"https://user:pw@ghcr.io/go-zpkg/packages",
		"https://dist.pkgx.dev/?a=b#c",
		"https://dist.pkgx.dev/a%20b",
	} {
		if err := CheckDistSource(src); err != nil {
			t.Errorf("%q was refused: %v", src, err)
		}
	}
}

func TestDistSourceMalformedSpellingsRefused(t *testing.T) {
	for src, want := range map[string]string{
		"oci://ghcr.io/%2567o-pkgx/x": "escape",
		"oci://%2567o-pkgx/x":         "escape",
		"oci://ghcr.io/a%zz/x":        "escape",
		`oci://ghcr.io\go-pkgx\x`:     "backslash",
		`oci://ghcr.io/a%5Cgo-pkgx`:   "backslash",
	} {
		err := CheckDistSource(src)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want a refusal naming %q", src, err, want)
		}
	}
}

func TestDistSourceRefusalQuotesNoSecretAndIsBounded(t *testing.T) {
	const secret = "s3cretvalue"
	for _, src := range []string{
		"oci://u:" + secret + "@ghcr.io/go-pkgx/x",
		"oci://u:" + secret + "?x@ghcr.io/go-pkgx/x",
		"oci://u:" + secret + "%40ghcr.io/go-pkgx/x",
		"https://ghcr.io/go-pkgx/x?token=" + secret,
		"https://ghcr.io/go-pkgx/x#" + secret,
		"oci://ghcr.io/go-pkgx/" + strings.Repeat(secret, 10000),
		"oci://u:" + secret + "@ghcr.io/%2567",
		`oci://u:` + secret + `@ghcr.io\x`,
		"oci://ghcr.io/a%zz?" + secret,
	} {
		err := CheckDistSource(src)
		if err == nil {
			t.Errorf("accepted: %.60q", src)
			continue
		}
		if msg := err.Error(); strings.Contains(msg, secret) || len(msg) > 1024 {
			t.Errorf("the refusal of %.60q quotes too much (%d bytes): %.200s", src, len(msg), msg)
		}
	}
	// A plain source is still named.
	err := CheckDistSource("oci://ghcr.io/go-pkgx/x?q=1")
	if err == nil || !strings.Contains(err.Error(), `"oci://ghcr.io/go-pkgx/x"`) {
		t.Errorf("the refusal does not name the source: %v", err)
	}
}

func TestVersionShapes(t *testing.T) {
	if err := ValidateVersionString("1..0"); !errors.Is(err, ErrBadVersionString) {
		t.Errorf("1..0: got %v", err)
	}
	if err := ValidateVersionString(".."); !errors.Is(err, ErrBadVersionString) {
		t.Errorf("..: got %v", err)
	}
	for _, v := range []string{
		"1.0.", "1..0", "1.0.0-", "1+", "1.0_", "01.0", "007", "1.0--linux-aarch64", "1--0",
	} {
		if err := ValidateExactVersion(v); !errors.Is(err, ErrNotExact) {
			t.Errorf("%q: got %v, want ErrNotExact", v, err)
		}
	}
	for _, v := range []string{
		"0", "0.04", "1.07", "2025.11.05", "2.42.1+1", "1.0_1", "9.9p1",
		"2024-01-05", "3.0.0-rc.1", "4.4.1-rc.2+b5", "1.0+b", "1.1.1w", "1.0-h2",
	} {
		if err := ValidateExactVersion(v); err != nil {
			t.Errorf("%q was refused: %v", v, err)
		}
	}
}

// A lock keeps naming the "--" rule itself.
func TestSeedLockStillNamesTheSeparatorRule(t *testing.T) {
	if err := refusedSeedLock(t, "1--0"); !strings.Contains(err.Error(), `holds "--"`) {
		t.Errorf("got %.200s", err.Error())
	}
	// An oversized version is refused for its size and not quoted.
	err := refusedSeedLock(t, "1--"+strings.Repeat("0", 4096))
	if !errors.Is(err, ErrNotExact) || len(err.Error()) > 1024 {
		t.Errorf("got %d bytes: %.200s", len(err.Error()), err.Error())
	}
}

// refusedSeedLock parses goodLock with version in place of its own and returns
// the refusal.
func refusedSeedLock(t *testing.T, version string) error {
	t.Helper()
	_, err := ParseSeedLock([]byte(inGood(t, `"version":"1.0.0"`, `"version":"`+version+`"`)))
	if !errors.Is(err, ErrSeedLock) {
		t.Fatalf("got %v, want ErrSeedLock", err)
	}
	return err
}

func TestDistSourceOCIQueryOrFragmentRefused(t *testing.T) {
	for _, tail := range []string{"?x=1", "#x"} {
		err := CheckDistSource("oci://ghcr.io/go-zpkg/packages" + tail)
		if err == nil || !strings.Contains(err.Error(), "no query or fragment") {
			t.Errorf("oci:// with %q: got %v", tail, err)
		}
		if err := CheckDistSource("https://dist.example.com/packages" + tail); err != nil {
			t.Errorf("https:// with %q: got %v", tail, err)
		}
	}
}
