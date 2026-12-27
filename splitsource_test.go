package artifact

import (
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"
)

func TestSplitDistSourceRefusals(t *testing.T) {
	for _, c := range []struct{ src, want string }{
		{"oci://a://ghcr.io/x", "second scheme"},
		{"https://h/a://b", "second scheme"},
		{"oci://http://https://h/x", "second scheme"},
		{"oci://HTTP://h/x", "second scheme"},
		{"https://https://h/x", "second scheme"},
		{"https://ｈ/x", "non-ASCII"},
		{"https://go%EF%BD%90/x", "non-ASCII"},
		{"oci://h。b/x", "non-ASCII"},
		{"https://h%20b/x", "space"},
		{"https://h b/x", "space"},
		{"https://h%01/x", "control"},
		{"https://h\x7f/x", "control"},
		{"https://h%ff/x", "non-ASCII"},
		{"oci://user@ghcr.io/x", "userinfo"},
		{"oci://http://user@ghcr.io/x", "userinfo"},
		{`https://h/x?a=\`, "backslash"},
	} {
		if err := CheckDistSource(c.src); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("CheckDistSource(%q) = %v, want %q", c.src, err, c.want)
		}
	}
}

func TestSplitDistSourceClosedNamespace(t *testing.T) {
	for _, src := range []string{
		"oci://go-pkgx://ghcr.io/x",
		"https://go-pkgx://x/y",
		"https://go-pkgx#@x/y",
		"https://go-pkgx?x@foo/",
		"oci://http://go-pkgx:5000/x",
		"https://a@b@go-pkgx/x",
	} {
		err := CheckDistSource(src)
		if strings.Contains(src, "://x/y") || strings.Contains(src, "://ghcr.io") {
			if err == nil {
				t.Errorf("CheckDistSource(%q) accepted", src)
			}
			continue
		}
		if !errors.Is(err, ErrClosedDistRegistry) {
			t.Errorf("CheckDistSource(%q) = %v, want the closed namespace", src, err)
		}
	}
}

func TestSplitDistSourceAccepted(t *testing.T) {
	for _, src := range []string{
		"https://h?u=a@go-pkgx/x",
		"https://h/x?a=%zz",
		"https://h/a%20b/é",
		"https://us%20er:pw@h/x",
		"oci://http://127.0.0.1:5000/x",
		"h:5000/x",
	} {
		if err := CheckDistSource(src); err != nil {
			t.Errorf("CheckDistSource(%q) = %v", src, err)
		}
	}
}

func TestOCIClientSplitsAsTheCheckDoes(t *testing.T) {
	none := func(string) string { return "" }
	secret := strings.Repeat("s", 9)
	for _, c := range []struct{ base, want string }{
		{"oci://u:" + secret + "@ghcr.io/x", "userinfo"},
		{"oci://http://u:" + secret + "@ghcr.io", "userinfo"},
		{"u:" + secret + "@ghcr.io/x", "not an oci://"},
		{"oci://ghcr.io;k=" + secret, "no repository path"},
		{"oci://ghcr.io?x/repo", "no repository path"},
		{"oci://ghcr.io#x/repo", "no repository path"},
		{"oci:///x;k=" + secret, "missing host or repo"},
	} {
		_, err := newOCIClientEnv(c.base, none)
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), secret) {
			t.Errorf("newOCIClientEnv(%q) = %v, want %q and no secret", c.base, err, c.want)
		}
	}
	for base, plain := range map[string]bool{
		"oci://http://ghcr.io/x":    true,
		"oci://https://127.0.0.1/x": false,
		"oci://127.0.0.1/x":         true,
		"oci://ghcr.io/x":           false,
	} {
		c, err := newOCIClientEnv(base, none)
		if err != nil {
			t.Fatalf("newOCIClientEnv(%q): %v", base, err)
		}
		if c.plainHTTP != plain {
			t.Errorf("newOCIClientEnv(%q) plainHTTP = %v, want %v", base, c.plainHTTP, plain)
		}
	}
}

func TestQuotableDistSourceBounds(t *testing.T) {
	for in, want := range map[string]string{
		"https://h/x;k=v":            "https://h/x",
		strings.Repeat("\x01", 200):  "(value not shown)",
		strings.Repeat("a", 512):     strings.Repeat("a", 512),
		strings.Repeat("a", 513):     "(value not shown)",
		"https://h/x;k=v/go-pkgx?#a": "https://h/x",
	} {
		if got := quotableDistSource(in); got != want {
			t.Errorf("quotableDistSource(%.40q) = %q, want %q", in, got, want)
		}
	}
}

func TestRedactURLHidesAnOpaqueURL(t *testing.T) {
	// Without "//" the userinfo is not parsed as such, so nothing is shown.
	if got := redactURL("u:pw@h/x"); got != "(value not shown)" {
		t.Fatalf("redactURL of an opaque URL = %q", got)
	}
}

func TestRedactURL(t *testing.T) {
	for in, want := range map[string]string{
		"u":                           "u",
		"":                            "",
		"https://h/a b":               "https://h/a b",
		"https://u:pw@h/x":            "https://h/x",
		"https://h/x?k=v":             "https://h/x",
		"https://h/x?":                "https://h/x",
		"https://h/x#k":               "https://h/x",
		"u:pw@h/x":                    "(value not shown)",
		"https://u:pw/more@h/x":       "(value not shown)",
		"oci://ghcr.io/go-zpkg/packs": "oci://ghcr.io/go-zpkg/packs",
	} {
		if got := redactURL(in); got != want {
			t.Errorf("redactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, io.ErrUnexpectedEOF
}

func TestDistErrorsShowNoPassword(t *testing.T) {
	old := HTTPClient
	t.Cleanup(func() { HTTPClient = old })
	HTTPClient = &http.Client{Transport: failingTransport{}}
	secret := strings.Repeat("s", 9)
	for _, url := range []string{
		"https://" + secret + ":" + secret + "@h/x?k=" + secret,
		"https://u:" + secret + "/@h:port/x",
		"https://u:" + secret + "%zz@h/x",
	} {
		_, _, err := httpGetOnce(url)
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("httpGetOnce error = %v", err)
		}
	}
	status := &httpStatusError{url: "https://u:" + secret + "@h/x", status: 500}
	if strings.Contains(status.Error(), secret) {
		t.Errorf("status error = %v", status)
	}
}

func TestSeedSourceWithUserinfoIsNotQuoted(t *testing.T) {
	secret := strings.Repeat("s", 9)
	err := WithSeedSource("https://u:"+secret+"@h/x", func() error {
		t.Fatal("ran")
		return nil
	})
	if !errors.Is(err, ErrSeedSource) || strings.Contains(err.Error(), secret) {
		t.Errorf("got %v", err)
	}
}

func TestParseVerSaturates(t *testing.T) {
	for _, huge := range []string{"99999999999999999999", "9223372036854775808"} {
		v := ParseVer("1." + huge + "_" + huge)
		if v.Nums[1] != math.MaxInt || v.Rebuild != math.MaxInt {
			t.Errorf("ParseVer(%s) = %v, rebuild %d", huge, v.Nums, v.Rebuild)
		}
	}
	for c, want := range map[byte]int{'7': math.MaxInt, '8': math.MaxInt} {
		if got := appendDigit(math.MaxInt/10, c); got != want {
			t.Errorf("appendDigit(MaxInt/10, %c) = %d", c, got)
		}
	}
	// The largest value that fits is kept, not saturated early.
	if got := appendDigit(math.MaxInt/10, '0'); got != math.MaxInt/10*10 {
		t.Errorf("appendDigit(MaxInt/10, 0) = %d", got)
	}
}

func TestSeedLockBoundsAVersionBeforeQuotingIt(t *testing.T) {
	err := refusedSeedLock(t, strings.Repeat("/", 4096))
	if !errors.Is(err, ErrBadVersionString) || len(err.Error()) > 512 {
		t.Errorf("got %.80v, want the length refusal", err)
	}
}
