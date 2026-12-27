package artifact

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"oras.land/oras-go/v2/registry/remote/auth"
)

// TestDigitsInAnAddressAreNotAStatus: a source is absent when its STATUS says
// so, not when 403 or 404 occurs in its port, its path, a version or a digest.
func TestDigitsInAnAddressAreNotAStatus(t *testing.T) {
	refused := func(u string) error {
		return &url.Error{Op: "Get", URL: u, Err: errors.New("connection refused")}
	}
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"403 from a port holding 403", &httpStatusError{url: "http://127.0.0.1:40347/a", status: 403}, false},
		{"500 from a port holding 404", &httpStatusError{url: "http://127.0.0.1:40447/a", status: 500}, false},
		{"500 whose address holds the word", &httpStatusError{url: "http://h/a 404 not found", status: 500}, false},
		{"404 from any port", &httpStatusError{url: "http://127.0.0.1:1/a", status: 404}, true},
		{"404, wrapped", fmt.Errorf("x: %w", &httpStatusError{url: "http://h/a", status: 404}), true},
		{"no answer from a port holding 404", refused("http://127.0.0.1:40447/a"), false},
		{"no answer, and the resolver's own words", &url.Error{Op: "Get", URL: "http://h/", Err: errors.New("host not found")}, false},
		{"a digest holding 404", errors.New("blob sha256:ab404cd: unexpected EOF"), false},
		{"a digest holding 403", errors.New("blob sha256:ab403cd: unexpected EOF"), false},
		{"a login that is asked for", fmt.Errorf("GET \"http://h/a\": %w", auth.ErrBasicCredentialNotFound), false},
		{"404 as a word", errors.New("unexpected status 404: gone"), true},
		{"403 as a word, read anonymously", errors.New("unexpected status (403): denied"), true},
		{"404 as a word beside such a port", errors.New("GET http://h:40447/a: 404"), true},
	} {
		withGlibcEnv(t, nil)
		if got := repoAbsent(c.err); got != c.want {
			t.Errorf("%s: repoAbsent(%v) = %v, want %v", c.name, c.err, got, c.want)
		}
	}
}

// roundTrip answers a request without a socket, so the port is ours to choose.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestARefusingSourceStopsTheWalk: a first source that refuses is an error, and
// the second one does not answer in its place, whatever the first one's port.
func TestARefusingSourceStopsTheWalk(t *testing.T) {
	c, d, x := HTTPClient, DistBase, DistExtra
	defer func() { HTTPClient, DistBase, DistExtra = c, d, x }()
	HTTPClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		code, body := http.StatusForbidden, ""
		if r.URL.Host == "second.example" {
			code, body = http.StatusOK, "1.2.3\n"
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})}
	withGlibcEnv(t, nil)
	for _, port := range []string{"40347", "40447", "51222"} {
		DistBase, DistExtra = "http://first.example:"+port, []string{"http://second.example"}
		vs, _, err := versionsForSourced("acme.org", "linux", "x86-64")
		if err == nil || !strings.Contains(err.Error(), "dist source http://first.example:"+port+": ") {
			t.Errorf("port %s: got %v, %v; want the first source's refusal", port, vs, err)
		}
	}
}

// TestARegistryAskingForALoginStopsTheWalk: a registry that wants credentials
// we do not have is an error, not a registry without the project.
func TestARegistryAskingForALoginStopsTheWalk(t *testing.T) {
	asks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer asks.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "1.2.3\n")
	}))
	defer second.Close()
	d, x := DistBase, DistExtra
	defer func() { DistBase, DistExtra = d, x }()
	withGlibcEnv(t, nil)
	DistBase, DistExtra = "oci://"+strings.TrimPrefix(asks.URL, "http://")+"/p", []string{second.URL}
	vs, _, err := versionsForSourced("acme.org", "linux", "x86-64")
	if !errors.Is(err, auth.ErrBasicCredentialNotFound) {
		t.Errorf("got %v, %v; want the first registry's request for a login", vs, err)
	}
}

// TestPantryDirectoryIsShownWithCare: a directory is named as written, except
// one that may be a URL without its scheme.
func TestPantryDirectoryIsShownWithCare(t *testing.T) {
	const hidden = "hiddenvalue"
	root := t.TempDir()
	plain := filepath.Join(root, "gone")
	if got := shownPantry(plain); got != plain {
		t.Errorf("shownPantry(%q) = %q", plain, got)
	}
	if _, err := pantryGet(plain, "a.org", "package.hcl"); err == nil || !strings.Contains(err.Error(), plain) {
		t.Errorf("got %v, want an error naming %s", err, plain)
	}
	for _, sep := range []string{"@", "?", "#", ";"} {
		dir := filepath.Join(root, hidden+sep+"h")
		_, gone := pantryGet(dir, "a.org", "package.hcl")
		_, escape := pantryGet(dir, "../a.org", "package.hcl")
		if err := os.MkdirAll(filepath.Join(dir, "big.org"), 0o755); err != nil {
			t.Skip(err) // "?" is no file name on Windows
		}
		if err := os.WriteFile(filepath.Join(dir, "big.org", "package.hcl"), make([]byte, maxLocalRecipeBytes+1), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "dir.org", "package.hcl"), 0o755); err != nil {
			t.Fatal(err)
		}
		_, unreadable := pantryGet(dir, "dir.org", "package.hcl")
		if isNotFound(unreadable) {
			t.Errorf("%q: a directory in place of a recipe reads as an absence: %v", sep, unreadable)
		}
		_, big := pantryGet(dir, "big.org", "package.hcl")
		_, absent := pantryGet(dir, "a.org", "package.hcl")
		if !isNotFound(absent) {
			t.Errorf("%q: got %v, want an absence", sep, absent)
		}
		for what, err := range map[string]error{"gone": gone, "escape": escape, "unreadable": unreadable, "big": big, "absent": absent} {
			if err == nil || strings.Contains(err.Error(), hidden) {
				t.Errorf("%q, %s: got %v, want an error that hides the directory", sep, what, err)
			}
		}
	}
}
