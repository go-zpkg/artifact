package artifact

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// With two sources, a failure names the source it came from without its userinfo,
// and the request still carries it.
func TestSourceListErrorsNameNoUserinfo(t *testing.T) {
	t.Setenv("ZPKG_VERIFY", "0")
	secret := strings.Repeat("s", 9)
	authorised, requests := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if _, pass, _ := r.BasicAuth(); pass == secret {
			authorised++
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	oldBase, oldExtra := DistBase, DistExtra
	defer func() { DistBase, DistExtra = oldBase, oldExtra }()
	withUser := strings.Replace(srv.URL, "://", "://u:"+secret+"@", 1)
	DistBase, DistExtra = withUser+"/a", []string{withUser + "/b"}

	for name, call := range map[string]func() error{
		"versions": func() error {
			_, _, err := versionsForSourced("acme.org", "linux", "x86-64")
			return err
		},
		"download": func() error {
			_, _, err := DownloadArtifact("acme.org", "1.0.0", "linux", "x86-64")
			return err
		},
		"fetch": func() error {
			_, _, _, err := fetchArtifact(Resolved{Project: "acme.org", Version: ParseVer("1.0.0")}, "linux", "x86-64")
			return err
		},
	} {
		authorised, requests = 0, 0
		err := call()
		if err == nil || !strings.Contains(err.Error(), srv.URL+"/a: ") {
			t.Errorf("%s: %v, want an error naming the first source", name, err)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the message shows the password", name)
		}
		if requests == 0 || authorised != requests {
			t.Errorf("%s: %d of %d requests carried the password", name, authorised, requests)
		}
	}
}

// net/url reads the userinfo of these as part of the path.
func TestRedactURLShowsNoUserinfoLeftInThePath(t *testing.T) {
	secret := strings.Repeat("s", 9)
	for _, in := range []string{
		"oci://http://u:" + secret + "@h/x",
		"http:///u:" + secret + "@h/x",
		"http://h/http://u:" + secret + "@h2/x?q=1",
	} {
		if got := redactURL(in); got != "(value not shown)" {
			t.Errorf("shown as %q", strings.ReplaceAll(got, secret, "SECRET"))
		}
	}
	if got := redactURL("oci://http://h/x"); got != "oci://http://h/x" {
		t.Errorf("a source with nothing to hide is shown as %q", got)
	}
}

func TestRedactURLCutsParameters(t *testing.T) {
	for in, want := range map[string]string{
		"user:pass":                  "(value not shown)", // opaque, and no "@" to refuse it later
		"http://h/x;token=s":         "http://h/x",
		"http://h/x;token=s?q=1":     "http://h/x",
		"http://u:p;r@h/x":           "http://h/x",
		"http://u;p@h/x;token=s#f":   "http://h/x",
		"oci://h.example/x;token=s":  "oci://h.example/x",
		"http://h/a//b%20c/v1.0.tgz": "http://h/a//b%20c/v1.0.tgz",
	} {
		if got := redactURL(in); got != want {
			t.Errorf("redactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// The label of a "nothing found" message names every source, redacted.
func TestDistLabelNamesNoUserinfo(t *testing.T) {
	oldBase, oldExtra := DistBase, DistExtra
	defer func() { DistBase, DistExtra = oldBase, oldExtra }()
	DistBase, DistExtra = "http://u:p@h1/a", []string{"http://h2/b?token=s", "oci://h3/c"}
	if got, want := distLabel(), "http://h1/a http://h2/b oci://h3/c"; got != want {
		t.Errorf("distLabel() = %q, want %q", got, want)
	}
}

// A seed source a message may not quote is refused without being quoted.
func TestSeedSourceNotQuotableIsNotShown(t *testing.T) {
	secret := strings.Repeat("s", 9)
	for tail, want := range map[string]string{
		"?token=" + secret: "plain registry reference",
		"#" + secret:       "plain registry reference",
		";token=" + secret: "plain registry reference",
		"@" + secret:       "no userinfo",
	} {
		ran := false
		err := WithSeedSource(seedRegistryPin+tail, func() error { ran = true; return nil })
		if !errors.Is(err, ErrSeedSource) || ran {
			t.Errorf("%.2s: ran=%v, want ErrSeedSource", tail, ran)
			continue
		}
		if !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), secret) {
			t.Errorf("%.2s: want %q and no secret", tail, want)
		}
	}
}

// What follows the repository would come back in a later message.
func TestOCIClientRefusesWhatFollowsTheRepository(t *testing.T) {
	secret := strings.Repeat("s", 9)
	for _, sep := range []string{"?", "#", ";"} {
		_, err := NewOCIClient("oci://h.example/x" + sep + "token=" + secret)
		if err == nil || !strings.Contains(err.Error(), "no query, fragment or parameter") {
			t.Errorf("%s: want a refusal of what follows the repository", sep)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the message shows the secret", sep)
		}
	}
}
