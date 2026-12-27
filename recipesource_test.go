package artifact

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestNoRecipeNamesTheSourcesOnly: the refusal names both recipe sources as
// redactURL shows them, and the requests still go to the sources as written.
func TestNoRecipeNamesTheSourcesOnly(t *testing.T) {
	const hidden = "hiddenvalue"
	var authed int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, p, ok := r.BasicAuth(); ok && p == hidden {
			authed++
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	o, p := PantryOverlay, PantryBase
	defer func() { PantryOverlay, PantryBase = o, p }()

	for _, tail := range []string{"", ";k=" + hidden, "?k=" + hidden, "#" + hidden} {
		PantryOverlay = "http://" + "user:" + hidden + "@" + host + "/overlay" + tail
		PantryBase = "http://" + "user:" + hidden + "@" + host + "/pantry" + tail
		authed = 0
		_, err := recipeDoc("example.org/absent")
		if err == nil {
			t.Fatalf("tail %q: want a refusal", tail)
		}
		want := "no recipe for example.org/absent in " + srv.URL + "/overlay or " + srv.URL + "/pantry"
		if err.Error() != want {
			t.Errorf("tail %q: got %q, want %q", tail, err, want)
		}
		if authed != 4 {
			t.Errorf("tail %q: %d authenticated requests, want 4", tail, authed)
		}
	}
}

// TestEveryDistErrorShowsItsSourceCut: one case per message that names a dist
// source and that no other test reads.
func TestEveryDistErrorShowsItsSourceCut(t *testing.T) {
	const hidden = "hiddenvalue"
	// A closed server: its address refuses the connection.
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	src := func(path string) string { return "http://" + hidden + "@" + host + path + "?k=" + hidden }
	d, u := DistBase, UpstreamDist
	defer func() { DistBase, UpstreamDist = d, u }()
	DistBase, UpstreamDist = src("/first"), src("/second")

	for _, c := range []struct {
		name, verify string
		call         func() error
		want         []string
	}{
		{"both places", "0", func() error {
			return bothPlacesLooked(&httpStatusError{status: http.StatusNotFound, url: src("/asked")}, "example.org/x", "linux", "amd64")
		}, []string{srv.URL + "/first nor " + srv.URL + "/second publishes it", "GET " + srv.URL + "/asked"}},
		{"download", "0", func() error {
			_, _, err := downloadArtifactFrom(src("/dl"), "example.org/x", "1.0", "linux", "amd64")
			return err
		}, []string{srv.URL + "/dl"}},
		{"install", "0", func() error {
			_, _, _, err := fetchArtifactFrom(src("/in"), Resolved{Project: "example.org/x", Version: Ver{Raw: "1.0"}}, "linux", "amd64")
			return err
		}, []string{srv.URL + "/in"}},
		{"unsigned", "1", func() error { return httpDistUnverifiable(src("/plain")) },
			[]string{"ZPKG_DIST=" + srv.URL + "/plain (HTTP)"}},
	} {
		t.Setenv("ZPKG_VERIFY", c.verify)
		err := c.call()
		if err == nil {
			t.Errorf("%s: want an error", c.name)
			continue
		}
		if strings.Contains(err.Error(), hidden) {
			t.Errorf("%s: the message shows more than the source: %v", c.name, err)
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: got %v, want it to hold %q", c.name, err, w)
			}
		}
	}
}

// TestOCIHostHoldsNoParameter: a ";" before the repository is refused by us,
// without quoting what follows it.
func TestOCIHostHoldsNoParameter(t *testing.T) {
	for _, base := range []string{
		"oci://reg.example;k=hiddenvalue/org/repo",
		"oci://http://reg.example;k=hiddenvalue/org/repo",
	} {
		_, err := newOCIClientEnv(base, func(string) string { return "" })
		if err == nil || !strings.Contains(err.Error(), "its host holds a parameter") {
			t.Errorf("%d bytes: got %v, want the host refusal", len(base), err)
			continue
		}
		if strings.Contains(err.Error(), "hiddenvalue") {
			t.Error("the refusal shows the parameter")
		}
	}
}
