package artifact

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The message of a failed HTTP download names the dist without its userinfo and
// query, and the rounds before the failure asked for the URL as configured.
func TestFetchArtifactStatusNamesNoUserinfo(t *testing.T) {
	t.Setenv("ZPKG_VERIFY", "0")
	secret := strings.Repeat("s", 9)
	var authorised []bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pass, _ := r.BasicAuth()
		authorised = append(authorised, pass == secret)
		if strings.HasSuffix(r.URL.Path, ExtTarZst) {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	base := strings.Replace(srv.URL, "://", "://u:"+secret+"@", 1)
	_, _, _, err := fetchArtifactFrom(base, Resolved{Project: "acme.org", Version: ParseVer("1.0.0")}, "linux", "x86-64")
	if err == nil || !strings.Contains(err.Error(), srv.URL+"/acme.org/linux/x86-64/v1.0.0"+ExtTarGz+": 403") {
		t.Fatalf("got %v, want the 403 with its URL", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Error("the message shows the password")
	}
	if len(authorised) != 2 || !authorised[0] || !authorised[1] {
		t.Errorf("requests with the password: %v, want two", authorised)
	}
}
