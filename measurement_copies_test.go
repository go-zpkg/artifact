package artifact

import (
	"os"
	"regexp"
	"testing"
)

// One historical measurement is written in three places: README.md,
// projectname.go and projectname_test.go ("1270 bytes of ANOTHER repository's
// file", from the day httpGet followed a traversing path to the repository then
// named go-zpkg/pantry-overlay). It is a record of the past — the old name now
// redirects to go-zpkg/recipes, whose README is another size — so it cannot be
// recomputed, and no test here touches the network. What CAN be held is that
// the copies agree with each other and that the two which name the URL name the
// one that was measured. A rewrite of one copy, as happened in #284, goes red.
//
// zpkg.go:117 and zpkg_test.go:774 also say "pantry-overlay", but they answer a
// different question (how the repository was renamed and why a redirect is
// served), so they are deliberately not part of this set.
func TestHistoricalMeasurementCopiesAgree(t *testing.T) {
	size := regexp.MustCompile(`(?i)(\d+) bytes of ANOTHER (?:repository's|REPOSITORY'S) (?:file|README)`)
	const url = `go-zpkg/pantry-overlay/main/README.md`

	var want string
	for _, tc := range []struct {
		file   string
		hasURL bool
	}{
		{"README.md", true},
		{"projectname.go", true},
		{"projectname_test.go", false},
	} {
		raw, err := os.ReadFile(tc.file)
		if err != nil {
			t.Fatal(err)
		}
		m := size.FindSubmatch(raw)
		if m == nil {
			t.Errorf("%s: the measured size is no longer written there", tc.file)
			continue
		}
		if want == "" {
			want = string(m[1])
		} else if string(m[1]) != want {
			t.Errorf("%s says %s bytes, another copy says %s", tc.file, m[1], want)
		}
		if tc.hasURL && !regexp.MustCompile(regexp.QuoteMeta(url)).Match(raw) {
			t.Errorf("%s: the measured URL (%s) is not the one next to the number", tc.file, url)
		}
	}
}
