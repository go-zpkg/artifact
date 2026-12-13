package artifact

import (
	"os"
	"regexp"
	"testing"
)

// One historical measurement is written in four places: README.md,
// projectname.go, projectname_test.go and THIS file, which names it so that an
// edit here is as visible as an edit anywhere else. The measurement is
// "1270 bytes of ANOTHER repository's file", from the day httpGet followed a
// traversing path to the repository then named go-zpkg/pantry-overlay. It is a
// record of the past — the old name now redirects to go-zpkg/recipes, whose
// README is another size — so it cannot be recomputed, and no test here touches
// the network. What CAN be held is that EVERY copy agrees with the others, that
// none is missing and none has been added unannounced (wantCopies), and that the
// copies which name the URL name the one that was measured. A rewrite of any one
// copy, as happened in #284, goes red.
//
// zpkg.go:117 and zpkg_test.go:774 also say "pantry-overlay", but they answer a
// different question (how the repository was renamed and why a redirect is
// served), so they are deliberately not part of this set.
func TestHistoricalMeasurementCopiesAgree(t *testing.T) {
	size := regexp.MustCompile(`(?i)(\d+) bytes of ANOTHER (?:repository's|REPOSITORY'S) (?:file|README)`)
	const url = `go-zpkg/pantry-overlay/main/README.md`

	files := []struct {
		file   string
		copies int // how many matches the file carries
		hasURL bool
	}{
		{"README.md", 1, true},
		{"projectname.go", 1, true},
		{"projectname_test.go", 1, false},
		{"measurement_copies_test.go", 1, false},
	}
	var want string
	total := 0
	for _, tc := range files {
		raw, err := os.ReadFile(tc.file)
		if err != nil {
			t.Fatal(err)
		}
		all := size.FindAllSubmatch(raw, -1)
		total += len(all)
		if len(all) != tc.copies {
			t.Errorf("%s carries %d copies of the measurement, want %d", tc.file, len(all), tc.copies)
		}
		for _, m := range all {
			if want == "" {
				want = string(m[1])
			} else if string(m[1]) != want {
				t.Errorf("%s says %s bytes, another copy says %s", tc.file, m[1], want)
			}
		}
		if tc.hasURL && !regexp.MustCompile(regexp.QuoteMeta(url)).Match(raw) {
			t.Errorf("%s: the measured URL (%s) is not the one next to the number", tc.file, url)
		}
	}
	t.Logf("%d copies of %q bytes found in %d files", total, want, len(files))
}
