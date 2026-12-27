package artifact

import (
	"strings"
	"testing"
)

// An oversized source is refused on its own length: quoting it first would copy
// it, up to four times over, only to throw the copy away.
func TestQuotableDistSourceCopiesNothingOversized(t *testing.T) {
	src := "https://example.org/" + strings.Repeat("a", 1<<20)
	var got string
	allocs := testing.AllocsPerRun(10, func() { got = quotableDistSource(src) })
	if got != "(value not shown)" {
		t.Errorf("an oversized source is shown: %d bytes", len(got))
	}
	if allocs != 0 {
		t.Errorf("%v allocations for an oversized source, want none", allocs)
	}
}
