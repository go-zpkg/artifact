package artifact

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ⛔⛔ ZPKG_DIST IS AN ORDERED LIST OF DIST SOURCES, AND go-pkgx IS NOT ONE.
//
// ZPKG_DIST holds one or more sources separated by whitespace or commas, in
// priority order:
//
//	ZPKG_DIST="oci://10.0.0.1:5111/run/packages oci://ghcr.io/go-zpkg/packages"
//
// The first source is DistBase; the rest are DistExtra. Resolution reads them
// in order:
//
//   - version listing is the UNION across sources, each source consulted in
//     order, a source that does not carry the project contributing nothing;
//   - an artifact is taken from the FIRST source that has it, and every
//     source's artifact is verified against that source's own signature;
//   - the single-value form (one source) behaves exactly as before.
//
// A run that stages artifacts in its own registry lists it first, so the
// dependents of an in-run artifact find it, and then the go-zpkg registry for
// everything already published.
//
// The go-pkgx registry is closed: artifacts are published to go-zpkg only, and
// a dependency resolved from go-pkgx would silently re-introduce what the fleet
// no longer publishes. distSources REFUSES any source whose repository path
// has a go-pkgx component; there is no opt-out.

// DistExtra holds the sources after DistBase, in priority order. It is empty
// for the single-value form of ZPKG_DIST.
var DistExtra []string

// ErrClosedDistRegistry is wrapped by the refusal of a go-pkgx source.
var ErrClosedDistRegistry = fmt.Errorf("go-pkgx is closed")

// SplitDistList splits a ZPKG_DIST value on whitespace and commas, trims
// trailing slashes, and drops empty items and exact duplicates (the first
// occurrence keeps its rank).
func SplitDistList(s string) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	}) {
		f = strings.TrimRight(f, "/")
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	return out
}

// distScheme matches one scheme prefix of a source.
var distScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// distParts is a dist source cut up: what CheckDistSource judges and what the
// OCI client connects to.
type distParts struct {
	transport string // the http:// or https:// that followed oci://, if any
	userinfo  bool   // the authority holds an "@"
	host      string // the authority without its userinfo, port included
	path      string // from the "/" that ends the authority, up to any query
	tail      string // the query or fragment, with its "?" or "#"
}

// splitDistSource strips oci:// and at most one http:// or https:// after it, or
// else at most one scheme. The authority ends at the first "/", "?" or "#"
// (RFC 3986 section 3.2), and userinfo is looked for only inside it.
func splitDistSource(src string) distParts {
	var d distParts
	rest, oci := strings.CutPrefix(src, "oci://")
	if oci {
		for _, s := range []string{"http://", "https://"} {
			if r, ok := strings.CutPrefix(rest, s); ok {
				rest, d.transport = r, s
				break
			}
		}
	} else {
		rest = rest[len(distScheme.FindString(rest)):]
	}
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	at := strings.LastIndexByte(rest[:end], '@')
	d.userinfo = at >= 0
	d.host, rest = rest[at+1:end], rest[end:]
	query := strings.IndexAny(rest, "?#")
	if query < 0 {
		query = len(rest)
	}
	d.path, d.tail = rest[:query], rest[query:]
	return d
}

// CheckDistSource refuses a dist source that has a go-pkgx component: the host,
// without its port and trailing dot, or a path component, compared whole and
// case-insensitively after one percent-decoding. go-pkgx-tools and go-pkgx.x are
// other names and are accepted.
//
// A source that can be read two ways is refused too: one with a backslash, with
// a malformed escape or one left after decoding, with a second scheme, with a
// space, a control or a non-ASCII character in its host, raw or decoded, or an
// oci:// one with userinfo, a query or a fragment. No refusal shows userinfo, a
// query, a fragment or a ";" parameter.
func CheckDistSource(src string) error {
	backslash := strings.Contains(src, `\`)
	queried := IsOCI(src) && strings.ContainsAny(src, "?#")
	d := splitDistSource(src)
	userinfo := IsOCI(src) && d.userinfo
	// From here on src is only what a message may quote.
	src = quotableDistSource(src)
	rest, err := url.PathUnescape(d.host + d.path)
	if err != nil {
		return fmt.Errorf("dist source %q refused: it holds a malformed escape", src)
	}
	parts := strings.Split(rest, "/")
	host := parts[0]
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	parts[0] = strings.TrimRight(host, ".")
	for _, p := range parts {
		if strings.EqualFold(p, "go-pkgx") {
			return fmt.Errorf("dist source %q refused: %w: we no longer publish to go-pkgx, "+
				"dependencies resolve from go-zpkg (oci://ghcr.io/go-zpkg/packages) "+
				"and the run's own staging registry only", src, ErrClosedDistRegistry)
		}
	}
	if backslash || strings.Contains(rest, `\`) {
		return fmt.Errorf("dist source %q refused: it holds a backslash", src)
	}
	if strings.Contains(rest, "%") {
		return fmt.Errorf("dist source %q refused: it holds an escape of an escape", src)
	}
	if queried {
		return fmt.Errorf("dist source %q refused: an oci:// source has no query or fragment", src)
	}
	if userinfo {
		return fmt.Errorf("dist source %q refused: an oci:// source has no userinfo", src)
	}
	if strings.Contains(d.host+d.path, "://") {
		return fmt.Errorf("dist source %q refused: it holds a second scheme", src)
	}
	// Decoding leaves raw bytes as they are, so this reads both spellings. It
	// cannot fail: host and path were decoded together above.
	decoded, _ := url.PathUnescape(d.host)
	if strings.ContainsFunc(decoded, func(r rune) bool { return r <= ' ' || r >= 0x7f }) {
		return fmt.Errorf("dist source %q refused: its host holds a space, a control or a non-ASCII character", src)
	}
	return nil
}

// quotableDistSource is what a message may quote of src: nothing when it may
// hold userinfo or an escape or is oversized once quoted, else what precedes any
// query, fragment or ";" parameter.
func quotableDistSource(src string) string {
	shown := src
	if i := strings.IndexAny(shown, "?#;"); i >= 0 {
		shown = shown[:i]
	}
	if strings.Contains(src, "@") || strings.Contains(shown, "%") || len(shown) > maxSeedRefShown {
		return "(value not shown)"
	}
	// The whole rule, on the quoted length: only a bounded string gets quoted here.
	// The first two clauses repeat the ones above and cannot be true any more.
	if strings.Contains(src, "@") || strings.Contains(shown, "%") || len(strconv.Quote(shown))-2 > maxSeedRefShown {
		return "(value not shown)"
	}
	return shown
}

// redactURL is what a message may show of the URL of a plain-HTTP dist: s
// without its userinfo, ";" parameters, query and fragment, or nothing when s
// does not parse as a hierarchical URL or an "@" is left: in
// "oci://http://u:p@h/x" the userinfo is in what net/url reads as the path.
func redactURL(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" {
		return "(value not shown)"
	}
	bare := *u
	bare.User, bare.RawQuery, bare.ForceQuery, bare.Fragment, bare.RawFragment = nil, "", false, "", ""
	shown := bare.String()
	if strings.Contains(shown, "@") {
		return "(value not shown)"
	}
	// Cut only now: a ";" may also stand in the userinfo.
	shown, _, _ = strings.Cut(shown, ";")
	s, _, _ = strings.Cut(s, ";")
	if u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" {
		return s
	}
	return shown
}

// redactURLError applies redactURL to the URL a transport error carries.
func redactURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		ue.URL = redactURL(ue.URL)
		// A parse error quotes pieces of what it could not parse.
		if ue.Op == "parse" {
			ue.Err = errors.New("not a usable URL")
		}
	}
	return err
}

// promotionSource is the ONE go-pkgx registry a promotion may READ from. It is
// set only by SetPromotionSource, which a promotion (zpkb factory --mirror-from
// --require-origin) calls with the source it verifies artifact by artifact. It
// is never taken from ZPKG_DIST, so a dependency cannot resolve from go-pkgx.
var promotionSource string

// SetPromotionSource points DistBase at from, the registry a promotion copies
// artifacts out of, and lets exactly that spelling, as DistBase and nothing
// else, pass CheckDistSource. DistExtra is cleared: a promotion reads one
// source. Publishing to go-pkgx stays refused by the callers (oci_to), and a
// go-pkgx entry in ZPKG_DIST (applyEnv) clears the allowance.
func SetPromotionSource(from string) {
	from = strings.TrimRight(from, "/")
	DistBase, DistExtra = from, nil
	promotionSource = from
}

// distSourceAllowed is CheckDistSource plus the promotion-source exception,
// which applies to DistBase only.
func distSourceAllowed(s string, isBase bool) error {
	if isBase && promotionSource != "" && s == promotionSource {
		return nil
	}
	if seedAllowed(s, isBase) {
		return nil
	}
	return CheckDistSource(s)
}

// distSources returns the configured sources in priority order, refusing any
// that CheckDistSource rejects. Every resolution path goes through it, so a
// go-pkgx source fails the call that would have read it.
func distSources() ([]string, error) {
	srcs := make([]string, 0, 1+len(DistExtra))
	srcs = append(srcs, DistBase)
	srcs = append(srcs, DistExtra...)
	for i, s := range srcs {
		if err := distSourceAllowed(s, i == 0); err != nil {
			return nil, err
		}
	}
	return srcs, nil
}

// ValidateDist reports the refusal early, for a CLI that wants to fail before
// it starts resolving.
func ValidateDist() error {
	_, err := distSources()
	return err
}

// distLabel names the configured sources for an error message.
func distLabel() string {
	var shown []string
	for _, s := range append([]string{DistBase}, DistExtra...) {
		shown = append(shown, redactURL(s))
	}
	return strings.Join(shown, " ")
}

// mergeVers returns the union of two ascending lists, ascending, with one
// entry per Raw spelling.
func mergeVers(a, b []Ver) []Ver {
	seen := make(map[string]bool, len(a))
	out := append([]Ver(nil), a...)
	for _, v := range a {
		seen[v.Raw] = true
	}
	for _, v := range b {
		if !seen[v.Raw] {
			seen[v.Raw] = true
			out = append(out, v)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return cmpVer(out[i], out[j]) < 0 })
	return out
}
