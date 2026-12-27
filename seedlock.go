package artifact

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/go-attest/sign"
)

// The seed.lock: which artifacts a seed is made of, where they are read from and
// who has to have signed them.
//
// This package can read and check the format. WithSeedSource does not use it
// yet: a seed install is not restricted by any lock.
//
//	{
//	  "version": 1,
//	  "registry": "oci://registry.example/seed/packages",
//	  "key": "RW…",
//	  "source": "registry.example/seed/image@sha256:<64 hex>",
//	  "artifacts": [
//	    {"project": "gnu.org/make", "version": "4.4.1",
//	     "platform": "linux/x86-64", "digest": "sha256:<64 hex>"}
//	  ]
//	}
//
// The digest is the sha256 of the artifact's tarball: the digest of its OCI
// layer, which is also what its signature covers.
//
// What each field may be:
//
//   - registry: "oci://", host[:port], then one or more repository segments in
//     the grammar of the OCI distribution spec; the name is at most 255 bytes.
//   - source: the same without "oci://", then "@sha256:" and 64 hex digits.
//     In both, a port is 1 to 65535 and brackets hold an IPv6 address.
//   - key: one line, the canonical base64 of a minisign public key whose
//     Ed25519 point is not of small order.
//   - version: what ValidateExactVersion accepts, without "--" and not ending
//     in "-": "--" separates a version from a platform in a tag.
//   - platform: os/arch in the names this package gives a host.
//
// A project has one spelling across the lock, case included. Versions are
// compared as written.

// SeedLockVersion is the only lock format this package reads.
const SeedLockVersion = 1

// MaxSeedLockBytes bounds a lock before it is parsed.
const MaxSeedLockBytes = 1 << 20

// MaxSeedLockArtifacts bounds the entries of a lock. No lock of
// MaxSeedLockBytes can hold that many valid ones.
const MaxSeedLockArtifacts = 8192

// maxSeedRepoName bounds host[:port]/repository, the length the distribution
// spec warns that clients are limited to.
const maxSeedRepoName = 255

// maxSeedRefShown bounds a registry or a source before any message may quote
// it.
const maxSeedRefShown = 512

// SeedLock is a parsed and checked seed.lock.
type SeedLock struct {
	Version   int            `json:"version"`
	Registry  string         `json:"registry"`
	Key       string         `json:"key"`
	Source    string         `json:"source"`
	Artifacts []SeedLockItem `json:"artifacts"`
}

// SeedLockItem pins one artifact of one platform.
type SeedLockItem struct {
	Project  string `json:"project"`
	Version  string `json:"version"`
	Platform string `json:"platform"`
	Digest   string `json:"digest"`
}

// ErrSeedLock is wrapped by every refusal of a lock file.
var ErrSeedLock = errors.New("seed.lock refused")

const (
	seedHost = `([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?`
	seedPath = `(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)+`
)

var (
	seedDigestRE   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	seedSourceRE   = regexp.MustCompile(`^[!-?A-~]+@sha256:[0-9a-f]{64}$`)
	seedPlatformRE = regexp.MustCompile(`^[a-z0-9]+/[a-z0-9_-]+$`)
	seedRegistryRE = regexp.MustCompile(`^oci://` + seedHost + seedPath + `$`)
	seedRepoRE     = regexp.MustCompile(`^` + seedHost + seedPath + `@sha256:[0-9a-f]{64}$`)
)

// seedOS and seedArch are the names osSlug and archSlug give a host: "amd64" and
// "arm64" are spelled "x86-64" and "aarch64".
var (
	seedOS = map[string]bool{
		"linux": true, "darwin": true, "windows": true, "freebsd": true, "openbsd": true,
		"netbsd": true, "dragonfly": true, "js": true, "wasip1": true,
	}
	seedArch = map[string]bool{
		"x86-64": true, "aarch64": true, "386": true, "arm": true, "riscv64": true,
		"ppc64": true, "ppc64le": true, "s390x": true, "loong64": true, "mips": true,
		"mipsle": true, "mips64": true, "mips64le": true, "wasm": true,
	}
)

// seedSmallOrderY are the encodings of the Ed25519 points of small order, sign
// bit cleared: under such a key a signature can be made without a private key.
// The list is the blacklist of ge25519_has_small_order in libsodium 1.0.18,
// src/libsodium/crypto_core/ed25519/ref10/ed25519_ref10.c.
var seedSmallOrderY = map[string]bool{
	"0000000000000000000000000000000000000000000000000000000000000000": true, // order 4
	"0100000000000000000000000000000000000000000000000000000000000000": true, // order 1
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05": true, // order 8
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a": true, // order 8
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": true, // p-1, order 2
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": true, // p, order 4
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": true, // p+1, order 1
}

// seedLstat and seedFstat are variables so a test can stand where a file is
// swapped between the two.
var (
	seedLstat = os.Lstat
	seedFstat = (*os.File).Stat
)

// seedLockKeys are the object keys a lock is written with, spelled exactly:
// encoding/json alone would also take "Digest" for "digest".
var seedLockKeys = map[string]bool{
	"version": true, "registry": true, "key": true, "source": true,
	"artifacts": true, "project": true, "platform": true, "digest": true,
}

// seedHostDials reports whether the host[:port] that begins name can be dialled:
// a port of 1 to 65535 and, between brackets, an IPv6 address.
func seedHostDials(name string) bool {
	host, _, _ := strings.Cut(name, "/")
	if i := strings.LastIndexByte(host, ':'); i > strings.IndexByte(host, ']') {
		if p, err := strconv.ParseUint(host[i+1:], 10, 16); err != nil || p == 0 {
			return false
		}
		host = host[:i]
	}
	if !strings.HasPrefix(host, "[") {
		return true
	}
	_, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil
}

// quoteSeedPath quotes the path an *fs.PathError carries: a file name is not to
// reach a terminal raw.
func quoteSeedPath(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		c := *pe
		c.Path = strconv.Quote(c.Path)
		return &c
	}
	return err
}

// ReadSeedLock reads and checks the lock at path. At most MaxSeedLockBytes+1
// bytes are read. Only a regular file is read: a symbolic link as the last path
// component is refused, not followed, and a FIFO or a device is refused without
// waiting on it. On Windows, js and wasip1 the check comes before the
// open, so a file swapped between the two may be followed or waited on.
func ReadSeedLock(path string) (*SeedLock, error) {
	// An error of Lstat is left to the open below, which reports it.
	if fi, err := seedLstat(path); err == nil && !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrSeedLock, path)
	}
	// The flags hold if the path is swapped after the Lstat.
	f, err := os.OpenFile(path, os.O_RDONLY|seedOpenFlags, 0)
	err = quoteSeedPath(err)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSeedLock, err)
	}
	defer f.Close()
	if fi, err := seedFstat(f); err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file once open", ErrSeedLock, path)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxSeedLockBytes+1))
	err = quoteSeedPath(err)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSeedLock, err)
	}
	l, err := ParseSeedLock(b)
	path = strconv.Quote(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return l, nil
}

// ParseSeedLock checks b as a seed.lock. Unknown, repeated or escaped keys, data
// after the document, repeated artifacts, malformed fields, other versions and a
// go-pkgx registry are all refused.
func ParseSeedLock(b []byte) (*SeedLock, error) {
	if len(b) > MaxSeedLockBytes {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrSeedLock, MaxSeedLockBytes)
	}
	if err := checkSeedLockShape(b); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSeedLock, err)
	}
	var l SeedLock
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSeedLock, err)
	}
	if err := l.check(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSeedLock, err)
	}
	return &l, nil
}

// checkSeedLockShape walks b as one JSON object, refusing a key that is not one
// of seedLockKeys, a key an object holds twice or writes with an escape, nesting
// deeper than a lock has, more array values than MaxSeedLockArtifacts, and
// anything after the object. It keeps its own stack: no recursion on input.
func checkSeedLockShape(b []byte) error {
	type level struct {
		keys  map[string]bool // nil for an array
		isKey bool            // the next token of an object is a key
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	var stack []level
	entries := 0
	// A token is at least one byte, so the walk is over, one way or another,
	// within len(b)+1 reads: the loop does not rely on an error to end.
	for range len(b) + 1 {
		before := dec.InputOffset()
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if n := len(stack); n > 0 && stack[n-1].keys != nil {
			if k, ok := tok.(string); ok && stack[n-1].isKey {
				if !seedLockKeys[k] {
					return fmt.Errorf("unknown field %q", k)
				}
				if stack[n-1].keys[k] {
					return fmt.Errorf("duplicate key %q", k)
				}
				// Only space and a comma precede a key in this slice.
				if bytes.IndexByte(b[before:dec.InputOffset()], '\\') >= 0 {
					return fmt.Errorf("key %q is written with an escape", k)
				}
				stack[n-1].keys[k] = true
				stack[n-1].isKey = false
				continue
			}
			stack[n-1].isKey = true // this token is, or opens, the value
		}
		// Every value of every array: the decoder would allocate for each.
		if n := len(stack); n > 0 && stack[n-1].keys == nil && tok != json.Delim(']') {
			entries++
		}
		if entries > MaxSeedLockArtifacts {
			return fmt.Errorf("more than %d artifacts", MaxSeedLockArtifacts)
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, level{keys: map[string]bool{}, isKey: true})
		case json.Delim('['):
			stack = append(stack, level{})
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
		if len(stack) > 3 {
			return errors.New("nested deeper than a lock is")
		}
		if len(stack) == 0 {
			break
		}
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("data after the document")
	}
	return nil
}

func (l *SeedLock) check() error {
	if l.Version != SeedLockVersion {
		return fmt.Errorf("unknown version %d, this build reads version %d", l.Version, SeedLockVersion)
	}
	if l.Registry == "" {
		return errors.New("no registry")
	}
	// Before any message that names the registry: these may carry a secret.
	if strings.ContainsAny(l.Registry, "@?#%") {
		return errors.New("registry holds userinfo, a query, a fragment or an escape (value not shown)")
	}
	if len(l.Registry) > maxSeedRefShown {
		return errors.New("registry is too long (value not shown)")
	}
	// The shape first, so a lock names its own rule.
	if !seedRegistryRE.MatchString(l.Registry) {
		return errors.New("registry is not oci://host[:port]/repository (value not shown)")
	}
	if err := CheckDistSource(l.Registry); err != nil {
		return err
	}
	if len(l.Registry) > len("oci://")+maxSeedRepoName {
		return fmt.Errorf("registry name is longer than %d bytes", maxSeedRepoName)
	}
	if !seedHostDials(strings.TrimPrefix(l.Registry, "oci://")) {
		return errors.New("registry has a port or an address that cannot be dialled (value not shown)")
	}
	if _, _, err := sign.ParsePublicKey(l.Key); err != nil {
		return fmt.Errorf("public key: %w", err)
	}
	// ParsePublicKey reads the last line of a whole .pub file; a lock holds the
	// one spelling of the key and nothing else.
	raw, _ := base64.StdEncoding.DecodeString(l.Key)
	if base64.StdEncoding.EncodeToString(raw) != l.Key {
		return errors.New("key: not one line of canonical base64")
	}
	// raw is the 42 bytes ParsePublicKey accepted: algorithm, key id, point.
	var y [32]byte
	copy(y[:], raw[min(10, len(raw)):])
	y[31] &= 0x7f
	if seedSmallOrderY[hex.EncodeToString(y[:])] {
		return errors.New("key: a point of small order, under which anyone can sign")
	}
	// What holds an "@" and is not repo@digest may hold userinfo: the message
	// below names the value, so it must not be reached.
	if strings.Contains(l.Source, "@") && !seedSourceRE.MatchString(l.Source) {
		return errors.New(`source has an "@" that is not only before a sha256 digest (value not shown)`)
	}
	// The message below quotes the source: not one that could carry a secret or
	// that is oversized.
	if !seedSourceRE.MatchString(l.Source) && (len(l.Source) > maxSeedRefShown || strings.ContainsAny(l.Source, "?#%")) {
		return errors.New("source holds a query, a fragment or an escape, or is too long (value not shown)")
	}
	if !seedSourceRE.MatchString(l.Source) {
		return fmt.Errorf("source %q is not repo@sha256:<64 hex>", l.Source)
	}
	if !seedRepoRE.MatchString(l.Source) {
		return errors.New("source does not name host[:port]/repository@sha256 (value not shown)")
	}
	if strings.IndexByte(l.Source, '@') > maxSeedRepoName {
		return fmt.Errorf("source name is longer than %d bytes", maxSeedRepoName)
	}
	repo, _, _ := strings.Cut(l.Source, "@")
	if !seedHostDials(repo) {
		return errors.New("source has a port or an address that cannot be dialled (value not shown)")
	}
	// The closed namespaces of a registry are closed to a source too.
	if err := CheckDistSource(repo); err != nil {
		return fmt.Errorf("source: %w", err)
	}
	if len(l.Artifacts) == 0 {
		return errors.New("no artifacts")
	}
	seen := make(map[string]bool, len(l.Artifacts))
	folded := make(map[string]bool, len(l.Artifacts))
	spelled := make(map[string]string, len(l.Artifacts))
	for _, a := range l.Artifacts {
		if err := ValidateProjectName(a.Project); err != nil {
			return err
		}
		// Bounded first: the next messages quote the version.
		if len(a.Version) > maxVersionString {
			return fmt.Errorf("%s: %w", a.Project, ValidateExactVersion(a.Version))
		}
		if a.Version == "" || strings.ContainsFunc(a.Version, func(r rune) bool {
			return r == '/' || unicode.IsSpace(r) || unicode.IsControl(r)
		}) {
			return fmt.Errorf("%s: malformed version %q", a.Project, a.Version)
		}
		// The trailing "-" of "1.0-" would make "--" in its tag. Asked before
		// ValidateExactVersion, which refuses these too, so a lock names the rule.
		if strings.Contains(a.Version+"-", "--") {
			return fmt.Errorf("%s: version %q holds \"--\" or ends in \"-\"", a.Project, a.Version)
		}
		if err := ValidateExactVersion(a.Version); err != nil {
			return fmt.Errorf("%s: %w", a.Project, err)
		}
		if !seedPlatformRE.MatchString(a.Platform) {
			return fmt.Errorf("%s %s: malformed platform %q", a.Project, a.Version, a.Platform)
		}
		if goos, arch, _ := strings.Cut(a.Platform, "/"); !seedOS[goos] || !seedArch[arch] {
			return fmt.Errorf("%s %s: unknown platform (os/arch as this package names them)", a.Project, a.Version)
		}
		if !seedDigestRE.MatchString(a.Digest) {
			return fmt.Errorf("%s %s: malformed digest %q", a.Project, a.Version, a.Digest)
		}
		k := a.Project + "\x00" + a.Version + "\x00" + a.Platform
		if seen[k] {
			return fmt.Errorf("duplicate entry for %s %s %s", a.Project, a.Version, a.Platform)
		}
		seen[k] = true
		// The repository of a project is its name lowercased; the version and the
		// platform are compared as written.
		p := strings.ToLower(a.Project)
		f := p + "\x00" + a.Version + "\x00" + a.Platform
		if folded[f] {
			return fmt.Errorf("%s %s %s is listed under two spellings of the project", a.Project, a.Version, a.Platform)
		}
		folded[f] = true
		// One spelling across the lock, whatever the version or the platform.
		if first := spelled[p]; first != "" && first != a.Project {
			return fmt.Errorf("%s is listed under two spellings of the project, %s and %s", p, first, a.Project)
		}
		spelled[p] = a.Project
	}
	return nil
}

// TrustSet is the trust an artifact of this lock is to be verified against: the
// lock's key alone. A key listed in RevokedSigningKeys under the same key id is
// removed from the signers; one a lock carries under another id stays there, and
// its signatures are still refused, because revocation is checked by verifying
// with the revoked key.
func (l *SeedLock) TrustSet() TrustSet {
	return TrustSet{
		Signers:   withoutRevoked([]Signer{{Name: "seed.lock", Key: l.Key}}, RevokedSigningKeys),
		Revoked:   RevokedSigningKeys,
		Threshold: 1,
	}
}
