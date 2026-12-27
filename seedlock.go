package artifact

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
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

// SeedLockVersion is the only lock format this package reads.
const SeedLockVersion = 1

// MaxSeedLockBytes bounds a lock before it is parsed.
const MaxSeedLockBytes = 1 << 20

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

var (
	seedDigestRE   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	seedSourceRE   = regexp.MustCompile(`^[!-?A-~]+@sha256:[0-9a-f]{64}$`)
	seedPlatformRE = regexp.MustCompile(`^[a-z0-9]+/[a-z0-9_-]+$`)
)

// seedLockKeys are the object keys a lock is written with, spelled exactly:
// encoding/json alone would also take "Digest" for "digest".
var seedLockKeys = map[string]bool{
	"version": true, "registry": true, "key": true, "source": true,
	"artifacts": true, "project": true, "platform": true, "digest": true,
}

// ReadSeedLock reads and checks the lock at path. At most MaxSeedLockBytes+1
// bytes are read.
func ReadSeedLock(path string) (*SeedLock, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSeedLock, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxSeedLockBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSeedLock, err)
	}
	l, err := ParseSeedLock(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return l, nil
}

// ParseSeedLock checks b as a seed.lock. Unknown or repeated keys, data after
// the document, repeated artifacts, malformed digests, other versions and a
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
// of seedLockKeys, a key an object holds twice, nesting deeper than a lock has,
// and anything after the object. It keeps its own stack: no recursion on input.
func checkSeedLockShape(b []byte) error {
	type level struct {
		keys  map[string]bool // nil for an array
		isKey bool            // the next token of an object is a key
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	var stack []level
	// A token is at least one byte, so the walk is over, one way or another,
	// within len(b)+1 reads: the loop does not rely on an error to end.
	for range len(b) + 1 {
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
				stack[n-1].keys[k] = true
				stack[n-1].isKey = false
				continue
			}
			stack[n-1].isKey = true // this token is, or opens, the value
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
	if err := CheckDistSource(l.Registry); err != nil {
		return err
	}
	if _, _, err := sign.ParsePublicKey(l.Key); err != nil {
		return fmt.Errorf("public key: %w", err)
	}
	if !seedSourceRE.MatchString(l.Source) {
		return fmt.Errorf("source %q is not repo@sha256:<64 hex>", l.Source)
	}
	if len(l.Artifacts) == 0 {
		return errors.New("no artifacts")
	}
	seen := make(map[string]bool, len(l.Artifacts))
	for _, a := range l.Artifacts {
		if err := ValidateProjectName(a.Project); err != nil {
			return err
		}
		if a.Version == "" || strings.ContainsFunc(a.Version, func(r rune) bool {
			return r == '/' || unicode.IsSpace(r) || unicode.IsControl(r)
		}) {
			return fmt.Errorf("%s: malformed version %q", a.Project, a.Version)
		}
		if !seedPlatformRE.MatchString(a.Platform) {
			return fmt.Errorf("%s %s: malformed platform %q", a.Project, a.Version, a.Platform)
		}
		if !seedDigestRE.MatchString(a.Digest) {
			return fmt.Errorf("%s %s: malformed digest %q", a.Project, a.Version, a.Digest)
		}
		k := a.Project + "\x00" + a.Version + "\x00" + a.Platform
		if seen[k] {
			return fmt.Errorf("duplicate entry for %s %s %s", a.Project, a.Version, a.Platform)
		}
		seen[k] = true
	}
	return nil
}

// TrustSet is the trust an artifact of this lock is to be verified against: the
// lock's key alone, unless it is one of RevokedSigningKeys.
func (l *SeedLock) TrustSet() TrustSet {
	return TrustSet{
		Signers:   withoutRevoked([]Signer{{Name: "seed.lock", Key: l.Key}}, RevokedSigningKeys),
		Revoked:   RevokedSigningKeys,
		Threshold: 1,
	}
}
