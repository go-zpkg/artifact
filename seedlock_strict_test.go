package artifact

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

const goodRegistry = "oci://registry.example/seed"

// minisignKey is the key string of an Ed25519 point under a key id.
func minisignKey(id byte, point []byte) string {
	raw := append([]byte{'E', 'd', id, 0, 0, 0, 0, 0, 0, 0}, point...)
	return base64.StdEncoding.EncodeToString(raw)
}

func refused(t *testing.T, name, doc, says string) {
	t.Helper()
	l, err := ParseSeedLock([]byte(doc))
	if l != nil || !errors.Is(err, ErrSeedLock) || !strings.Contains(err.Error(), says) {
		t.Errorf("%.80q: %v %.300v, want a refusal saying %q", name, l != nil, err, says)
		return
	}
	if strings.Contains(err.Error(), "s3cret") {
		t.Errorf("%q: the refusal echoes a secret: %v", name, err)
	}
}

// with is goodLock with one value replaced by another, written as JSON.
func with(t *testing.T, old, new string) string {
	t.Helper()
	q, err := json.Marshal(new)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(goodLock, `"`+old+`"`) {
		t.Fatalf("the good lock does not hold %q", old)
	}
	return strings.Replace(goodLock, `"`+old+`"`, string(q), 1)
}

func accepted(t *testing.T, name, doc string) {
	t.Helper()
	if _, err := ParseSeedLock([]byte(doc)); err != nil {
		t.Errorf("%q: %v", name, err)
	}
}

func TestASeedLockRegistryIsARepository(t *testing.T) {
	const notRepo = "registry is not oci://host[:port]/repository"
	for _, r := range []string{
		"https://registry.example/seed", "oci://", "oci://registry.example", "oci://registry.example/",
		"oci://registry.example/seed/", "oci://registry.example//seed", "oci://registry.example/Seed",
		"oci://registry.example/.", "oci://registry.example/seed/..", "oci://registry.example/a\\b",
		"oci://registry.example/a b", "oci://registry.example/a\n", "oci://registry.example/a\u202e",
		"oci://registry.example/é", "oci://-x.example/a", "oci://registry.example:/a",
		"oci://registry.example/a oci://registry.example/b", "registry.example/seed", "OCI://registry.example/seed",
	} {
		refused(t, r, with(t, goodRegistry, r), notRepo)
	}
	for _, r := range []string{
		"oci://u:s3cret@registry.example/seed", "oci://u:s3cret@ghcr.io/go-pkgx/packages",
		"oci://registry.example/seed?t=s3cret", "oci://registry.example/seed#s3cret",
		"oci://registry.example/%73eed",
	} {
		refused(t, r, with(t, goodRegistry, r), "value not shown")
		refused(t, r, with(t, goodRegistry, r), "userinfo, a query")
	}
	for _, r := range []string{
		"oci://localhost:5000/a", "oci://[::1]:5000/a/b", "oci://10.0.0.1/a.b_c__d---e/f",
		"oci://ghcr.io/go-zpkg/seed1-packages",
	} {
		accepted(t, r, with(t, goodRegistry, r))
	}
	long := "oci://r.example/" + strings.Repeat("a", maxSeedRepoName-len("r.example/"))
	accepted(t, "longest registry", with(t, goodRegistry, long))
	refused(t, "too long a registry", with(t, goodRegistry, long+"a"), "registry name is longer than 255")
}

func TestASeedLockSourceIsARepositoryAndADigest(t *testing.T) {
	digest := seedSourceRef[strings.Index(seedSourceRef, "@"):]
	const notOnly = `not only before a sha256 digest`
	for _, s := range []string{
		"u:s3cret@registry.example/seed", "u:s3cret@registry.example/seed" + digest,
		seedSourceRef + "0", " " + seedSourceRef, seedSourceRef + digest, digest,
		"a b" + digest, "registry.example/seed@sha256:11",
	} {
		refused(t, s, with(t, seedSourceRef, s), notOnly)
	}
	for _, s := range []string{
		"oci://registry.example/seed" + digest, "registry.example" + digest, "registry.example/Seed" + digest,
		"registry.example/../seed" + digest, "registry.example/seed:latest" + digest,
		"registry.example/seed?s3cret" + digest,
	} {
		refused(t, s, with(t, seedSourceRef, s), "source does not name host[:port]/repository@sha256")
	}
	accepted(t, "the writer's source", with(t, seedSourceRef, "ghcr.io/go-zpkg/seed0"+digest))
	long := "r.example/" + strings.Repeat("a", maxSeedRepoName-len("r.example/"))
	accepted(t, "longest source", with(t, seedSourceRef, long+digest))
	refused(t, "too long a source", with(t, seedSourceRef, long+"a"+digest), "source name is longer than 255")
}

func TestASeedLockKeyIsOneCanonicalLine(t *testing.T) {
	for name, k := range map[string]string{
		"comment line":     "untrusted comment: x\n" + goodKey,
		"trailing newline": goodKey + "\n",
		"leading newline":  "\n" + goodKey,
		"carriage return":  goodKey + "\r",
	} {
		refused(t, name, with(t, goodKey, k), "key: not one line of canonical base64")
	}
}

// Every listed encoding really is forgeable, and every one is refused, with
// either sign bit.
func TestASeedLockKeyOfSmallOrderIsRefused(t *testing.T) {
	forged := make([]byte, ed25519.SignatureSize)
	forged[0] = 1 // R = identity, S = 0
	for enc := range seedSmallOrderY {
		point, err := hex.DecodeString(enc)
		if err != nil || len(point) != ed25519.PublicKeySize {
			t.Fatalf("%q: %v", enc, err)
		}
		forgeable := false
		for _, bit := range []byte{0, 0x80} {
			p := append([]byte(nil), point...)
			p[31] |= bit
			for i := range 200 {
				forgeable = forgeable || ed25519.Verify(p, fmt.Appendf(nil, "message %d", i), forged)
			}
			refused(t, enc, with(t, goodKey, minisignKey(1, p)), "small order")
		}
		if !forgeable {
			t.Errorf("%s: no signature was forged", enc)
		}
	}
	if len(seedSmallOrderY) != 7 {
		t.Errorf("%d encodings", len(seedSmallOrderY))
	}
}

func TestASeedLockVersionAndPlatformAreCanonical(t *testing.T) {
	for _, v := range []string{"..", "latest", "~1", "1~rc1", "v1.0.0", "1.x", "1\u202e", "1\u200b", strings.Repeat("1", 500<<10)} {
		refused(t, v, with(t, "1.0.0", v), "not an exact version")
	}
	for _, p := range []string{"plan9/---", "linux/amd64", "linux/arm64", "macos/aarch64", "linux/" + strings.Repeat("a", 4096)} {
		refused(t, p, with(t, "linux/x86-64", p), "unknown platform")
	}
	for _, p := range []string{"Linux/x86-64", "linux/x86-64!", "linux/x86/64"} {
		refused(t, p, with(t, "linux/x86-64", p), "malformed platform")
	}
	accepted(t, "this host", with(t, "linux/x86-64", osSlug(runtime.GOOS)+"/"+archSlug(runtime.GOARCH)))
	for _, d := range []string{"x" + goodDigest, goodDigest + "1", goodDigest + "\n"} {
		refused(t, d, with(t, goodDigest, d), "malformed digest")
	}
}

func TestASeedLockListsAnArtifactOnce(t *testing.T) {
	two := func(old, new string) string {
		return strings.Replace(goodLock, goodEntry, goodEntry+","+strings.Replace(goodEntry, old, new, 1), 1)
	}
	accepted(t, "two versions", two("1.0.0", "1.0.1"))
	accepted(t, "two projects", two("a.test", "b.test"))
	accepted(t, "one upper-case project", with(t, "a.test", "A.test"))
	refused(t, "project case", two("a.test", "A.test"), "two spellings of the project")
}

func TestASeedLockTakesNoUnknownNorEscapedKey(t *testing.T) {
	refused(t, "an entry key at the top", strings.Replace(goodLock, `"version":1,`, `"version":1,"project":"x",`, 1), `unknown field "project"`)
	for _, k := range []string{"version", "digest"} {
		esc := `"` + fmt.Sprintf(`\u%04x`, k[0]) + k[1:] + `":`
		refused(t, k, strings.Replace(goodLock, `"`+k+`":`, esc, 1), "is written with an escape")
	}
	// An escape in a value, before a key, is not an escape in the key.
	accepted(t, "escaped value", strings.Replace(goodLock, `"a.test",`, `"\u0061.test",`, 1))
}

func TestASeedLockHasABoundedNumberOfArtifacts(t *testing.T) {
	const says = "more than 8192 artifacts"
	for name, head := range map[string]string{
		"objects": `{"artifacts":[` + strings.Repeat(`{},`, MaxSeedLockBytes/3-10),
		"nulls":   `{"artifacts":[` + strings.Repeat(`null,`, MaxSeedLockBytes/5-10),
		"nested":  `{"artifacts":[[` + strings.Repeat(`1,`, MaxSeedLockBytes/2-10),
		"at root": `[` + strings.Repeat(`{},`, MaxSeedLockBytes/3-10),
	} {
		doc := []byte(head)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := ParseSeedLock(doc)
		runtime.ReadMemStats(&after)
		if !errors.Is(err, ErrSeedLock) || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v", name, err)
		}
		if got := after.TotalAlloc - before.TotalAlloc; got > 16<<20 {
			t.Errorf("%s: %d bytes allocated to refuse", name, got)
		}
	}
	entries := func(n int) string {
		all := make([]string, n)
		for i := range all {
			all[i] = strings.Replace(goodEntry, "a.test", "p"+strconv.Itoa(i)+".test", 1)
		}
		return strings.Replace(goodLock, goodEntry, strings.Join(all, ","), 1)
	}
	accepted(t, "a large lock", entries(5000))
	// The smallest valid entry is too long for MaxSeedLockArtifacts of them.
	if n := (MaxSeedLockArtifacts - 1) * len(goodEntry); n <= MaxSeedLockBytes {
		t.Errorf("a valid lock could reach the cap: %d bytes", n)
	}
}

func TestASeedLockRoundTrips(t *testing.T) {
	l, err := ParseSeedLock([]byte(goodLock))
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseSeedLock(append(out, '\n'))
	if err != nil || !reflect.DeepEqual(back, l) {
		t.Fatalf("%+v %v", back, err)
	}
}

// A lock that carries a revoked key under another key id keeps it in Signers,
// and nothing that key signed counts.
func TestASeedLockRevokedKeyUnderAnotherIDCountsNothing(t *testing.T) {
	kp := mustGenerate(t)
	raw, err := base64.StdEncoding.DecodeString(kp.PublicKeyString())
	if err != nil {
		t.Fatal(err)
	}
	other := minisignKey(raw[2]^1, raw[10:])
	l, err := ParseSeedLock([]byte(with(t, goodKey, other)))
	if err != nil {
		t.Fatal(err)
	}
	old := RevokedSigningKeys
	t.Cleanup(func() { RevokedSigningKeys = old })
	const digest = "sha256:aa"
	atts := []Attestation{signFor(t, kp, digest, false), signFor(t, kp, digest, true)}
	atts[1].KeyID = Signer{Key: other}.KeyID()

	RevokedSigningKeys = nil
	if names, _, err := l.TrustSet().Count(digest, atts); err != nil || len(names) != 1 {
		t.Fatalf("control: %v %v", names, err)
	}
	RevokedSigningKeys = []RevokedKey{{Name: "test", Key: kp.PublicKeyString(), Because: "test"}}
	ts := l.TrustSet()
	if len(ts.Signers) != 1 {
		t.Fatalf("%+v", ts)
	}
	if names, _, err := ts.Count(digest, atts); err != nil || len(names) != 0 {
		t.Fatalf("a revoked key counted: %v %v", names, err)
	}
}

// lieAsRegular makes Lstat, or the Stat of the open file, answer for a regular
// file: what a swap between the two looks like.
func lieAsRegular(t *testing.T, lstat, fstat bool) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "regular")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	oldL, oldF := seedLstat, seedFstat
	t.Cleanup(func() { seedLstat, seedFstat = oldL, oldF })
	if lstat {
		seedLstat = func(string) (fs.FileInfo, error) { return fi, nil }
	}
	if fstat {
		seedFstat = func(*os.File) (fs.FileInfo, error) { return fi, nil }
	}
}

func TestASeedLockThatIsNotARegularFileIsRefused(t *testing.T) {
	dir := t.TempDir()
	_, err := ReadSeedLock(dir)
	if !errors.Is(err, ErrSeedLock) || !strings.HasSuffix(err.Error(), strconv.Quote(dir)+" is not a regular file") {
		t.Errorf("a directory: %v", err)
	}
	p := filepath.Join(dir, "good")
	if err := os.WriteFile(p, []byte(goodLock), 0o644); err != nil {
		t.Fatal(err)
	}
	old := seedFstat
	seedFstat = func(*os.File) (fs.FileInfo, error) { return nil, errors.New("no stat") }
	t.Cleanup(func() { seedFstat = old })
	if _, err := ReadSeedLock(p); !errors.Is(err, ErrSeedLock) || !strings.HasSuffix(err.Error(), "is not a regular file once open") {
		t.Errorf("no stat: %v", err)
	}
}

func TestASeedLockPathIsQuoted(t *testing.T) {
	_, err := ReadSeedLock(filepath.Join(t.TempDir(), "a\x1b[31m"))
	if !errors.Is(err, ErrSeedLock) || strings.Contains(err.Error(), "\x1b") {
		t.Errorf("%q", err)
	}
}
