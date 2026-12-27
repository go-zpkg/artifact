package artifact

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// lockEntry is goodEntry with another project, version and platform.
func lockEntry(project, version, platform string) string {
	return `{"project":"` + project + `","version":"` + version + `","platform":"` + platform + `","digest":"` + goodDigest + `"}`
}

// inGood is goodLock with its one occurrence of old replaced.
func inGood(t *testing.T, old, new string) string {
	t.Helper()
	if strings.Count(goodLock, old) != 1 {
		t.Fatalf("goodLock does not hold %q once", old)
	}
	return strings.Replace(goodLock, old, new, 1)
}

// parseEntries reads goodLock with these entries in place of its own.
func parseEntries(t *testing.T, entries ...string) error {
	t.Helper()
	_, err := ParseSeedLock([]byte(inGood(t, goodEntry, strings.Join(entries, ","))))
	return err
}

func refusedWith(t *testing.T, doc, want string) {
	t.Helper()
	_, err := ParseSeedLock([]byte(doc))
	if !errors.Is(err, ErrSeedLock) || !strings.Contains(err.Error(), want) {
		t.Errorf("%.200s: %v, want %q", doc, err, want)
	}
}

func TestASeedLockVersionCannotBeReadAsAPlatformTag(t *testing.T) {
	err := parseEntries(t,
		lockEntry("a.test", "1.0", "linux/aarch64"),
		lockEntry("a.test", "1.0--linux-aarch64", "linux/x86-64"))
	if !errors.Is(err, ErrSeedLock) || !strings.Contains(err.Error(), `holds "--"`) {
		t.Errorf("the pair: %v", err)
	}
	for _, v := range []string{"1.0-", "1--0"} {
		refusedWith(t, inGood(t, `"version":"1.0.0"`, `"version":"`+v+`"`), `holds "--" or ends in "-"`)
	}
	if err := parseEntries(t, lockEntry("a.test", "1.0.0-rc-1", "linux/x86-64")); err != nil {
		t.Error(err)
	}
}

func TestASeedLockNeverShowsAnUnsafeSource(t *testing.T) {
	const secret = "s3cr3t"
	digest := seedSourceRef[strings.IndexByte(seedSourceRef, '@'):]
	for _, src := range []string{
		"registry.example/i?token=" + secret,
		"registry.example/i#" + secret,
		"registry.example/i%40" + secret,
		"registry.example/i?token=" + secret + digest,
		"user:" + secret + "@registry.example/i" + digest,
		strings.Repeat(secret, 150_000),
		strings.Repeat(secret, 150_000) + digest,
	} {
		_, err := ParseSeedLock([]byte(inGood(t, seedSourceRef, src)))
		if !errors.Is(err, ErrSeedLock) || strings.Contains(err.Error(), secret) || len(err.Error()) > 200 {
			t.Errorf("%.80s: %.300v", src, err)
		}
	}
	long := "oci://registry.example/go-pkgx/" + strings.Repeat(secret, 150_000)
	_, err := ParseSeedLock([]byte(inGood(t, `"oci://registry.example/seed"`, `"`+long+`"`)))
	if !errors.Is(err, ErrSeedLock) || strings.Contains(err.Error(), secret) {
		t.Errorf("registry: %.300v", err)
	}
}

func TestASeedLockSourceHasTheClosedNamespacesOfARegistry(t *testing.T) {
	digest := seedSourceRef[strings.IndexByte(seedSourceRef, '@'):]
	for _, repo := range []string{"ghcr.io/go-pkgx", "ghcr.io/go-pkgx/packages", "ghcr.io/a/go-pkgx"} {
		_, err := ParseSeedLock([]byte(inGood(t, seedSourceRef, repo+digest)))
		if !errors.Is(err, ErrSeedLock) || !errors.Is(err, ErrClosedDistRegistry) {
			t.Errorf("%s: %v", repo, err)
		}
	}
}

func TestASeedLockHostCanBeDialled(t *testing.T) {
	digest := seedSourceRef[strings.IndexByte(seedSourceRef, '@'):]
	docs := func(host string) map[string]string {
		return map[string]string{
			"registry": inGood(t, `"oci://registry.example/seed"`, `"oci://`+host+`/seed"`),
			"source":   inGood(t, seedSourceRef, host+"/seed"+digest),
		}
	}
	for _, host := range []string{"h:0", "h:65536", "h:99999", "[::::]", "[::::]:5000", "[1]", "[::1]:0"} {
		for field, doc := range docs(host) {
			refusedWith(t, doc, field+" has a port or an address that cannot be dialled")
		}
	}
	for _, host := range []string{"h", "h:1", "h:65535", "[::1]", "[::1]:5000", "[2001:db8::1]"} {
		for field, doc := range docs(host) {
			if _, err := ParseSeedLock([]byte(doc)); err != nil {
				t.Errorf("%s %s: %v", field, host, err)
			}
		}
	}
}

func TestASeedLockSpellsAProjectOneWay(t *testing.T) {
	const across = "a.test is listed under two spellings of the project, a.test and A.test"
	for _, tc := range []struct{ second, want string }{
		{lockEntry("A.test", "1.1", "linux/x86-64"), across},
		{lockEntry("A.test", "1.0", "linux/aarch64"), across},
		{lockEntry("A.test", "1.0", "linux/x86-64"), "A.test 1.0 linux/x86-64 is listed under two spellings of the project"},
	} {
		err := parseEntries(t, lockEntry("a.test", "1.0", "linux/x86-64"), tc.second)
		if !errors.Is(err, ErrSeedLock) || !strings.HasSuffix(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.second, err)
		}
	}
	// Versions are compared as written.
	for _, pair := range [][2]string{{"1.1.1w", "1.1.1W"}, {"1.0.0-rc1", "1.0.0-RC1"}} {
		if err := parseEntries(t, lockEntry("A.test", pair[0], "linux/x86-64"), lockEntry("A.test", pair[1], "linux/x86-64")); err != nil {
			t.Errorf("%v: %v", pair, err)
		}
	}
}

// The size check alone refuses a large file too, after reading all of it: what
// the read limit holds is the memory.
func TestASeedLockFileIsNotReadPastTheLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	const size = 64 * MaxSeedLockBytes
	if err := errors.Join(f.Truncate(size), f.Close()); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err = ReadSeedLock(path)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrSeedLock) || !strings.Contains(err.Error(), "larger than") {
		t.Fatal(err)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 16*MaxSeedLockBytes {
		t.Errorf("%d bytes allocated to refuse a file of %d", got, size)
	}
}
