package artifact

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

const (
	seedSourceRef = "registry.example/seed/image@sha256:0000000000000000000000000000000000000000000000000000000000000000"
	goodDigest    = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	goodKey       = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
	goodEntry     = `{"project":"a.test","version":"1.0.0","platform":"linux/x86-64","digest":"` + goodDigest + `"}`
	goodLock      = `{"version":1,"registry":"oci://registry.example/seed","key":"` + goodKey +
		`","source":"` + seedSourceRef + `","artifacts":[` + goodEntry + `]}`
)

func TestASeedLockIsReadStrictly(t *testing.T) {
	l, err := ParseSeedLock([]byte(goodLock + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if l.Registry != "oci://registry.example/seed" || len(l.Artifacts) != 1 || l.Artifacts[0].Digest != goodDigest {
		t.Fatalf("%+v", l)
	}
	sub := func(old, new string) string {
		if !strings.Contains(goodLock, old) {
			t.Fatalf("the good lock does not hold %q", old)
		}
		return strings.Replace(goodLock, old, new, 1)
	}
	for name, tc := range map[string]struct{ doc, says string }{
		"empty":                {"", "EOF"},
		"not json":             {"nope", "invalid character"},
		"truncated":            {goodLock[:40], "EOF"},
		"an array":             {"[]", "cannot unmarshal array"},
		"trailing data":        {goodLock + "{}", "data after the document"},
		"trailing garbage":     {goodLock + "x", "data after the document"},
		"unknown field":        {sub(`"version":1,`, `"version":1,"comment":"x",`), `unknown field "comment"`},
		"unknown entry field":  {sub(`"project"`, `"url":"x","project"`), `unknown field "url"`},
		"a key in other case":  {sub(`"registry"`, `"Registry"`), `unknown field "Registry"`},
		"duplicate key":        {sub(`"version":1,`, `"version":1,"version":1,`), `duplicate key "version"`},
		"duplicate entry key":  {sub(`"project":"a.test",`, `"project":"a.test","project":"b.test",`), `duplicate key "project"`},
		"key after an array":   {sub(`]}`, `],"key":"x"}`), `duplicate key "key"`},
		"nested too deep":      {`{"artifacts":[[[`, "nested deeper"},
		"unknown version":      {sub(`"version":1,`, `"version":2,`), "unknown version 2"},
		"no version":           {sub(`"version":1,`, ``), "unknown version 0"},
		"no registry":          {sub(`"oci://registry.example/seed"`, `""`), "no registry"},
		"a go-pkgx registry":   {sub(`registry.example/seed"`, `ghcr.io/go-pkgx/packages"`), "go-pkgx is closed"},
		"bad key":              {sub(goodKey, "nope"), "public key"},
		"bad source":           {sub(seedSourceRef, "registry.example/seed:latest"), "is not repo@sha256"},
		"no artifacts":         {sub(goodEntry, ""), "no artifacts"},
		"bad project":          {sub("a.test", "../a"), "../a"},
		"no entry version":     {sub(`"version":"1.0.0"`, `"version":""`), "malformed version"},
		"space in version":     {sub(`"1.0.0"`, `"1 0"`), "malformed version"},
		"slash in version":     {sub(`"1.0.0"`, `"1/0"`), "malformed version"},
		"control in version":   {sub(`"1.0.0"`, `"1\u0000"`), "malformed version"},
		"bad platform":         {sub("linux/x86-64", "linux"), "malformed platform"},
		"short digest":         {sub(goodDigest, "sha256:11"), "malformed digest"},
		"upper digest":         {sub(goodDigest, "sha256:"+strings.Repeat("A", 64)), "malformed digest"},
		"another algorithm":    {sub(goodDigest, "sha512:"+strings.Repeat("1", 128)), "malformed digest"},
		"duplicate artifact":   {sub(goodEntry, goodEntry+","+goodEntry), "duplicate entry for a.test 1.0.0 linux/x86-64"},
		"oversized":            {goodLock + strings.Repeat(" ", MaxSeedLockBytes), "larger than"},
		"oversized and broken": {strings.Repeat("[", MaxSeedLockBytes+1), "larger than"},
	} {
		l, err := ParseSeedLock([]byte(tc.doc))
		if l != nil || !errors.Is(err, ErrSeedLock) || !strings.Contains(err.Error(), tc.says) {
			t.Errorf("%s: %v %v, want a refusal saying %q", name, l, err, tc.says)
		}
	}
	// The same version on two platforms is two entries, not a duplicate.
	two := sub(goodEntry, goodEntry+","+strings.Replace(goodEntry, "x86-64", "aarch64", 1))
	if _, err := ParseSeedLock([]byte(two)); err != nil {
		t.Error(err)
	}
	// The bound is inclusive.
	full := goodLock + strings.Repeat(" ", MaxSeedLockBytes-len(goodLock))
	if _, err := ParseSeedLock([]byte(full)); err != nil {
		t.Error(err)
	}
}

func TestASeedLockFileIsReadOrRefused(t *testing.T) {
	dir := t.TempDir()
	write := func(name, doc string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	l, err := ReadSeedLock(write("good", goodLock))
	if err != nil || l.Key != goodKey || l.Source != seedSourceRef {
		t.Fatalf("%+v %v", l, err)
	}
	bad := write("bad", "{}")
	big := write("big", goodLock+strings.Repeat(" ", MaxSeedLockBytes))
	for path, says := range map[string]string{
		filepath.Join(dir, "absent"): "absent",
		bad:                          strconv.Quote(bad) + ": seed.lock refused: unknown version 0",
		big:                          "larger than",
	} {
		l, err := ReadSeedLock(path)
		if l != nil || !errors.Is(err, ErrSeedLock) || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v %v", path, l, err)
		}
	}
	if _, err := ReadSeedLock(filepath.Join(dir, "absent")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("absent: %v", err)
	}
	// A read that fails: a directory, taken for a file by both looks at it.
	lieAsRegular(t, true, true)
	if _, err := ReadSeedLock(dir); !errors.Is(err, ErrSeedLock) || !strings.Contains(err.Error(), "read "+strconv.Quote(dir)) {
		t.Errorf("a failing read: %v", err)
	}
}

func TestASeedLockTrustsItsKeyAloneUnlessRevoked(t *testing.T) {
	l, err := ParseSeedLock([]byte(goodLock))
	if err != nil {
		t.Fatal(err)
	}
	old := RevokedSigningKeys
	t.Cleanup(func() { RevokedSigningKeys = old })

	RevokedSigningKeys = nil
	ts := l.TrustSet()
	if ts.Threshold != 1 || len(ts.Signers) != 1 || ts.Signers[0].Name != "seed.lock" || ts.Signers[0].Key != goodKey || len(ts.Revoked) != 0 {
		t.Fatalf("%+v", ts)
	}

	RevokedSigningKeys = []RevokedKey{{Name: "test", Key: goodKey, Because: "test"}}
	ts = l.TrustSet()
	if ts.Threshold != 1 || len(ts.Signers) != 0 || len(ts.Revoked) != 1 || ts.Revoked[0].Key != goodKey {
		t.Fatalf("revoked: %+v", ts)
	}
}

func FuzzParseSeedLock(f *testing.F) {
	f.Add([]byte(goodLock))
	f.Add([]byte(`{"artifacts":[{"digest":{}}]}`))
	f.Add([]byte(`{"version":1,"version":1}`))
	f.Add([]byte(`]`))
	// Versions that differ by case are two versions.
	f.Add([]byte(strings.Replace(goodLock, goodEntry, lockEntry("a.test", "1.1.1w", "linux/x86-64")+","+
		lockEntry("a.test", "1.1.1W", "linux/x86-64"), 1)))
	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := ParseSeedLock(b)
		if err != nil {
			if l != nil || !errors.Is(err, ErrSeedLock) {
				t.Fatalf("%v %v", l, err)
			}
			return
		}
		// What was accepted holds only fields of the stated shapes.
		if !seedRegistryRE.MatchString(l.Registry) || !seedRepoRE.MatchString(l.Source) ||
			len(l.Registry) > len("oci://")+maxSeedRepoName || len(l.Artifacts) > MaxSeedLockArtifacts {
			t.Fatalf("accepted %+v", l)
		}
		if raw, err := base64.StdEncoding.DecodeString(l.Key); err != nil || len(raw) != 42 ||
			base64.StdEncoding.EncodeToString(raw) != l.Key {
			t.Fatalf("accepted key %q", l.Key)
		}
		seen := map[string]bool{}
		for _, a := range l.Artifacts {
			goos, arch, _ := strings.Cut(a.Platform, "/")
			// Only the project is case-folded.
			k := strings.ToLower(a.Project) + " " + a.Version + " " + a.Platform
			if ValidateProjectName(a.Project) != nil || ValidateExactVersion(a.Version) != nil ||
				!seedOS[goos] || !seedArch[arch] || !seedDigestRE.MatchString(a.Digest) || seen[k] {
				t.Fatalf("accepted artifact %+v", a)
			}
			seen[k] = true
		}
		// And it reads back as itself.
		out, err := json.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		if len(out) <= MaxSeedLockBytes {
			if back, err := ParseSeedLock(out); err != nil || !reflect.DeepEqual(back, l) {
				t.Fatalf("accepted %q, its marshalling %q reads as %+v: %v", b, out, back, err)
			}
		}
		if CheckDistSource(l.Registry) != nil {
			t.Fatalf("accepted registry %q", l.Registry)
		}
	})
}
