package artifact

import (
	"bytes"
	"context"
	"errors"
	"runtime/debug"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	orascontent "oras.land/oras-go/v2/content"
)

func descOf(body []byte) ocispec.Descriptor {
	return ocispec.Descriptor{Digest: digest.FromBytes(body), Size: int64(len(body))}
}

// The bomb, once per kind of read: a registry that declares more than the kind's
// bound is refused before the blob is requested and before anything near the
// declaration is allocated. Run under GOMEMLIMIT: the limit is set here too, so
// a regression dies on the allocation instead of taking the host's memory.
func TestFetchVerifiedBombIsRefusedPerKind(t *testing.T) {
	old := debug.SetMemoryLimit(256 << 20)
	defer debug.SetMemoryLimit(old)
	for _, tc := range []struct {
		kind string
		max  int64
	}{
		{"manifest, index or referrer manifest", MaxManifestBytes},
		{"attestation payload", MaxAttestationPayloadBytes},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			z := &zeros{}
			f := &fakeFetcher{body: z}
			d := ocispec.Descriptor{Digest: digest.FromString("x"), Size: 1 << 40}
			var err error
			got := allocated(func() { _, err = fetchVerified(context.Background(), f, d, tc.max) })
			if !errors.Is(err, ErrSourceTooLarge) {
				t.Fatalf("declared 1 TiB: err = %v, want ErrSourceTooLarge", err)
			}
			if f.calls != 0 || z.n != 0 {
				t.Errorf("fetched (%d calls, %d bytes) before refusing", f.calls, z.n)
			}
			if got > 1<<20 {
				t.Errorf("allocated %d bytes to refuse a descriptor", got)
			}
			// One byte over the bound is refused, the bound itself is not.
			d.Size = tc.max + 1
			if _, err := fetchVerified(context.Background(), &fakeFetcher{body: &zeros{}}, d, tc.max); !errors.Is(err, ErrSourceTooLarge) {
				t.Errorf("max+1: err = %v, want ErrSourceTooLarge", err)
			}
			d.Size = -1
			if _, err := fetchVerified(context.Background(), &fakeFetcher{body: &zeros{}}, d, tc.max); !errors.Is(err, ErrSourceBadSize) {
				t.Errorf("negative: err = %v, want ErrSourceBadSize", err)
			}
		})
	}
}

// A served body longer than declared is refused at one byte past the
// declaration; an endless body is not drained.
func TestFetchVerifiedServedBodyLongerThanDeclared(t *testing.T) {
	z := &zeros{}
	d := ocispec.Descriptor{Digest: digest.FromString("x"), Size: 1 << 20}
	_, err := fetchVerified(context.Background(), &fakeFetcher{body: z}, d, MaxManifestBytes)
	if !errors.Is(err, ErrSourceSizeMismatch) {
		t.Fatalf("err = %v, want ErrSourceSizeMismatch", err)
	}
	if z.n > d.Size+1 {
		t.Errorf("read %d bytes of an endless body, want at most %d", z.n, d.Size+1)
	}
}

func TestFetchVerifiedChecksTheDigest(t *testing.T) {
	body := []byte(`{"schemaVersion":2}`)
	d := descOf(body)
	got, err := fetchVerified(context.Background(), &fakeFetcher{body: bytes.NewReader(body)}, d, MaxManifestBytes)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("honest read: %q, %v", got, err)
	}
	// Same length, wrong bytes: FetchAll refused this, so must we.
	bad := bytes.Repeat([]byte("x"), len(body))
	if _, err := fetchVerified(context.Background(), &fakeFetcher{body: bytes.NewReader(bad)}, d, MaxManifestBytes); err == nil {
		t.Error("wrong bytes of the right length were accepted")
	}
	// A descriptor with no usable digest is refused before the fetch.
	for _, dg := range []digest.Digest{"", "sha256:zz", "nope"} {
		f := &fakeFetcher{body: bytes.NewReader(body)}
		var err error
		func() {
			// An unvalidated digest makes Algorithm().FromBytes panic: a hostile
			// registry must get an error, never a crash.
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("digest %q: panicked: %v", dg, r)
				}
			}()
			_, err = fetchVerified(context.Background(), f, ocispec.Descriptor{Digest: dg, Size: int64(len(body))}, MaxManifestBytes)
		}()
		if err == nil || f.calls != 0 {
			t.Errorf("digest %q: err = %v, calls = %d, want a refusal before the fetch", dg, err, f.calls)
		}
	}
}

func FuzzFetchVerified(f *testing.F) {
	ok := []byte(`{"schemaVersion":2}`)
	f.Add(ok, int64(len(ok)), string(digest.FromBytes(ok)))
	f.Add(ok, int64(len(ok)+1), string(digest.FromBytes(ok)))
	f.Add(ok, int64(-1), "sha256:00")
	f.Add([]byte{}, int64(0), "")
	f.Fuzz(func(t *testing.T, body []byte, size int64, dg string) {
		d := ocispec.Descriptor{Digest: digest.Digest(dg), Size: size}
		got, err := fetchVerified(context.Background(), &fakeFetcher{body: bytes.NewReader(body)}, d, 1<<16)
		if err == nil && (int64(len(got)) != size || digest.Digest(dg).Validate() != nil || d.Digest.Algorithm().FromBytes(got) != d.Digest) {
			t.Fatalf("accepted %d bytes for size %d digest %q", len(got), size, dg)
		}
	})
}

// BenchmarkManifestFetch compares one manifest read: FetchAll is what v0.108.1
// did at every site, fetchVerified is this change.
func BenchmarkManifestFetch(b *testing.B) {
	body := bytes.Repeat([]byte("a"), 2048)
	d := descOf(body)
	b.Run("FetchAll", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := orascontent.FetchAll(context.Background(), &fakeFetcher{body: bytes.NewReader(body)}, d); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("fetchVerified", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := fetchVerified(context.Background(), &fakeFetcher{body: bytes.NewReader(body)}, d, MaxManifestBytes); err != nil {
				b.Fatal(err)
			}
		}
	})
}
