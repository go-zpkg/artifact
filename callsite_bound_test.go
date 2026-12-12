package artifact

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime/debug"
	"strings"
	"testing"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	orascontent "oras.land/oras-go/v2/content"
)

// Per-call-site pins for every read of registry or HTTP bytes. fetchVerified
// is tested on its own in fetchbound_test.go, but a call site that passes the
// wrong constant (or none) would go unnoticed: each test below serves ONE
// byte over the bound that site is supposed to enforce and asserts a REFUSAL
// (ErrSourceTooLarge, or the site's documented degradation), with a control one
// byte under it that is accepted. Run under a memory limit so a regression
// dies on the allocation instead of taking the host's memory.

// padded is JSON of exactly n bytes: prefix + a run of x + suffix.
func padded(t *testing.T, prefix, suffix string, n int64) []byte {
	t.Helper()
	fill := n - int64(len(prefix)) - int64(len(suffix))
	if fill < 0 {
		t.Fatalf("padded: %d bytes cannot hold %d", n, len(prefix)+len(suffix))
	}
	b := make([]byte, 0, n)
	b = append(b, prefix...)
	b = append(b, bytes.Repeat([]byte("x"), int(fill))...)
	b = append(b, suffix...)
	return b
}

func boundedRegistry(t *testing.T) (*fakeRegistry, *OCIClient) {
	t.Helper()
	old := debug.SetMemoryLimit(768 << 20)
	t.Cleanup(func() { debug.SetMemoryLimit(old) })
	fr := newFakeRegistry(t, false)
	t.Cleanup(fr.close)
	withDist(t, fr.base("go-zpkg/artifacts"))
	c, err := NewOCIClient(DistBase)
	if err != nil {
		t.Fatal(err)
	}
	return fr, c
}

// tag manifests: oci.go Platforms, resolvePlatform, fetchOrNewIndex,
// platformManifests and copypublished.go copyablePlatforms.
func TestTagManifestReadsAreBounded(t *testing.T) {
	const idxPrefix = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:` +
		`0000000000000000000000000000000000000000000000000000000000000000","size":2,"platform":{"os":"linux","architecture":"amd64"}}],"annotations":{"pad":"`
	const idxSuffix = `"}}`
	over := padded(t, idxPrefix, idxSuffix, MaxManifestBytes+1)
	at := padded(t, idxPrefix, idxSuffix, MaxManifestBytes)

	t.Run("Platforms", func(t *testing.T) {
		fr, c := boundedRegistry(t)
		repo := c.repoName("big.test")
		fr.injectManifest(repo, "1.0.0", ocispec.MediaTypeImageIndex, over)
		if _, err := c.Platforms("big.test", "1.0.0"); !errors.Is(err, ErrSourceTooLarge) {
			t.Fatalf("err = %v, want ErrSourceTooLarge", err)
		}
		fr.injectManifest(repo, "2.0.0", ocispec.MediaTypeImageIndex, at)
		if _, err := c.Platforms("big.test", "2.0.0"); err != nil {
			t.Fatalf("exactly the bound: %v", err)
		}
	})

	t.Run("resolvePlatform", func(t *testing.T) {
		fr, c := boundedRegistry(t)
		repo := c.repoName("big.test")
		fr.injectManifest(repo, "1.0.0", ocispec.MediaTypeImageIndex, over)
		r, err := c.repository("big.test")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.resolvePlatform(context.Background(), r, "big.test", "1.0.0", "linux", "x86-64"); !errors.Is(err, ErrSourceTooLarge) {
			t.Fatalf("err = %v, want ErrSourceTooLarge", err)
		}
	})

	t.Run("fetchOrNewIndex", func(t *testing.T) {
		fr, c := boundedRegistry(t)
		repo := c.repoName("big.test")
		fr.injectManifest(repo, "1.0.0", ocispec.MediaTypeImageIndex, over)
		fr.injectManifest(repo, "2.0.0", ocispec.MediaTypeImageIndex, at)
		r, err := c.repository("big.test")
		if err != nil {
			t.Fatal(err)
		}
		// The refusal is returned, never degraded to a fresh index: a caller
		// that writes the index back would destroy the one it could not read.
		if _, err := c.fetchOrNewIndex(context.Background(), r, "1.0.0"); !errors.Is(err, ErrSourceTooLarge) {
			t.Errorf("oversize index: err = %v, want ErrSourceTooLarge", err)
		}
		if idx, err := c.fetchOrNewIndex(context.Background(), r, "2.0.0"); err != nil || len(idx.Manifests) != 1 {
			t.Errorf("an index at the bound: %d entries, err %v", len(idx.Manifests), err)
		}
		if idx, err := c.fetchOrNewIndex(context.Background(), r, "9.9.9"); err != nil || len(idx.Manifests) != 0 {
			t.Errorf("absent tag: %d entries, err %v, want a fresh index", len(idx.Manifests), err)
		}
	})

	t.Run("platformManifests", func(t *testing.T) {
		fr, c := boundedRegistry(t)
		repo := c.repoName("big.test")
		const pre, suf = `{"artifactType":"application/x-kind","pad":"`, `"}`
		fr.injectManifest(repo, "1.0.0--linux-x86-64", ocispec.MediaTypeImageManifest, padded(t, pre, suf, MaxManifestBytes+1))
		fr.injectManifest(repo, "2.0.0--linux-x86-64", ocispec.MediaTypeImageManifest, padded(t, pre, suf, MaxManifestBytes))
		r, err := c.repository("big.test")
		if err != nil {
			t.Fatal(err)
		}
		// An unreadable body is skipped only when the index already has the
		// platform; otherwise it is listed as a bare descriptor.
		bare := c.platformManifests(context.Background(), r, "1.0.0", nil)
		if len(bare) != 1 {
			t.Fatalf("oversize, platform absent: %+v, want one bare descriptor", bare)
		}
		have := []ocispec.Descriptor{{Digest: bare[0].Digest, Platform: &ocispec.Platform{OS: "linux", Architecture: "amd64"}}}
		if got := c.platformManifests(context.Background(), r, "1.0.0", have); len(got) != 0 {
			t.Errorf("oversize, platform present: %+v, want it skipped", got)
		}
		if got := c.platformManifests(context.Background(), r, "1.0.0", nil); len(got) != 1 || got[0].ArtifactType != "" {
			t.Errorf("oversize, platform absent: %+v, want one bare descriptor", got)
		}
		if got := c.platformManifests(context.Background(), r, "2.0.0", nil); len(got) != 1 || got[0].ArtifactType != "application/x-kind" {
			t.Errorf("at the bound: %+v, want the artifactType read", got)
		}
	})

	t.Run("copyablePlatforms", func(t *testing.T) {
		fr, c := boundedRegistry(t)
		repo := c.repoName("big.test")
		fr.injectManifest(repo, "1.0.0", ocispec.MediaTypeImageIndex, over)
		fr.injectManifest(repo, "2.0.0", ocispec.MediaTypeImageIndex, at)
		r, err := c.repository("big.test")
		if err != nil {
			t.Fatal(err)
		}
		if got := c.copyablePlatforms(context.Background(), r, "1.0.0"); got != nil {
			t.Errorf("an oversize index was parsed: %d entries", len(got))
		}
		if got := c.copyablePlatforms(context.Background(), r, "2.0.0"); len(got) != 1 {
			t.Errorf("an index at the bound was refused: %d entries", len(got))
		}
	})
}

// referrerFixture publishes a one-layer artifact and returns what a referrer
// needs to attach to it.
type referrerFixture struct {
	fr      *fakeRegistry
	c       *OCIClient
	project string
	subject ocispec.Descriptor
}

func newReferrerFixture(t *testing.T) *referrerFixture {
	t.Helper()
	fr, c := boundedRegistry(t)
	const project = "ref.test"
	if err := c.Push(project, "1.0.0", "linux", "x86-64", makeGzTarball("x"), ExtTarGz); err != nil {
		t.Fatal(err)
	}
	r, err := c.repository(project)
	if err != nil {
		t.Fatal(err)
	}
	subject, _, err := c.resolvePlatform(context.Background(), r, project, "1.0.0", "linux", "x86-64")
	if err != nil {
		t.Fatal(err)
	}
	return &referrerFixture{fr: fr, c: c, project: project, subject: subject}
}

// attach stores a referrer whose single layer is the given bytes.
func (f *referrerFixture) attach(t *testing.T, artifactType string, layer []byte, ann map[string]string) {
	t.Helper()
	ld := descOf(layer)
	ld.MediaType = "application/json"
	f.fr.blobs[f.c.repoName(f.project)+"|"+ld.Digest.String()] = layer
	man := ocispec.Manifest{
		MediaType:    ocispec.MediaTypeImageManifest,
		ArtifactType: artifactType,
		Config:       ocispec.DescriptorEmptyJSON,
		Layers:       []ocispec.Descriptor{ld},
		Subject:      &f.subject,
		Annotations:  ann,
	}
	man.SchemaVersion = 2
	b, err := json.Marshal(man)
	if err != nil {
		t.Fatal(err)
	}
	f.attachManifest(t, b)
}

// attachManifest stores a raw referrer manifest body (which must carry the
// subject) under its digest.
func (f *referrerFixture) attachManifest(t *testing.T, body []byte) {
	t.Helper()
	f.fr.injectManifest(f.c.repoName(f.project), sha256hex(body), ocispec.MediaTypeImageManifest, body)
}

func (f *referrerFixture) referrers(t *testing.T) []ocispec.Descriptor {
	t.Helper()
	refs, err := f.c.Referrers(f.project, f.subject)
	if err != nil {
		t.Fatal(err)
	}
	return refs
}

const (
	provPrefix = `{"predicate":{"runDetails":{"builder":{"id":"the-builder"}}},"pad":"`
	provSuffix = `"}`
)

var sigAnn = map[string]string{CosignSignatureAnnotation: "BASE64SIG"}

// The layer of a referrer, per kind: signature and provenance 2 MiB, anything
// else 64 MiB. Reached through FetchAttestations (attest.go) and, for the two
// small kinds, through signatureAttestations and builderFrom (oci.go).
func TestReferrerPayloadReadsAreBounded(t *testing.T) {
	sigOver := padded(t, `{"critical":"`, `"}`, MaxSignaturePayloadBytes+1)
	sigAt := padded(t, `{"critical":"`, `"}`, MaxSignaturePayloadBytes)

	t.Run("FetchAttestations/signature", func(t *testing.T) {
		f := newReferrerFixture(t)
		f.attach(t, ArtifactTypeSignature, sigOver, sigAnn)
		if _, _, err := f.c.FetchAttestations(f.project, "1.0.0", "linux", "x86-64"); !errors.Is(err, ErrSourceTooLarge) {
			t.Fatalf("err = %v, want ErrSourceTooLarge", err)
		}
	})
	t.Run("FetchAttestations/provenance", func(t *testing.T) {
		f := newReferrerFixture(t)
		f.attach(t, ArtifactTypeProvenance, sigOver, nil)
		if _, _, err := f.c.FetchAttestations(f.project, "1.0.0", "linux", "x86-64"); !errors.Is(err, ErrSourceTooLarge) {
			t.Fatalf("err = %v, want ErrSourceTooLarge", err)
		}
	})
	t.Run("FetchAttestations/signature at the bound", func(t *testing.T) {
		f := newReferrerFixture(t)
		f.attach(t, ArtifactTypeSignature, sigAt, sigAnn)
		if refs, _, err := f.c.FetchAttestations(f.project, "1.0.0", "linux", "x86-64"); err != nil || len(refs) != 1 {
			t.Fatalf("refs = %d, err = %v", len(refs), err)
		}
	})
	t.Run("FetchAttestations/sbom keeps its 64 MiB", func(t *testing.T) {
		f := newReferrerFixture(t)
		// Over the signature bound, under the SBOM one: accepted.
		f.attach(t, "application/vnd.cyclonedx+json", sigOver, nil)
		if refs, _, err := f.c.FetchAttestations(f.project, "1.0.0", "linux", "x86-64"); err != nil || len(refs) != 1 {
			t.Fatalf("refs = %d, err = %v", len(refs), err)
		}
	})
	t.Run("FetchAttestations/sbom over 64 MiB", func(t *testing.T) {
		f := newReferrerFixture(t)
		f.attach(t, "application/vnd.cyclonedx+json", padded(t, `{"sbom":"`, `"}`, MaxAttestationPayloadBytes+1), nil)
		if _, _, err := f.c.FetchAttestations(f.project, "1.0.0", "linux", "x86-64"); !errors.Is(err, ErrSourceTooLarge) {
			t.Fatalf("err = %v, want ErrSourceTooLarge", err)
		}
	})
	t.Run("FetchAttestations/referrer manifest", func(t *testing.T) {
		f := newReferrerFixture(t)
		ld := descOf([]byte(`{}`))
		f.fr.blobs[f.c.repoName(f.project)+"|"+ld.Digest.String()] = []byte(`{}`)
		pre := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"artifactType":"application/vnd.cyclonedx+json","config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":%q,"size":2},"layers":[{"mediaType":"application/json","digest":%q,"size":2}],"subject":{"mediaType":%q,"digest":%q,"size":%d},"annotations":{"pad":"`,
			ocispec.MediaTypeImageManifest, ocispec.DescriptorEmptyJSON.Digest, ld.Digest, f.subject.MediaType, f.subject.Digest, f.subject.Size)
		f.attachManifest(t, padded(t, pre, `"}}`, MaxManifestBytes+1))
		if _, _, err := f.c.FetchAttestations(f.project, "1.0.0", "linux", "x86-64"); !errors.Is(err, ErrSourceTooLarge) {
			t.Fatalf("err = %v, want ErrSourceTooLarge", err)
		}
	})

	t.Run("signatureAttestations/payload", func(t *testing.T) {
		f := newReferrerFixture(t)
		f.attach(t, ArtifactTypeSignature, sigOver, sigAnn)
		r, _ := f.c.repository(f.project)
		if _, _, err := f.c.signatureAttestations(context.Background(), r, f.project, f.referrers(t)); !errors.Is(err, ErrSourceTooLarge) {
			t.Fatalf("err = %v, want ErrSourceTooLarge", err)
		}
	})
	t.Run("signatureAttestations/payload at the bound", func(t *testing.T) {
		f := newReferrerFixture(t)
		f.attach(t, ArtifactTypeSignature, sigAt, sigAnn)
		r, _ := f.c.repository(f.project)
		if atts, _, err := f.c.signatureAttestations(context.Background(), r, f.project, f.referrers(t)); err != nil || len(atts) != 1 {
			t.Fatalf("atts = %d, err = %v", len(atts), err)
		}
	})
	t.Run("signatureAttestations/referrer manifest", func(t *testing.T) {
		f := newReferrerFixture(t)
		pre := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"artifactType":%q,"subject":{"mediaType":%q,"digest":%q,"size":%d},"annotations":{"pad":"`,
			ocispec.MediaTypeImageManifest, ArtifactTypeSignature, f.subject.MediaType, f.subject.Digest, f.subject.Size)
		f.attachManifest(t, padded(t, pre, `"}}`, MaxManifestBytes+1))
		r, _ := f.c.repository(f.project)
		if _, _, err := f.c.signatureAttestations(context.Background(), r, f.project, f.referrers(t)); !errors.Is(err, ErrSourceTooLarge) {
			t.Fatalf("err = %v, want ErrSourceTooLarge", err)
		}
	})

	// builderFrom degrades to "" on any failure, so the site is pinned by a
	// document that would otherwise answer.
	t.Run("builderFrom/payload", func(t *testing.T) {
		f := newReferrerFixture(t)
		f.attach(t, ArtifactTypeProvenance, padded(t, provPrefix, provSuffix, MaxSignaturePayloadBytes+1), nil)
		r, _ := f.c.repository(f.project)
		if got := f.c.builderFrom(context.Background(), r, f.referrers(t)); got != "" {
			t.Errorf("builder = %q from a payload over the bound, want none", got)
		}
	})
	t.Run("builderFrom/payload at the bound", func(t *testing.T) {
		f := newReferrerFixture(t)
		f.attach(t, ArtifactTypeProvenance, padded(t, provPrefix, provSuffix, MaxSignaturePayloadBytes), nil)
		r, _ := f.c.repository(f.project)
		if got := f.c.builderFrom(context.Background(), r, f.referrers(t)); got != "the-builder" {
			t.Errorf("builder = %q at the bound, want the-builder", got)
		}
	})
	t.Run("builderFrom/referrer manifest", func(t *testing.T) {
		f := newReferrerFixture(t)
		layer := padded(t, provPrefix, provSuffix, 128)
		ld := descOf(layer)
		f.fr.blobs[f.c.repoName(f.project)+"|"+ld.Digest.String()] = layer
		pre := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"artifactType":%q,"layers":[{"mediaType":"application/json","digest":%q,"size":%d}],"subject":{"mediaType":%q,"digest":%q,"size":%d},"annotations":{"pad":"`,
			ocispec.MediaTypeImageManifest, ArtifactTypeProvenance, ld.Digest, ld.Size, f.subject.MediaType, f.subject.Digest, f.subject.Size)
		f.attachManifest(t, padded(t, pre, `"}}`, MaxManifestBytes+1))
		r, _ := f.c.repository(f.project)
		if got := f.c.builderFrom(context.Background(), r, f.referrers(t)); got != "" {
			t.Errorf("builder = %q from a manifest over the bound, want none", got)
		}
		// Control: the same manifest within the bound answers.
		f.attachManifest(t, padded(t, pre+"y", `"}}`, 1024))
		if got := f.c.builderFrom(context.Background(), r, f.referrers(t)); got != "the-builder" {
			t.Errorf("control: builder = %q, want the-builder", got)
		}
	})
}

// resolvePlatform's second read: the per-platform manifest an index names.
func TestPlatformManifestReadIsBounded(t *testing.T) {
	fr, c := boundedRegistry(t)
	repo := c.repoName("pick.test")
	pre := `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","annotations":{"pad":"`
	for _, tc := range []struct {
		ver  string
		size int64
		ok   bool
	}{{"1.0.0", MaxManifestBytes + 1, false}, {"2.0.0", MaxManifestBytes, true}} {
		body := padded(t, pre, `"}}`, tc.size)
		dg := sha256hex(body)
		fr.injectManifest(repo, dg, ocispec.MediaTypeImageManifest, body)
		idx := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[{"mediaType":%q,"digest":%q,"size":%d,"platform":{"os":"linux","architecture":"amd64"}}]}`,
			ocispec.MediaTypeImageIndex, ocispec.MediaTypeImageManifest, dg, len(body))
		fr.injectManifest(repo, tc.ver, ocispec.MediaTypeImageIndex, []byte(idx))
		r, err := c.repository("pick.test")
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = c.resolvePlatform(context.Background(), r, "pick.test", tc.ver, "linux", "x86-64")
		if tc.ok && err != nil {
			t.Errorf("%s: at the bound: %v", tc.ver, err)
		}
		if !tc.ok && !errors.Is(err, ErrSourceTooLarge) {
			t.Errorf("%s: err = %v, want ErrSourceTooLarge", tc.ver, err)
		}
	}
}

// The plain-HTTP dist path: httpGetOnce (versions.txt, recipes) is bounded to
// a manifest's 4 MiB, downloadArtifactFrom to MaxHTTPArtifactBytes.
func TestHTTPReadsAreBounded(t *testing.T) {
	old := debug.SetMemoryLimit(768 << 20)
	defer debug.SetMemoryLimit(old)

	t.Run("httpGetOnce", func(t *testing.T) {
		// Chunked, no Content-Length: only the body read can refuse.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := int64(MaxManifestBytes + 1)
			if strings.HasSuffix(r.URL.Path, "/ok") {
				n = MaxManifestBytes
			}
			w.(http.Flusher).Flush()
			w.Write(bytes.Repeat([]byte("x"), int(n)))
		}))
		defer srv.Close()
		if _, err := httpGet(srv.URL + "/big"); !errors.Is(err, ErrSourceTooLarge) {
			t.Fatalf("err = %v, want ErrSourceTooLarge", err)
		}
		if b, err := httpGet(srv.URL + "/ok"); err != nil || len(b) != MaxManifestBytes {
			t.Fatalf("at the bound: %d bytes, %v", len(b), err)
		}
	})

	t.Run("downloadArtifactFrom", func(t *testing.T) {
		t.Setenv("ZPKG_VERIFY", "0")
		// A declared 2 GiB+1 is refused before a byte is read.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", fmt.Sprint(int64(MaxHTTPArtifactBytes)+1))
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
		}))
		defer srv.Close()
		if _, _, err := downloadArtifactFrom(srv.URL, "p", "1.0.0", "linux", "x86-64"); err == nil || !errors.Is(err, ErrSourceTooLarge) {
			t.Fatalf("err = %v, want ErrSourceTooLarge", err)
		}
	})
}

// readHTTPBody itself: the declared length refuses first, an undeclared or
// understated body costs max+1 bytes.
func TestReadHTTPBody(t *testing.T) {
	mk := func(cl int64, body []byte) *http.Response {
		return &http.Response{ContentLength: cl, Body: nopCloser{bytes.NewReader(body)}}
	}
	if _, err := readHTTPBody(mk(11, nil), 10); !errors.Is(err, ErrSourceTooLarge) {
		t.Errorf("declared: %v", err)
	}
	if _, err := readHTTPBody(mk(-1, make([]byte, 11)), 10); !errors.Is(err, ErrSourceTooLarge) {
		t.Errorf("undeclared: %v", err)
	}
	if _, err := readHTTPBody(mk(1, make([]byte, 11)), 10); !errors.Is(err, ErrSourceTooLarge) {
		t.Errorf("understated: %v", err)
	}
	if b, err := readHTTPBody(mk(10, make([]byte, 10)), 10); err != nil || len(b) != 10 {
		t.Errorf("at the bound: %d, %v", len(b), err)
	}
}

type nopCloser struct{ *bytes.Reader }

func (nopCloser) Close() error { return nil }

// Signatures and provenance get the small bound; only the rest keep 64 MiB.
func TestPayloadCap(t *testing.T) {
	for at, want := range map[string]int64{
		ArtifactTypeSignature:            MaxSignaturePayloadBytes,
		ArtifactTypeProvenance:           MaxSignaturePayloadBytes,
		"application/vnd.cyclonedx+json": MaxAttestationPayloadBytes,
		"":                               MaxAttestationPayloadBytes,
	} {
		if got := payloadCap(at); got != want {
			t.Errorf("payloadCap(%q) = %d, want %d", at, got, want)
		}
	}
}

// BenchmarkTagManifestRead compares one tag-manifest read: oras' ReadAll (what
// the five sites did) against readTagManifest.
func BenchmarkTagManifestRead(b *testing.B) {
	body := bytes.Repeat([]byte("a"), 2048)
	d := descOf(body)
	b.Run("ReadAll", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := orascontent.ReadAll(bytes.NewReader(body), d); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("readTagManifest", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			rc := nopCloser{bytes.NewReader(body)}
			if _, err := readTagManifest(context.Background(), rc, d); err != nil {
				b.Fatal(err)
			}
		}
	})
}
