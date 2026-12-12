package artifact

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// An index this client cannot read (here: over MaxManifestBytes) must never be
// rewritten from an empty one: the push fails, and the registry's index is
// byte-identical afterwards. Without the propagation, fetchOrNewIndex returned
// a fresh index and TagBytes overwrote the existing one (silent data loss).
func TestPushRefusesToOverwriteAnUnreadableIndex(t *testing.T) {
	fr, c := boundedRegistry(t)
	const project = "keep.test"
	repo := c.repoName(project)
	const prefix = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:` +
		`0000000000000000000000000000000000000000000000000000000000000000","size":2,"platform":{"os":"linux","architecture":"amd64"}}],"annotations":{"pad":"`
	big := padded(t, prefix, `"}}`, MaxManifestBytes+1)
	fr.injectManifest(repo, "1.0.0", ocispec.MediaTypeImageIndex, big)

	err := c.Push(project, "1.0.0", "linux", "aarch64", makeGzTarball("x"), ".tar.gz")
	if !errors.Is(err, ErrSourceTooLarge) {
		t.Fatalf("push err = %v, want ErrSourceTooLarge", err)
	}
	fr.mu.Lock()
	got := fr.manifests[repo+"|1.0.0"]
	fr.mu.Unlock()
	if !bytes.Equal(got, big) {
		t.Fatalf("the existing index was modified (%d bytes, was %d)", len(got), len(big))
	}

	desc := ocispec.Descriptor{}
	if _, err := c.IndexLists(project, "1.0.0", desc); !errors.Is(err, ErrSourceTooLarge) {
		t.Errorf("IndexLists err = %v, want ErrSourceTooLarge", err)
	}

	// EnsureIndexed must stop at its own read: exactly one GET of the tag,
	// not a second one from the merge it must never start.
	var gets int
	fr.hook = func(r *http.Request) (int, bool) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/manifests/1.0.0") {
			gets++
		}
		return 0, false
	}
	if _, err := c.EnsureIndexed(project, "1.0.0", desc); !errors.Is(err, ErrSourceTooLarge) {
		t.Errorf("EnsureIndexed err = %v, want ErrSourceTooLarge", err)
	}
	if gets != 1 {
		t.Errorf("EnsureIndexed fetched the index %d times, want 1", gets)
	}
	fr.hook = nil
}

// The post-write verification reads the index too; when that read fails the
// error is returned at once, not folded into a retry that pretends the
// platform is missing.
func TestMergeReturnsVerificationReadErrors(t *testing.T) {
	oversize := func(t *testing.T, fr *fakeRegistry, repo string) {
		t.Helper()
		const prefix = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","annotations":{"pad":"`
		fr.injectManifest(repo, "1.0.0", ocispec.MediaTypeImageIndex,
			padded(t, prefix, `"}}`, MaxManifestBytes+1))
	}
	for _, tc := range []struct {
		name string
		arm  func(t *testing.T, fr *fakeRegistry, repo string)
	}{
		{"first verification", func(t *testing.T, fr *fakeRegistry, repo string) {
			afterTagHook = func() { oversize(t, fr, repo) }
		}},
		{"second verification", func(t *testing.T, fr *fakeRegistry, repo string) {
			indexSettle = func() { oversize(t, fr, repo) }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fr, c := boundedRegistry(t)
			oldB, oldS, oldH := indexRetryBackoff, indexSettle, afterTagHook
			defer func() { indexRetryBackoff, indexSettle, afterTagHook = oldB, oldS, oldH }()
			backoffs := 0
			indexRetryBackoff = func(int) { backoffs++ }
			indexSettle = func() {}
			afterTagHook = nil
			tc.arm(t, fr, c.repoName("verify.test"))

			err := c.Push("verify.test", "1.0.0", "linux", "aarch64", makeGzTarball("x"), ".tar.gz")
			if !errors.Is(err, ErrSourceTooLarge) {
				t.Fatalf("push err = %v, want ErrSourceTooLarge", err)
			}
			if backoffs != 0 {
				t.Errorf("a read error was retried %d time(s)", backoffs)
			}
		})
	}
}

// An index whose body does not decode (a number where the spec wants a string)
// is an index this client cannot read: the push fails and the stored index,
// with its linux/amd64 entry, is untouched.
func TestPushRefusesToOverwriteAnUndecodableIndex(t *testing.T) {
	fr, c := boundedRegistry(t)
	const project = "bad.test"
	repo := c.repoName(project)
	body := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:` +
		`0000000000000000000000000000000000000000000000000000000000000000","size":2,"platform":{"os":"linux","architecture":"amd64"}}],"annotations":{"x":1}}`)
	fr.injectManifest(repo, "1.0.0", ocispec.MediaTypeImageIndex, body)

	if err := c.Push(project, "1.0.0", "linux", "aarch64", makeGzTarball("x"), ".tar.gz"); err == nil {
		t.Fatal("push succeeded over an index it could not decode")
	}
	fr.mu.Lock()
	got := fr.manifests[repo+"|1.0.0"]
	fr.mu.Unlock()
	if !bytes.Equal(got, body) {
		t.Fatalf("the existing index was modified: %s", got)
	}
	if _, err := c.EnsureIndexed(project, "1.0.0", ocispec.Descriptor{}); err == nil {
		t.Error("EnsureIndexed ignored an undecodable index")
	}
	if _, err := c.IndexLists(project, "1.0.0", ocispec.Descriptor{}); err == nil {
		t.Error("IndexLists ignored an undecodable index")
	}
}

// A tag that is not an index yields a NEW index; entries a non-index body
// happens to carry under "manifests" are not adopted.
func TestFetchOrNewIndexIgnoresNonIndexTags(t *testing.T) {
	fr, c := boundedRegistry(t)
	repo := c.repoName("plain.test")
	fr.injectManifest(repo, "1.0.0", ocispec.MediaTypeImageManifest,
		[]byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:`+
			`0000000000000000000000000000000000000000000000000000000000000000","size":2}]}`))
	r, err := c.repository("plain.test")
	if err != nil {
		t.Fatal(err)
	}
	idx, err := c.fetchOrNewIndex(context.Background(), r, "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.Manifests) != 0 {
		t.Fatalf("adopted %d entries from a non-index tag", len(idx.Manifests))
	}
}
