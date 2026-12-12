package artifact

import (
	"bytes"
	"errors"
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
	if _, err := c.EnsureIndexed(project, "1.0.0", desc); !errors.Is(err, ErrSourceTooLarge) {
		t.Errorf("EnsureIndexed err = %v, want ErrSourceTooLarge", err)
	}
}
