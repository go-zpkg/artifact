package artifact

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// An index entry whose digest differs from the one its tag now names is stale:
// when the tag's body is unreadable it is replaced by the bare descriptor that
// points at the tag's manifest, never kept pointing at the old one.
func TestStaleIndexEntryIsReplacedWhenItsTagManifestIsUnreadable(t *testing.T) {
	const zeros = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	fr, c := boundedRegistry(t)
	const project = "stale.test"
	repo := c.repoName(project)
	body := []byte("{bad")
	idx := ocispec.Index{
		MediaType: ocispec.MediaTypeImageIndex,
		Manifests: []ocispec.Descriptor{{
			MediaType:    ocispec.MediaTypeImageManifest,
			Digest:       zeros,
			Size:         2,
			ArtifactType: "application/vnd.example.tool",
			Platform:     &ocispec.Platform{OS: "linux", Architecture: "amd64"},
		}},
	}
	idx.SchemaVersion = 2
	ib, err := json.Marshal(idx)
	if err != nil {
		t.Fatal(err)
	}
	fr.injectManifest(repo, "1.0.0", ocispec.MediaTypeImageIndex, ib)
	fr.injectManifest(repo, "1.0.0--linux-x86-64", ocispec.MediaTypeImageManifest, body)
	if err := c.Push(project, "1.0.0", "linux", "aarch64", makeGzTarball("x"), ".tar.gz"); err != nil {
		t.Fatal(err)
	}
	fr.mu.Lock()
	got := fr.manifests[repo+"|1.0.0"]
	fr.mu.Unlock()
	var out ocispec.Index
	if err := json.Unmarshal(got, &out); err != nil {
		t.Fatal(err)
	}
	want := digest.Digest(fmt.Sprintf("sha256:%x", sha256.Sum256(body)))
	var n int
	for _, m := range out.Manifests {
		if m.Platform != nil && m.Platform.Architecture == "amd64" {
			n++
			if m.Digest != want {
				t.Errorf("amd64 entry digest %s, want the tag's %s", m.Digest, want)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d amd64 entries, want 1", n)
	}
}

func TestSamePlatform(t *testing.T) {
	a := &ocispec.Platform{OS: "linux", Architecture: "amd64"}
	for _, tc := range []struct {
		b    *ocispec.Platform
		want bool
	}{
		{&ocispec.Platform{OS: "linux", Architecture: "amd64"}, true},
		{&ocispec.Platform{OS: "linux", Architecture: "arm64"}, false},
		{&ocispec.Platform{OS: "darwin", Architecture: "amd64"}, false},
		{nil, false},
	} {
		if got := samePlatform(a, tc.b); got != tc.want {
			t.Errorf("samePlatform(%v, %v) = %v", a, tc.b, got)
		}
	}
	if samePlatform(nil, a) {
		t.Error("nil is no platform")
	}
}

// When the index has NO entry for a platform whose tag manifest cannot be read,
// the platform must still appear (bare, digest from the tag) in the pushed
// index: a transient read failure must not drop it.
func TestPlatformWithoutIndexEntryIsKeptWhenItsManifestIsUnreadable(t *testing.T) {
	for _, tc := range []struct {
		name string
		body func(t *testing.T) []byte
	}{
		{"oversize", func(t *testing.T) []byte {
			return padded(t, `{"schemaVersion":2,"annotations":{"pad":"`, `"}}`, MaxManifestBytes+1)
		}},
		{"not json", func(*testing.T) []byte { return []byte("{bad") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fr, c := boundedRegistry(t)
			const project = "keepbare.test"
			repo := c.repoName(project)
			fr.injectManifest(repo, "1.0.0--linux-x86-64", ocispec.MediaTypeImageManifest, tc.body(t))

			if err := c.Push(project, "1.0.0", "linux", "aarch64", makeGzTarball("x"), ".tar.gz"); err != nil {
				t.Fatal(err)
			}
			fr.mu.Lock()
			got := fr.manifests[repo+"|1.0.0"]
			fr.mu.Unlock()
			var out ocispec.Index
			if err := json.Unmarshal(got, &out); err != nil {
				t.Fatal(err)
			}
			var amd64 bool
			for _, m := range out.Manifests {
				if m.Platform != nil && m.Platform.Architecture == "amd64" {
					amd64 = true
				}
			}
			if !amd64 {
				t.Errorf("amd64 platform dropped from the pushed index: %+v", out.Manifests)
			}
		})
	}
}

// When a per-platform tag's manifest cannot be read (over the cap here, or not
// JSON), the index's own complete entry for that platform must survive a push
// of another platform: artifactType and annotations are not replaced by a bare
// descriptor.
func TestPlatformEntryKeepsItsFieldsWhenItsManifestIsUnreadable(t *testing.T) {
	const zeros = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	for _, tc := range []struct {
		name string
		body func(t *testing.T) []byte
	}{
		{"oversize", func(t *testing.T) []byte {
			return padded(t, `{"schemaVersion":2,"annotations":{"pad":"`, `"}}`, MaxManifestBytes+1)
		}},
		{"not json", func(*testing.T) []byte { return []byte("{bad") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fr, c := boundedRegistry(t)
			const project = "keepfields.test"
			repo := c.repoName(project)
			body := tc.body(t)
			idx := ocispec.Index{
				MediaType: ocispec.MediaTypeImageIndex,
				Manifests: []ocispec.Descriptor{{
					MediaType:    ocispec.MediaTypeImageManifest,
					Digest:       digest.Digest(fmt.Sprintf("sha256:%x", sha256.Sum256(body))),
					Size:         2,
					ArtifactType: "application/vnd.example.tool",
					Annotations:  map[string]string{"k": "v"},
					Platform:     &ocispec.Platform{OS: "linux", Architecture: "amd64"},
				}},
			}
			idx.SchemaVersion = 2
			ib, err := json.Marshal(idx)
			if err != nil {
				t.Fatal(err)
			}
			fr.injectManifest(repo, "1.0.0", ocispec.MediaTypeImageIndex, ib)
			fr.injectManifest(repo, "1.0.0--linux-x86-64", ocispec.MediaTypeImageManifest, body)

			if err := c.Push(project, "1.0.0", "linux", "aarch64", makeGzTarball("x"), ".tar.gz"); err != nil {
				t.Fatal(err)
			}
			fr.mu.Lock()
			got := fr.manifests[repo+"|1.0.0"]
			fr.mu.Unlock()
			var out ocispec.Index
			if err := json.Unmarshal(got, &out); err != nil {
				t.Fatal(err)
			}
			var found bool
			for _, m := range out.Manifests {
				if m.Platform != nil && m.Platform.Architecture == "amd64" {
					found = true
					if m.ArtifactType != "application/vnd.example.tool" || m.Annotations["k"] != "v" {
						t.Errorf("amd64 entry lost its fields: %+v", m)
					}
				}
			}
			if !found {
				t.Error("amd64 entry is gone")
			}
		})
	}
}
