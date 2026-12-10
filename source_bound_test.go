package artifact

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"runtime/debug"
	"strings"
	"testing"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// fakeFetcher serves a canned body for any descriptor, and counts the calls.
type fakeFetcher struct {
	body  io.Reader
	calls int
}

func (f *fakeFetcher) Fetch(context.Context, ocispec.Descriptor) (io.ReadCloser, error) {
	f.calls++
	return io.NopCloser(f.body), nil
}

// zeros is an endless body: reading it all would never finish.
type zeros struct{ n int64 }

func (z *zeros) Read(p []byte) (int, error) {
	clear(p)
	z.n += int64(len(p))
	return len(p), nil
}

func manifestWithLayerSize(t *testing.T, size int64) []byte {
	t.Helper()
	b, err := json.Marshal(ocispec.Manifest{Layers: []ocispec.Descriptor{{MediaType: MediaSourceLayer, Size: size}}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSourceLayerRefusesOversizeAndNegativeDescriptors(t *testing.T) {
	if _, err := sourceLayer("x", manifestWithLayerSize(t, MaxSourceBytes+1)); !errors.Is(err, ErrSourceTooLarge) {
		t.Errorf("oversize: err = %v, want ErrSourceTooLarge", err)
	}
	if _, err := sourceLayer("x", manifestWithLayerSize(t, -1)); !errors.Is(err, ErrSourceBadSize) {
		t.Errorf("negative: err = %v, want ErrSourceBadSize", err)
	}
	if _, err := sourceLayer("x", manifestWithLayerSize(t, MaxSourceBytes)); err != nil {
		t.Errorf("exactly the maximum: err = %v, want nil", err)
	}
}

// The bomb: the descriptor claims a size over the maximum and the body is
// endless. The refusal must come from the descriptor alone, before the blob is
// even requested, and under a memory limit that a buffered body would break.
func TestSourceBombIsRefusedBeforeAnyRead(t *testing.T) {
	old := debug.SetMemoryLimit(256 << 20)
	defer debug.SetMemoryLimit(old)
	_, err := sourceLayer("x", manifestWithLayerSize(t, 1<<40))
	if !errors.Is(err, ErrSourceTooLarge) {
		t.Fatalf("err = %v, want ErrSourceTooLarge", err)
	}
	if err := checkSourceSize("manifest", MaxSourceManifestBytes+1, MaxSourceManifestBytes); !errors.Is(err, ErrSourceTooLarge) {
		t.Errorf("manifest bound: err = %v", err)
	}
}

// A body longer than its descriptor: the read stops one byte past the
// declaration, it does not drain the endless body.
func TestReadBoundedRefusesALongerBody(t *testing.T) {
	old := debug.SetMemoryLimit(256 << 20)
	defer debug.SetMemoryLimit(old)
	z := &zeros{}
	f := &fakeFetcher{body: z}
	_, err := readBounded(context.Background(), f, ocispec.Descriptor{Size: 1024})
	if !errors.Is(err, ErrSourceSizeMismatch) {
		t.Fatalf("err = %v, want ErrSourceSizeMismatch", err)
	}
	if z.n > 1<<20 {
		t.Errorf("drained %d bytes of an endless body", z.n)
	}
}

func TestReadBoundedRefusesAShorterBody(t *testing.T) {
	f := &fakeFetcher{body: bytes.NewReader(make([]byte, 10))}
	_, err := readBounded(context.Background(), f, ocispec.Descriptor{Size: 11})
	if !errors.Is(err, ErrSourceSizeMismatch) {
		t.Errorf("err = %v, want ErrSourceSizeMismatch", err)
	}
}

func TestReadBoundedAcceptsTheExactSize(t *testing.T) {
	want := []byte("exactly this long")
	f := &fakeFetcher{body: bytes.NewReader(want)}
	got, err := readBounded(context.Background(), f, ocispec.Descriptor{Size: int64(len(want))})
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("got %q, %v; want %q, nil", got, err, want)
	}
}

// What PullSource parses came from a mirror: whatever it holds, the parser
// either refuses or returns a layer inside the bounds.
func FuzzSourceLayer(f *testing.F) {
	f.Add([]byte(`{"layers":[{"mediaType":"application/vnd.go-zpkg.source.layer.v1","size":10,"digest":"sha256:00"}]}`))
	f.Add([]byte(`{"layers":[{"size":-1}]}`))
	f.Add([]byte(`{"layers":[{"size":9223372036854775807}]}`))
	f.Add([]byte(`{"layers":[]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := sourceLayer("x", b)
		if err != nil {
			return
		}
		if d.Size < 0 || d.Size > MaxSourceBytes {
			t.Fatalf("accepted a layer of size %d", d.Size)
		}
	})
}

type errFetcher struct{}

func (errFetcher) Fetch(context.Context, ocispec.Descriptor) (io.ReadCloser, error) {
	return nil, errors.New("fetch refused")
}

func TestReadBoundedReportsAFetchFailure(t *testing.T) {
	if _, err := readBounded(context.Background(), errFetcher{}, ocispec.Descriptor{Size: 1}); err == nil {
		t.Error("a failed fetch was reported as success")
	}
}

// The same bounds through PullSource, against the fake registry. Each case
// asserts WHICH refusal came back, so a bound silently dropped (and replaced by
// the digest check further down) is caught.
func TestPullSourceBoundsThroughTheRegistry(t *testing.T) {
	data := []byte("some source bytes")
	dg := SourceDigest(data)
	setup := func(t *testing.T) (*fakeRegistry, *OCIClient) {
		fr := newFakeRegistry(t, false)
		t.Cleanup(fr.close)
		c, err := NewOCIClient(fr.base("go-zpkg/sources"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.PushSource("acme.org/thing", data, ""); err != nil {
			t.Fatal(err)
		}
		return fr, c
	}

	t.Run("an oversize manifest", func(t *testing.T) {
		fr, c := setup(t)
		pad := bytes.Repeat([]byte("a"), MaxSourceManifestBytes)
		for k := range fr.manifests {
			fr.manifests[k] = append([]byte(`{"layers":[],"annotations":{"pad":"`), append(pad, []byte(`"}}`)...)...)
		}
		if _, err := c.PullSource("acme.org/thing", dg); !errors.Is(err, ErrSourceTooLarge) {
			t.Errorf("err = %v, want ErrSourceTooLarge", err)
		}
	})

	t.Run("a layer descriptor over the maximum", func(t *testing.T) {
		fr, c := setup(t)
		// Both the tag key and the digest key it resolves to: the registry
		// serves a manifest by the digest it HEADed.
		body := manifestWithLayerSize(t, MaxSourceBytes+1)
		for k := range fr.manifests {
			delete(fr.manifests, k)
		}
		fr.manifests["go-zpkg/sources/acme.org/thing|"+SourceTag(dg)] = body
		fr.manifests["go-zpkg/sources/acme.org/thing|sha256:"+SourceDigest(body)] = body
		for k := range fr.manifests {
			fr.mtypes[k] = ocispec.MediaTypeImageManifest
		}
		if _, err := c.PullSource("acme.org/thing", dg); !errors.Is(err, ErrSourceTooLarge) {
			t.Errorf("err = %v, want ErrSourceTooLarge", err)
		}
	})

	t.Run("the manifest cannot be fetched", func(t *testing.T) {
		fr, c := setup(t)
		fr.hook = func(r *http.Request) (int, bool) {
			_, verb, _ := splitV2(r.URL.Path)
			return 500, verb == "manifests" && r.Method == "GET"
		}
		_, err := c.PullSource("acme.org/thing", dg)
		var syn *json.SyntaxError
		if err == nil || errors.As(err, &syn) {
			t.Errorf("err = %v, want a fetch failure, not a parse error", err)
		}
	})

	t.Run("the blob cannot be fetched", func(t *testing.T) {
		fr, c := setup(t)
		fr.hook = func(r *http.Request) (int, bool) {
			_, verb, _ := splitV2(r.URL.Path)
			return 500, verb == "blobs" && r.Method == "GET"
		}
		_, err := c.PullSource("acme.org/thing", dg)
		if err == nil || strings.Contains(err.Error(), "hashing to") {
			t.Errorf("err = %v, want a fetch failure, not a digest mismatch", err)
		}
	})
}

// A body that breaks AFTER the declared length is still a broken read, not a
// complete one.
func TestReadBoundedRefusesAReadErrorAfterTheFullLength(t *testing.T) {
	boom := errors.New("connection reset")
	f := &fakeFetcher{body: io.MultiReader(bytes.NewReader([]byte("12345")), &failingReader{boom})}
	_, err := readBounded(context.Background(), f, ocispec.Descriptor{Size: 5})
	if !errors.Is(err, boom) {
		t.Errorf("err = %v, want the read error", err)
	}
}

type failingReader struct{ err error }

func (r *failingReader) Read([]byte) (int, error) { return 0, r.err }
