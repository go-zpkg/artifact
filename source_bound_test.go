package artifact

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"runtime/debug"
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
