package artifact

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"runtime"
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
	if _, err := sourceLayer("x", manifestWithLayerSize(t, MaxSourceBytes+1), MaxSourceBytes); !errors.Is(err, ErrSourceTooLarge) {
		t.Errorf("oversize: err = %v, want ErrSourceTooLarge", err)
	}
	if _, err := sourceLayer("x", manifestWithLayerSize(t, -1), MaxSourceBytes); !errors.Is(err, ErrSourceBadSize) {
		t.Errorf("negative: err = %v, want ErrSourceBadSize", err)
	}
	if _, err := sourceLayer("x", manifestWithLayerSize(t, MaxSourceBytes), MaxSourceBytes); err != nil {
		t.Errorf("exactly the maximum: err = %v, want nil", err)
	}
	// A lowered maximum applies.
	if _, err := sourceLayer("x", manifestWithLayerSize(t, 100), 99); !errors.Is(err, ErrSourceTooLarge) {
		t.Errorf("custom max: err = %v, want ErrSourceTooLarge", err)
	}
}

// allocated returns the bytes the process allocated while fn ran.
func allocated(fn func()) uint64 {
	var a, b runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&a)
	fn()
	runtime.ReadMemStats(&b)
	return b.TotalAlloc - a.TotalAlloc
}

// The bomb: the descriptor claims 1 GiB against a 1 MiB maximum and the body is endless. The refusal
// must come from the descriptor alone: the blob is never requested and nothing
// near the claim is allocated. A readBounded that allocated the declared size,
// or fetched first, fails here (in the ulimit lane it dies on the allocation).
func TestSourceBombDescriptorIsRefusedBeforeFetchOrAllocation(t *testing.T) {
	z := &zeros{}
	f := &fakeFetcher{body: z}
	var err error
	got := allocated(func() {
		_, err = readBounded(context.Background(), f, ocispec.Descriptor{Size: 1 << 30}, 1<<20)
	})
	if !errors.Is(err, ErrSourceTooLarge) {
		t.Fatalf("err = %v, want ErrSourceTooLarge", err)
	}
	if f.calls != 0 || z.n != 0 {
		t.Errorf("fetched (%d calls, %d bytes read) before refusing the descriptor", f.calls, z.n)
	}
	if got > 1<<20 {
		t.Errorf("allocated %d bytes to refuse a descriptor", got)
	}
	if _, err := sourceLayer("x", manifestWithLayerSize(t, 1<<40), MaxSourceBytes); !errors.Is(err, ErrSourceTooLarge) {
		t.Errorf("sourceLayer: err = %v", err)
	}
	if err := checkSourceSize("manifest", MaxSourceManifestBytes+1, MaxSourceManifestBytes); !errors.Is(err, ErrSourceTooLarge) {
		t.Errorf("manifest bound: err = %v", err)
	}
}

// A body longer than its descriptor: the read stops one byte past the
// declaration (the endless body is not drained) and the allocation is the
// declared size, not a growing buffer.
func TestSourceBombLongerBodyIsRefusedWithBoundedAllocation(t *testing.T) {
	const size = 8 << 20
	z := &zeros{}
	f := &fakeFetcher{body: z}
	var err error
	got := allocated(func() {
		_, err = readBounded(context.Background(), f, ocispec.Descriptor{Size: size}, MaxSourceBytes)
	})
	if !errors.Is(err, ErrSourceSizeMismatch) {
		t.Fatalf("err = %v, want ErrSourceSizeMismatch", err)
	}
	if z.n > size+1 {
		t.Errorf("read %d bytes of an endless body, want at most %d", z.n, size+1)
	}
	if got > size+(1<<20) {
		t.Errorf("allocated %d bytes for a %d byte descriptor (growing buffer?)", got, size)
	}
}

// A descriptor that lies upward: it declares the maximum (1 GiB) and the body
// is empty, or one byte, or short. Allocation must follow the bytes received,
// not the declaration: at most the first chunk, never the declared size. The
// ulimit/GOMEMLIMIT lane selects this test by its SourceBomb prefix.
func TestSourceBombDeclaredLargeShortBodyAllocatesWhatArrives(t *testing.T) {
	for name, body := range map[string][]byte{"empty": nil, "one byte": {1}, "1 MiB": make([]byte, 1<<20)} {
		f := &fakeFetcher{body: bytes.NewReader(body)}
		var err error
		got := allocated(func() {
			_, err = readBounded(context.Background(), f, ocispec.Descriptor{Size: MaxSourceBytes}, MaxSourceBytes)
		})
		if !errors.Is(err, ErrSourceSizeMismatch) {
			t.Fatalf("%s: err = %v, want ErrSourceSizeMismatch", name, err)
		}
		if limit := uint64(sourceFirstChunk + 1<<20); got > limit {
			t.Errorf("%s: allocated %d bytes for a %d byte descriptor over a %d byte body, want <= %d", name, got, int64(MaxSourceBytes), len(body), limit)
		}
	}
}

// A body larger than the first chunk is read whole through the growth path.
func TestReadBoundedGrowsPastTheFirstChunk(t *testing.T) {
	want := make([]byte, sourceFirstChunk+sourceFirstChunk/2+3)
	for i := range want {
		want[i] = byte(i * 7)
	}
	f := &fakeFetcher{body: bytes.NewReader(want)}
	got, err := readBounded(context.Background(), f, ocispec.Descriptor{Size: int64(len(want))}, MaxSourceBytes)
	if err != nil || !bytes.Equal(got, want) || cap(got) != len(want) {
		t.Fatalf("err = %v, equal = %v, len %d cap %d, want %d", err, bytes.Equal(got, want), len(got), cap(got), len(want))
	}
	// One byte short of the declaration, past the first chunk, is refused.
	f = &fakeFetcher{body: bytes.NewReader(want[:len(want)-1])}
	if _, err := readBounded(context.Background(), f, ocispec.Descriptor{Size: int64(len(want))}, MaxSourceBytes); !errors.Is(err, ErrSourceSizeMismatch) {
		t.Errorf("short past the first chunk: err = %v", err)
	}
}

// The cost of an honest layer above two chunks is the declared size plus one
// chunk (the first buffer, then ONE exact allocation), never a doubling: for
// 80 MiB, doubling allocates 32+64+80 = 176 MiB (2.2x) and this fails.
func TestReadBoundedAllocatesSizePlusOneChunk(t *testing.T) {
	const size = 80 << 20
	body := make([]byte, size) // allocated outside the measurement
	var got []byte
	var err error
	alloc := allocated(func() {
		f := &fakeFetcher{body: bytes.NewReader(body)}
		got, err = readBounded(context.Background(), f, ocispec.Descriptor{Size: size}, MaxSourceBytes)
	})
	if err != nil || len(got) != size {
		t.Fatalf("len %d, err %v", len(got), err)
	}
	if limit := uint64(size + sourceFirstChunk + 4<<20); alloc > limit {
		t.Errorf("allocated %d bytes for an %d byte layer, want <= %d (size + one chunk + slack)", alloc, size, limit)
	}
}

func TestReadBoundedRefusesALongerBody(t *testing.T) {
	f := &fakeFetcher{body: bytes.NewReader(make([]byte, 12))}
	_, err := readBounded(context.Background(), f, ocispec.Descriptor{Size: 11}, MaxSourceBytes)
	if !errors.Is(err, ErrSourceSizeMismatch) {
		t.Errorf("err = %v, want ErrSourceSizeMismatch", err)
	}
}

func TestReadBoundedRefusesAShorterBody(t *testing.T) {
	f := &fakeFetcher{body: bytes.NewReader(make([]byte, 10))}
	_, err := readBounded(context.Background(), f, ocispec.Descriptor{Size: 11}, MaxSourceBytes)
	if !errors.Is(err, ErrSourceSizeMismatch) {
		t.Errorf("err = %v, want ErrSourceSizeMismatch", err)
	}
}

func TestReadBoundedRefusesANegativeSize(t *testing.T) {
	f := &fakeFetcher{body: bytes.NewReader(nil)}
	_, err := readBounded(context.Background(), f, ocispec.Descriptor{Size: -1}, MaxSourceBytes)
	if !errors.Is(err, ErrSourceBadSize) || f.calls != 0 {
		t.Errorf("err = %v, calls = %d; want ErrSourceBadSize, 0", err, f.calls)
	}
}

func TestReadBoundedAcceptsTheExactSize(t *testing.T) {
	want := []byte("exactly this long")
	f := &fakeFetcher{body: bytes.NewReader(want)}
	got, err := readBounded(context.Background(), f, ocispec.Descriptor{Size: int64(len(want))}, MaxSourceBytes)
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("got %q, %v; want %q, nil", got, err, want)
	}
	f = &fakeFetcher{body: bytes.NewReader(nil)}
	if got, err := readBounded(context.Background(), f, ocispec.Descriptor{}, MaxSourceBytes); err != nil || len(got) != 0 {
		t.Errorf("empty blob: got %q, %v", got, err)
	}
}

// The 32-bit limit, exercised on any architecture: a bound above the platform
// int is refused, the int itself is accepted.
func TestCheckMaxSourceBytesRefusesAboveTheIntLimit(t *testing.T) {
	const int32Max = math.MaxInt32
	if err := checkMaxSourceBytes(int32Max+1, int32Max); !errors.Is(err, ErrSourceBadSize) {
		t.Errorf("above a 32-bit int: err = %v", err)
	}
	if err := checkMaxSourceBytes(int32Max, int32Max); err != nil {
		t.Errorf("a 32-bit int itself: err = %v", err)
	}
	if err := checkMaxSourceBytes(0, int32Max); !errors.Is(err, ErrSourceBadSize) {
		t.Errorf("zero: err = %v", err)
	}
}

func TestSetMaxSourceBytes(t *testing.T) {
	c := &OCIClient{}
	if c.sourceLimit() != MaxSourceBytes {
		t.Errorf("default = %d", c.sourceLimit())
	}
	if err := c.SetMaxSourceBytes(0); !errors.Is(err, ErrSourceBadSize) {
		t.Errorf("zero: err = %v", err)
	}
	if err := c.SetMaxSourceBytes(-5); !errors.Is(err, ErrSourceBadSize) {
		t.Errorf("negative: err = %v", err)
	}
	if err := c.SetMaxSourceBytes(1234); err != nil || c.sourceLimit() != 1234 {
		t.Errorf("set: err = %v, limit = %d", err, c.sourceLimit())
	}
	// Above the platform int (only reachable where int is 32 bits, e.g.
	// GOARCH=386) the bound is refused, so make([]byte, size) cannot panic.
	if maxInt := int64(math.MaxInt); maxInt < math.MaxInt64 {
		if err := c.SetMaxSourceBytes(maxInt + 1); !errors.Is(err, ErrSourceBadSize) {
			t.Errorf("above MaxInt: err = %v", err)
		}
		if c.sourceLimit() != 1234 {
			t.Errorf("a refused bound changed the limit to %d", c.sourceLimit())
		}
	}
	if err := c.SetMaxSourceBytes(math.MaxInt); err != nil {
		t.Errorf("MaxInt itself: err = %v", err)
	}
}

// readBounded is handed a body from a mirror: whatever the descriptor and body,
// it returns exactly the declared bytes or refuses.
func FuzzReadBounded(f *testing.F) {
	f.Add(int64(3), []byte("abc"))
	f.Add(int64(3), []byte("ab"))
	f.Add(int64(3), []byte("abcd"))
	f.Add(int64(-1), []byte("abc"))
	f.Add(int64(0), []byte{})
	f.Add(int64(1<<40), []byte("abc"))
	f.Fuzz(func(t *testing.T, size int64, body []byte) {
		const max = 1 << 16
		fe := &fakeFetcher{body: bytes.NewReader(body)}
		out, err := readBounded(context.Background(), fe, ocispec.Descriptor{Size: size}, max)
		if err != nil {
			return
		}
		if size < 0 || size > max || int64(len(out)) != size || int64(len(body)) != size || !bytes.Equal(out, body) {
			t.Fatalf("accepted size %d, body %d, out %d", size, len(body), len(out))
		}
	})
}

// What PullSource parses came from a mirror: whatever it holds, the parser
// either refuses or returns a layer inside the bounds.
func FuzzSourceLayer(f *testing.F) {
	f.Add([]byte(`{"layers":[{"mediaType":"application/vnd.go-zpkg.source.layer.v1","size":10,"digest":"sha256:00"}]}`))
	f.Add([]byte(`{"layers":[{"size":-1}]}`))
	f.Add([]byte(`{"layers":[{"size":9223372036854775807}]}`))
	f.Add([]byte(`{"layers":[]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := sourceLayer("x", b, MaxSourceBytes)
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
	if _, err := readBounded(context.Background(), errFetcher{}, ocispec.Descriptor{Size: 1}, MaxSourceBytes); err == nil {
		t.Error("a failed fetch was reported as success")
	}
}

// The same bounds through PullSource, against the fake registry. Each case
// asserts WHICH refusal came back, so a bound silently dropped (and replaced by
// the digest check further down) is caught.
func TestPinnedDigestAppliesTheManifestBound(t *testing.T) {
	const uri = "https://example.invalid/thing.tar.gz"
	fr := newFakeRegistry(t, false)
	defer fr.close()
	c, err := NewOCIClient(fr.base("go-zpkg/sources"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.PushSource("acme.org/thing", []byte("some source bytes"), uri); err != nil {
		t.Fatal(err)
	}
	pad := bytes.Repeat([]byte("a"), MaxSourceManifestBytes)
	for k := range fr.manifests {
		fr.manifests[k] = append([]byte(`{"layers":[],"annotations":{"pad":"`), append(pad, []byte(`"}}`)...)...)
	}
	if _, err := c.PinnedDigest("acme.org/thing", uri); !errors.Is(err, ErrSourceTooLarge) {
		t.Errorf("err = %v, want ErrSourceTooLarge", err)
	}
}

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
	_, err := readBounded(context.Background(), f, ocispec.Descriptor{Size: 5}, MaxSourceBytes)
	if !errors.Is(err, boom) {
		t.Errorf("err = %v, want the read error", err)
	}
}

type failingReader struct{ err error }

func (r *failingReader) Read([]byte) (int, error) { return 0, r.err }
