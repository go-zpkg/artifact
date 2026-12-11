package artifact

import (
	"bytes"
	"context"
	"testing"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// BenchmarkReadBounded is the cost of an honest layer: the body is exactly the
// declared size. Sizes: a small recipe source, and a kernel-class tarball.
func BenchmarkReadBounded(b *testing.B) {
	for _, tc := range []struct {
		name string
		size int
	}{{"1MiB", 1 << 20}, {"16MiB", 16 << 20}, {"64MiB", 64 << 20}, {"65MiB", 65 << 20}, {"129MiB", 129 << 20}, {"250MiB", 250 << 20}} {
		body := make([]byte, tc.size)
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(int64(tc.size))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				f := &fakeFetcher{body: bytes.NewReader(body)}
				out, err := readBounded(context.Background(), f, ocispec.Descriptor{Size: int64(tc.size)}, MaxSourceBytes)
				if err != nil || len(out) != tc.size {
					b.Fatalf("len %d, err %v", len(out), err)
				}
			}
		})
	}
}
