package artifact

import (
	"os"
	"path/filepath"
	"testing"
)

// ZPKG_BENCH_RECIPES names the projects directory of a go-zpkg/recipes
// checkout; without it the benchmark skips.
func BenchmarkHCLToMapRecipes(b *testing.B) {
	dir := os.Getenv("ZPKG_BENCH_RECIPES")
	if dir == "" {
		b.Skip("ZPKG_BENCH_RECIPES not set")
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*", "package.hcl"))
	if err != nil || len(paths) == 0 {
		b.Skipf("no recipes under %s (%v)", dir, err)
	}
	srcs := make([][]byte, len(paths))
	for i, p := range paths {
		if srcs[i], err = os.ReadFile(p); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		for i, src := range srcs {
			if _, err := HCLToMap(src, paths[i]); err != nil {
				b.Fatal(err)
			}
		}
	}
}
