package artifact

import (
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

func TestHCLToMapRefusesRepeatedObjectKey(t *testing.T) {
	cases := map[string]string{
		"sha256 map":     "sha256 = {\n  \"1.27.5\" = \"a\"\n  \"1.27.5\" = \"b\"\n}\n",
		"identifier":     "m = { A = \"1\", A = \"2\" }\n",
		"nested":         "m = { x = { A = \"1\", A = \"2\" } }\n",
		"in a list":      "m = [{ A = \"1\", A = \"2\" }]\n",
		"numeric":        "m = { 1 = \"a\", 1 = \"b\" }\n",
		"number, string": "m = { 1.27 = \"a\", \"1.27\" = \"b\" }\n",
		"int, string":    "m = { 1 = \"a\", \"1\" = \"b\" }\n",
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := HCLToMap([]byte(src), "p.hcl")
			if err == nil || !strings.Contains(err.Error(), "more than once") {
				t.Fatalf("HCLToMap error = %v, want a repeated-key refusal", err)
			}
			_, err = HCLToYAML([]byte(src), "p.hcl")
			if err == nil || !strings.Contains(err.Error(), "more than once") {
				t.Fatalf("HCLToYAML error = %v, want a repeated-key refusal", err)
			}
		})
	}
}

func TestHCLToMapRepeatedKeyNamesKeyAndLines(t *testing.T) {
	src := "m = {\n  \"1.27.5\" = \"a\"\n  \"1.27.5\" = \"b\"\n}\n"
	_, err := HCLToMap([]byte(src), "p.hcl")
	if err == nil || !strings.Contains(err.Error(), `"1.27.5" at p.hcl:3 (first at line 2)`) {
		t.Fatalf("error = %v, want the key and both lines", err)
	}
}

func TestHCLToMapParseErrorIsNotARepeatedKey(t *testing.T) {
	_, err := HCLToMap([]byte("m = { A = \"1\", A = \n"), "p.hcl")
	if err == nil || strings.Contains(err.Error(), "more than once") {
		t.Fatalf("error = %v, want the parse error only", err)
	}
}

// A computed key cannot be known from the syntax tree, so it is skipped (the
// evaluator refuses a variable later, where it matters).
func TestRepeatedObjectKeysSkipsComputedKey(t *testing.T) {
	f, diags := hclsyntax.ParseConfig([]byte("m = { (var.x) = \"1\", (var.x) = \"2\" }\n"), "p.hcl", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	if err := repeatedObjectKeys(f.Body.(*hclsyntax.Body), "p.hcl"); err != nil {
		t.Fatalf("error = %v, want none", err)
	}
}

func TestHCLToMapAcceptsDistinctObjectKeys(t *testing.T) {
	cases := map[string]string{
		"distinct":      "m = { A = \"1\", B = \"2\" }\n",
		"two objects":   "m = [{ A = \"1\" }, { A = \"2\" }]\n",
		"empty":         "m = {}\n",
		"tuple repeats": "m = [\"a\", \"a\"]\n",
		"number vs str": "m = { 1 = \"a\", \"2\" = \"b\" }\n",
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := HCLToMap([]byte(src), "p.hcl"); err != nil {
				t.Fatalf("HCLToMap error = %v, want none", err)
			}
		})
	}
}
