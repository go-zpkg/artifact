package artifact

import (
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	ctyconvert "github.com/zclconf/go-cty/cty/convert"
)

// repeatedObjectKeys refuses an object constructor that states one key twice.
//
// An HCL object constructor keeps the LAST value of a repeated key and says
// nothing: hclsyntax/spec.md makes a repeat an error only for an object `for`
// expression, and ObjectConsExpr.Value just overwrites. A recipe whose
// `sha256` map names "1.27.5" twice therefore reads green with one checksum
// gone. The items are read from the syntax tree BEFORE evaluation, because
// after it the first value no longer exists, and from the body HCLToMap has
// already parsed, so the check costs a walk and not a second parse.
//
// Only constant keys are compared (a bare identifier, a literal, which is every
// key a recipe writes); a key computed from a variable cannot be known here.
func repeatedObjectKeys(body *hclsyntax.Body, filename string) error {
	var dups []string
	_ = hclsyntax.VisitAll(body, func(n hclsyntax.Node) hcl.Diagnostics {
		obj, ok := n.(*hclsyntax.ObjectConsExpr)
		if !ok {
			return nil
		}
		seen := map[string]hcl.Range{}
		for _, it := range obj.Items {
			k, ok := constantObjectKey(it.KeyExpr)
			if !ok {
				continue
			}
			if first, dup := seen[k]; dup {
				dups = append(dups, fmt.Sprintf("%q at %s:%d (first at line %d)",
					k, filename, it.KeyExpr.Range().Start.Line, first.Start.Line))
				continue
			}
			seen[k] = it.KeyExpr.Range()
		}
		return nil
	})
	if len(dups) == 0 {
		return nil
	}
	sort.Strings(dups)
	return fmt.Errorf("hcl: %s: an object states a key more than once, and HCL keeps only the last value: %s",
		filename, displayText(strings.Join(dups, "; "), hclDiagLimit))
}

// constantObjectKey reads the key of an object item when it needs no variable,
// as the string HCL turns it into: ObjectConsExpr.Value converts every key with
// convert.Convert(key, cty.String), so `1` and "1", or 1.27 and "1.27", are
// ONE key.
func constantObjectKey(e hclsyntax.Expression) (string, bool) {
	v, diags := e.Value(nil)
	s, err := ctyconvert.Convert(v, cty.String)
	if diags.HasErrors() || err != nil || !s.IsKnown() || s.IsNull() {
		return "", false
	}
	return s.AsString(), true
}
