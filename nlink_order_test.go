// Copyright (c) 2026, the go-zpkg/artifact authors
// All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package artifact

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ⛔ THE DEFECT THIS EXISTS FOR. nlink answers only where syscall has a Stat_t;
// elsewhere (nlink_other_test.go) it calls t.Skipf, and t.Skipf is
// runtime.Goexit — so EVERY assertion placed after the call is unreached on
// that platform, silently and with the test reported as SKIP rather than FAIL.
// Measured on 2026-12-13: with the skipping helper substituted and extCopyLink
// replaced by os.Symlink, TestALinkRefusedBecomesACopyWithTheSameContent
// reported SKIP; with the real helper it FAILED at the Lstat check. The symlink
// substitution is the exact mutation that file was written to catch, and
// windows is built and vetted by CI but never TESTED, so nothing else in the
// tree would have said a word.
//
// A comment asking callers to put the skip last is not a gate. This is: it
// reads the package's own test sources and refuses any test function where an
// assertion follows a call to nlink.
//
// Ablated control, 2026-12-13: with the nlink call put back where it used to
// sit (before the Lstat), this test FAILS and names the 7 assertions the skip
// would swallow; with it at the end, it passes. A gate nobody has watched
// refuse is a gate that passes for an unknown reason.
func TestNlinkIsCalledAfterEveryOtherAssertion(t *testing.T) {
	names, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	if len(names) == 0 {
		t.Fatal("no *_test.go found: this gate read nothing, which is not the same as a pass")
	}

	fset := token.NewFileSet()
	var sawCaller bool
	for _, name := range names {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || !strings.HasPrefix(fn.Name.Name, "Test") {
				continue
			}
			// ⛔ THE FIRST CALL, NOT THE LAST. The hazard is the EARLIEST
			// possible Goexit: a test that calls nlink correctly at its end
			// and then gains a second call near the top would keep a clean
			// "last call", and the gate would pass while every assertion
			// between the two became unreachable on windows. ast.Inspect
			// walks in source order, so the first match is the earliest and
			// every assertion recorded afterwards is one that call can cost.
			firstNlink := token.NoPos
			var after []string
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch f := call.Fun.(type) {
				case *ast.Ident:
					if f.Name == "nlink" && !firstNlink.IsValid() {
						firstNlink = call.Pos()
					}
				case *ast.SelectorExpr:
					if id, ok := f.X.(*ast.Ident); ok && id.Name == "t" {
						switch f.Sel.Name {
						case "Error", "Errorf", "Fatal", "Fatalf":
							if firstNlink.IsValid() && call.Pos() > firstNlink {
								after = append(after, fset.Position(call.Pos()).String()+" t."+f.Sel.Name)
							}
						}
					}
				}
				return true
			})
			if !firstNlink.IsValid() {
				continue
			}
			sawCaller = true
			// The nlink call's own t.Errorf is the assertion it carries, and it
			// is allowed to sit beside it: one assertion per call, and that one
			// is the count. Anything beyond that is an assertion the skip would
			// swallow.
			if len(after) > 1 {
				t.Errorf("%s calls nlink at %s, and %d assertions follow it: a skip there (windows, nlink_other_test.go) reaches runtime.Goexit and none of them run — %s",
					fn.Name.Name, fset.Position(firstNlink), len(after), strings.Join(after, ", "))
			}
		}
	}
	if !sawCaller {
		t.Fatal("no test calls nlink: this gate matched nothing, so it measured nothing")
	}
}
