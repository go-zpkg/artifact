// Copyright (c) 2026, the go-zpkg/artifact authors
// All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

//go:build !unix && !js && !wasip1

package artifact

import (
	"runtime"
	"testing"
)

// nlink has no answer where the syscall package has no Stat_t — windows today
// — so it SKIPS the test that called it instead of returning a number nobody
// measured. A zero would make "this is a copy, it has one name" read as
// satisfied on a platform where the count was never taken.
//
// ⛔ plan9 IS NOT ON THAT LIST, although an earlier version of this comment
// said it was. Measured 2026-12-13 with go1.27.5: `CGO_ENABLED=0 GOOS=plan9
// GOARCH=amd64 go vet ./...` exits 1 inside a DEPENDENCY,
// oras.land/oras-go/v2@v2.7.1/registry/remote/retry/policy.go:56:29
// (undefined: syscall.ECONNRESET), so the package does not build there at all
// and this file is never reached. Naming a platform a guard "handles" is a
// claim about a build that must be run, not inferred from the tag's shape.
//
// The package still COMPILES and still vets on windows, which is the whole
// reason this file exists. What it does NOT give is a windows TEST: no lane in
// ci.yml runs `go test` there, so every caller of nlink must place the call
// after its other assertions — t.Skipf is runtime.Goexit, and anything below
// it is unreached. See the ordering note in
// TestALinkRefusedBecomesACopyWithTheSameContent.
func nlink(t *testing.T, path string) uint64 {
	t.Helper()
	t.Skipf("no syscall.Stat_t on %s, cannot count the names of %s", runtime.GOOS, path)
	return 0
}
