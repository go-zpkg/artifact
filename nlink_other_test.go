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

// nlink has no answer where the syscall package has no Stat_t — windows and
// plan9 today — so it SKIPS the test that called it instead of returning a
// number nobody measured. A zero would make "this is a copy, it has one name"
// read as satisfied on a platform where the count was never taken.
//
// The package still COMPILES and still vets there, which is the whole reason
// this file exists: the hard-link fallback is about what Extract writes, and
// that half is judged by content and by the absence of a symlink, both of
// which hold on every platform.
func nlink(t *testing.T, path string) uint64 {
	t.Helper()
	t.Skipf("no syscall.Stat_t on %s, cannot count the names of %s", runtime.GOOS, path)
	return 0
}
