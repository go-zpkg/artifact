// Copyright (c) 2026, the go-zpkg/artifact authors
// All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

//go:build unix || js || wasip1

package artifact

import (
	"os"
	"syscall"
	"testing"
)

// nlink reports how many names the file has, which is the only observable that
// tells a hard link from a copy.
//
// ⛔ THE BUILD TAG IS WHAT MAKES THIS FILE PORTABLE, NOT THE CHECK INSIDE IT.
// This function used to live in hardlinkfallback_test.go with the type
// assertion below as its only guard, which reads like a portability guard and
// is not one: *syscall.Stat_t has to EXIST for the file to compile, and it
// does not on windows or plan9. From the day that file was added (#236) until
// this change, `GOOS=windows go vet ./...` failed on this package with
// "undefined: syscall.Stat_t" — a break no lane ran and no gate saw. The
// assertion stays because having the type is not the same as getting one back:
// a filesystem can answer with another Sys() value, and then the test must say
// "not measured" rather than count names it never read.
func nlink(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Skipf("no syscall.Stat_t on this platform, cannot count names for %s", path)
	}
	return uint64(st.Nlink)
}
