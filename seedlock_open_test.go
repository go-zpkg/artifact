//go:build linux || darwin

package artifact

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// readInTime is ReadSeedLock, failing instead of hanging on a blocking open.
func readInTime(t *testing.T, path string) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := ReadSeedLock(path)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatalf("%s: ReadSeedLock blocked", path)
		return nil
	}
}

func TestASeedLockIsNotReadThroughALinkOrAFIFO(t *testing.T) {
	dir := t.TempDir()
	target, link, fifo := filepath.Join(dir, "good"), filepath.Join(dir, "link"), filepath.Join(dir, "fifo")
	if err := os.WriteFile(target, []byte(goodLock), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{link, fifo} {
		if err := readInTime(t, p); !errors.Is(err, ErrSeedLock) || !strings.HasSuffix(err.Error(), "is not a regular file") {
			t.Errorf("%s: %v", p, err)
		}
	}
	// Swapped after the Lstat: the open itself holds.
	lieAsRegular(t, true, false)
	if err := readInTime(t, link); !errors.Is(err, syscall.ELOOP) {
		t.Errorf("link: %v", err)
	}
	if err := readInTime(t, fifo); !errors.Is(err, ErrSeedLock) || !strings.HasSuffix(err.Error(), "is not a regular file once open") {
		t.Errorf("fifo: %v", err)
	}
}
