//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos || aix

package artifact

import "syscall"

// seedOpenFlags makes the open of a seed.lock refuse a symbolic link and return
// at once on a FIFO.
const seedOpenFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
