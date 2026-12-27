//go:build !(linux || darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos || aix)

package artifact

// seedOpenFlags: no portable spelling here. ReadSeedLock still refuses what
// Lstat and the open file say is not a regular file, but a path swapped between
// the two is followed, or waited on.
const seedOpenFlags = 0
