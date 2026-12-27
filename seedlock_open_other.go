//go:build !(linux || darwin || freebsd || openbsd || netbsd || dragonfly)

package artifact

// seedOpenFlags: no portable spelling here. ReadSeedLock still refuses what
// Lstat and the open file say is not a regular file.
const seedOpenFlags = 0
