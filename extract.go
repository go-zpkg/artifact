// Copyright (c) 2026, the go-zpkg/artifact authors
// All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package artifact

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// ErrInsecurePath is returned by Extract when an archive entry (or a hard-link
// source) names an absolute path, or one that after component-stripping would
// escape the destination directory. It is wrapped with the offending name so
// callers can test for it with errors.Is.
var ErrInsecurePath = errors.New("artifact: insecure path in archive")

// MaxExtractBytes bounds the regular-file bytes one Extract writes: 64 GiB, the
// sum over every entry, hard-link copies included. A .tar.xz of zeros expands
// about 1000:1, so even the 2 GiB MaxHTTPArtifactBytes of compressed input could
// ask for terabytes of disk, and the OCI path streams with no compressed cap at
// all; the largest package (llvm.org) unpacks to single-digit GiB. Chosen, not
// measured. This is the ceiling the installer applies; ExtractWithLimits lowers
// it for a caller with a smaller disk.
const MaxExtractBytes int64 = 64 << 30

// maxExtractBytes is the seam tests lower.
var maxExtractBytes = MaxExtractBytes

// ErrExtractTooLarge is returned by Extract when an archive would write more
// than MaxExtractBytes of file data.
var ErrExtractTooLarge = errors.New("artifact: archive extracts to more than the permitted size")

// MaxExtractEntries bounds the inodes one Extract creates: 4 Mi. Directories,
// symlinks and empty files carry no file bytes, so the byte budget never sees
// them, yet each costs an inode; a gzip of 512-byte zero-length headers makes
// millions per MiB. The largest package ships well under a million entries.
// Chosen, not measured.
//
// Every header counts one, and so does every directory Extract creates for an
// entry's parents (`a/a/a/…/f` makes one directory per component): the cost is
// charged BEFORE the directories are made, so a refusal leaves none of them.
const MaxExtractEntries int64 = 4 << 20

// maxExtractEntries is the seam tests lower.
var maxExtractEntries = MaxExtractEntries

// ErrExtractTooManyEntries is returned by Extract when an archive holds more
// than MaxExtractEntries entries.
var ErrExtractTooManyEntries = errors.New("artifact: archive holds more entries than permitted")

// ExtractLimits lets a caller LOWER the ceilings Extract applies. A field that
// is zero or negative, or above the package ceiling, means the ceiling: a
// caller can tighten the bound for a small archive or a small disk, never
// loosen it.
type ExtractLimits struct {
	// MaxBytes bounds the regular-file bytes written (default MaxExtractBytes).
	MaxBytes int64
	// MaxEntries bounds the entries read (default MaxExtractEntries).
	MaxEntries int64
}

func (l ExtractLimits) bytes() int64 {
	if l.MaxBytes <= 0 || l.MaxBytes > maxExtractBytes {
		return maxExtractBytes
	}
	return l.MaxBytes
}

func (l ExtractLimits) entries() int64 {
	if l.MaxEntries <= 0 || l.MaxEntries > maxExtractEntries {
		return maxExtractEntries
	}
	return l.MaxEntries
}

// ErrExtractBadSize is what the byte budget returns for a negative size, kept
// apart from ErrExtractTooLarge as ErrSourceBadSize is from ErrSourceTooLarge:
// "corrupt header" and "too big for this disk" are different remedies. Extract
// itself does not return it for a tar stream: TestExtractNegativeSizeIsATarHeaderError
// holds that archive/tar rejects a negative size with tar.ErrHeader before the
// budget sees the header, and the hard-link charge comes from Lstat. The check
// stays as defence in depth should a header source other than archive/tar ever
// feed the budget.
var ErrExtractBadSize = errors.New("artifact: archive entry declares a negative size")

// MaxExtractNameBytes is the longest entry name, or hard-link target, Extract
// looks at. No filesystem Extract targets opens a path past PATH_MAX (4096 on
// Linux, 1024 on darwin), yet archive/tar accepts a pax `path` of any length
// (a 1 MiB one was measured), and the per-component walks below cost quadratic
// CPU and allocation in the name: the refusal is by name, before any walk.
const MaxExtractNameBytes = 4096

// ErrExtractNameTooLong is returned for an entry name or hard-link target longer
// than MaxExtractNameBytes.
var ErrExtractNameTooLong = errors.New("artifact: archive entry name is too long")

// extCheckNameLen refuses a name or link target past MaxExtractNameBytes.
func extCheckNameLen(what, s string) error {
	if len(s) > MaxExtractNameBytes {
		return fmt.Errorf("%w: %s is %d bytes, the limit is %d", ErrExtractNameTooLong, what, len(s), MaxExtractNameBytes)
	}
	return nil
}

// extBodyBearing says whether archive/tar reads hdr.Size bytes of body for an
// entry of this type; link, symlink, device, directory and fifo entries are
// header-only and their Size is never read.
func extBodyBearing(t byte) bool {
	switch t {
	case tar.TypeLink, tar.TypeSymlink, tar.TypeChar, tar.TypeBlock, tar.TypeDir, tar.TypeFifo:
		return false
	}
	return true
}

type extractBudget struct{ left int64 }

// extractEntries is the inode budget: one unit per header and one per directory
// Extract creates.
type extractEntries struct{ left, limit int64 }

// take debits n units, refusing with ErrExtractTooManyEntries when fewer remain.
func (e *extractEntries) take(n int64) error {
	if n > e.left {
		return fmt.Errorf("%w: more than %d entries and created directories", ErrExtractTooManyEntries, e.limit)
	}
	e.left -= n
	return nil
}

// takeDirs charges the directories MkdirAll(dir) would create under dest, less
// free of them (a directory entry's own header already paid for its own
// directory). It runs before the MkdirAll, so a refusal creates none.
func (e *extractEntries) takeDirs(dest, dir string, free int64) error {
	return e.take(max(0, extMissingDirs(dest, dir)-free))
}

// extMissingDirs counts the ancestors of dir, dir included, that do not exist
// yet below dest. Any Lstat failure counts as missing: over-counting refuses
// sooner, and MkdirAll reports the real error.
func extMissingDirs(dest, dir string) int64 {
	var n int64
	for cur := dir; cur != dest && filepath.Dir(cur) != cur; cur = filepath.Dir(cur) {
		if _, err := os.Lstat(cur); err == nil {
			break
		}
		n++
	}
	return n
}

// refund returns n bytes to the budget.
func (b *extractBudget) refund(n int64) { b.left += n }

// charge debits n bytes, refusing with ErrExtractTooLarge when they exceed what
// is left, and with ErrExtractBadSize when n is negative.
func (b *extractBudget) charge(name string, n int64) error {
	if n < 0 || n > b.left {
		if n < 0 {
			return fmt.Errorf("%w: entry %q declares %d bytes", ErrExtractBadSize, name, n)
		}
		return fmt.Errorf("%w: entry %q declares %d bytes with %d left", ErrExtractTooLarge, name, n, b.left)
	}
	b.left -= n
	return nil
}

// osWriteFlags is how extracted regular files are opened.
const osWriteFlags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC

// Injectable seams over the os operations whose error branches are otherwise
// unreachable in a test (a syscall that succeeds and only later fails is not
// reproducible with real files). Tests override these to exercise every
// error-handling path; production uses the real functions verbatim.
var (
	extMkdirAll = os.MkdirAll
	extSymlink  = os.Symlink
	extLink     = os.Link
	extOpenFile = os.OpenFile
	extChtimes  = os.Chtimes
	extCopy     = io.Copy
	extAbs      = filepath.Abs
)

// Extract unpacks every entry of tr into dest, stripping strip leading path
// components from each entry name (strip == 0 keeps the archive layout). It is
// the shared archive extractor for this ecosystem — both this package's
// installer and zpkb's source fetcher route through it, so a single
// implementation carries the invariants both rely on:
//
//   - Regular files keep the modification time the archive recorded (tar(1)
//     semantics). Recipes DEPEND on this: a release tarball ships generated
//     files NEWER than the sources they derive from so make leaves them alone;
//     stamping every file "now" re-orders them by archive position and make then
//     tries to regenerate — libexpat 2.8.3 dies that way (doc/xmlwf.1 is archived
//     before, hence would be stamped older than, doc/xmlwf.xml → make runs the
//     docbook rule with no docbook2x-man installed → Error 1). A zero recorded
//     time is left as written.
//   - Absolute names, and names that escape dest after stripping, are rejected
//     with ErrInsecurePath; a hard-link source is vetted the same way.
//   - An entry whose path crosses a symlink an EARLIER entry created is
//     rejected with ErrInsecurePath. A name check is lexical and a write is
//     not: `dest/a/b` is inside dest even when `a` is a link out of it.
//   - A hard-link source that is not a regular file, or that is reached through
//     a symlink, is rejected with ErrInsecurePath.
//   - The archive is bounded: more than MaxExtractBytes of file data is
//     ErrExtractTooLarge, more than MaxExtractEntries entries and created
//     directories ErrExtractTooManyEntries. A negative declared size is refused
//     by archive/tar itself (tar.ErrHeader) before it gets here.
//   - setuid, setgid and sticky are dropped: an entry gets its permission bits
//     and nothing else.
//   - Directories, regular files, symlinks and hard links are reproduced;
//     unsupported entry types (fifos, devices, ...) are skipped.
//   - A hard link whose link(2) is REFUSED becomes a copy, with the source's
//     permissions. Android denies link(2) on /data while allowing symlink(2),
//     and gnu.org/glibc hard-links its getconf variants, so one refused syscall
//     made the implicit libc closure unreachable there. Two names for one inode
//     is an optimisation; "these paths hold the same content" is the claim, and
//     a copy makes it at the cost of disk. Both errors are reported if the copy
//     fails too.
//
// What it does NOT promise: a symlink ENTRY may point anywhere, including out
// of dest, which is what tar(1) does and what an artifact's relative links need.
// Nothing Extract writes afterwards follows such a link — that is the
// ErrInsecurePath rule above — but a caller that walks the result and resolves
// symlinks itself can still leave dest, and must say whether it means to.
//
// tar.ErrInsecurePath from tr.Next is tolerated because Extract performs its own
// stricter vetting on every entry name.
//
// Extract is bounded: at most MaxExtractBytes of file data (ErrExtractTooLarge)
// and MaxExtractEntries entries (ErrExtractTooManyEntries); ExtractWithLimits
// lowers either. A refusal returns at once and LEAVES WHAT IT ALREADY WROTE, with
// the archive's directory modes as written (a mode without owner read or write
// cannot be listed or emptied by its owner): the installer forces owner rwx on
// its staging tree, removes it on error and reports a removal that fails
// (discardStaging); a caller extracting in place must do the same.
func Extract(tr *tar.Reader, dest string, strip int) error {
	return ExtractWithLimits(tr, dest, strip, ExtractLimits{})
}

// ExtractWithLimits is Extract with ceilings the caller may lower; see
// ExtractLimits.
func ExtractWithLimits(tr *tar.Reader, dest string, strip int, lim ExtractLimits) error {
	//budgetgate:ok one budget per call, and one call is one untrusted archive; Extract only forwards, nothing here loops over calls
	budget := &extractBudget{left: lim.bytes()}
	entries := &extractEntries{left: lim.entries(), limit: lim.entries()}
	// One absolute, cleaned dest: every containment test below is made against
	// it, so the spelling the caller used (relative, trailing slash, `./`, `//`)
	// cannot change the answer.
	dest, err := extAbs(dest)
	if err != nil {
		return err
	}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil && !errors.Is(err, tar.ErrInsecurePath) {
			return err
		}
		if err := entries.take(1); err != nil {
			return err
		}
		if err := extCheckNameLen("name", hdr.Name); err != nil {
			return err
		}
		if err := extCheckNameLen("link target", hdr.Linkname); err != nil {
			return err
		}
		target, ok, err := extSafeTarget(dest, hdr.Name, strip)
		if err != nil {
			return err
		}
		if !ok {
			// Nothing is written, but archive/tar still decodes the body to
			// reach the next header: charge it.
			if extBodyBearing(hdr.Typeflag) {
				if err := budget.charge(hdr.Name, hdr.Size); err != nil {
					return err
				}
			}
			continue
		}
		mode := hdr.FileInfo().Mode()
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := extSafeParents(dest, target); err != nil {
				return err
			}
			if err := entries.takeDirs(dest, target, 1); err != nil {
				return err
			}
			if err := extMkdirAll(target, extPermOr(mode, 0o755)); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := extSafeParents(dest, target); err != nil {
				return err
			}
			if err := entries.takeDirs(dest, filepath.Dir(target), 0); err != nil {
				return err
			}
			if err := extMkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			_ = os.Remove(target)
			if err := extSymlink(hdr.Linkname, target); err != nil {
				return err
			}
		case tar.TypeLink:
			if err := extSafeParents(dest, target); err != nil {
				return err
			}
			if err := entries.takeDirs(dest, filepath.Dir(target), 0); err != nil {
				return err
			}
			if err := extMkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			source, err := extLinkSource(dest, hdr.Linkname, strip)
			if err != nil {
				return err
			}
			// The source is a NAME an earlier entry may have turned into a
			// symlink to anything: link(2) follows it on darwin (two names
			// then share the victim's inode, and a later regular entry of
			// the link's name overwrites a file outside dest), and the copy
			// fallback reads through it (/dev/zero never ends). Refuse a
			// source that crosses a symlink or is not a regular file; an
			// absent source is left to the link itself to report.
			if err := extSafeParents(dest, source); err != nil {
				return err
			}
			srcSize := int64(0)
			if fi, lerr := os.Lstat(source); lerr == nil {
				if !fi.Mode().IsRegular() {
					return fmt.Errorf("%w: hard link %q names %q, which is not a regular file", ErrInsecurePath, hdr.Name, hdr.Linkname)
				}
				srcSize = fi.Size()
			}
			// An existing target is about to be unlinked, so the copy it may
			// turn into is charged BEFORE the unlink: a refusal must not
			// destroy what an earlier entry wrote. The charge is refunded if
			// link(2) works, since a link writes no bytes.
			reserved := false
			if _, lerr := os.Lstat(target); lerr == nil {
				if berr := budget.charge(hdr.Name, srcSize); berr != nil {
					return berr
				}
				reserved = true
			}
			_ = os.Remove(target)
			if err := extLink(source, target); err == nil {
				if reserved {
					budget.refund(srcSize)
				}
			} else {
				// ⛔ A HARD LINK IS AN OPTIMISATION, NOT A SEMANTIC. Two names
				// for one inode saves bytes; what the archive is SAYING is
				// "these two paths hold the same content". A copy says the same
				// thing and costs disk, so refusing to install because link(2)
				// was unavailable trades a working installation for space.
				//
				// Measured on a Pixel 11 Pro Fold, Android 17, 2026-11-14:
				// link(2) is denied and symlink(2) is allowed on /data/local/tmp
				// (Android's protected_hardlinks/SELinux policy), isolated with
				// `ln` and `ln -s` on the same file. gnu.org/glibc's artifact
				// hard-links the getconf variants, so `zpkm install -s` died
				// there and the whole implicit libc closure was unreachable —
				// one denied syscall, on an archive that unpacks everywhere
				// else. See go-zpkg/artifact#235.
				//
				// A COPY and not a symlink: a symlink is observably different
				// (lstat, readlink, and a relative target that breaks if the
				// tree is moved), while a copy differs only in st_nlink and
				// st_ino. The archive's intent is the bytes.
				//
				// BOTH errors travel when the fallback also fails: told only
				// about the copy, a reader would hunt a disk-space or
				// permission problem and never learn that link(2) is refused
				// here, which is the fact that explains every other symptom.
				// BOTH are wrapped, not one formatted into the other's text: a
				// caller testing errors.Is(err, fs.ErrNotExist) is asking
				// "was the source missing?" and a caller testing
				// errors.Is(err, syscall.EPERM) is asking "is link(2) refused
				// here?". Those are different remedies, and a %v would leave
				// the second question answerable only by reading prose.
				// The copy writes the source's bytes again: charge them
				// (already done above when the target existed).
				if !reserved {
					if berr := budget.charge(hdr.Name, srcSize); berr != nil {
						return berr
					}
				}
				if cerr := extCopyLink(source, target); cerr != nil {
					return fmt.Errorf("hard link %q -> %q: %w; copying instead: %w",
						target, source, err, cerr)
				}
			}
		case tar.TypeReg, tar.TypeCont:
			// TypeCont ('7'): pax says an implementation without the
			// high-performance extension "should treat this file as a regular
			// file (type 0)".
			if err := extSafeParents(dest, target); err != nil {
				return err
			}
			if err := entries.takeDirs(dest, filepath.Dir(target), 0); err != nil {
				return err
			}
			if err := extMkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			// Unlink first, like the symlink and hardlink branches above
			// already do, and for a reason they do not share.
			//
			// Writing to a path that is ALREADY a symlink writes through it.
			// extSafeTarget keeps an entry's own NAME inside dest; it cannot
			// see a link an EARLIER entry put there. So an archive holding
			//
			//	x -> /somewhere/else      (symlink entry)
			//	x                         (regular entry)
			//
			// reaches outside the destination on the second entry, which is
			// the classic tar symlink traversal. Nothing in this factory
			// ships such an archive, and "our artifacts are signed" is not the
			// property an extractor should rely on — ZPKG_VERIFY=0 is a
			// supported mode for a loopback registry, and an extractor is
			// exactly where defence in depth belongs.
			//
			// Found from the benign end: invisible-island.net/ncurses 6.6.0
			// for linux/x86-64 and 6.6 for linux/s390x carry a terminfo entry
			// whose symlink loops, and unpacking either died with
			//
			//	open …/share/terminfo/n/ncr260vt300wpp: too many levels of
			//	symbolic links
			//
			// while the aarch64 artifact of the same version unpacked fine. A
			// published artifact that cannot be unpacked is its own defect; it
			// is also the only reason this line was ever looked at.
			//
			// A SYMLINK only. An existing regular file is handled by the
			// O_TRUNC in extWriteFile, and an existing DIRECTORY must keep
			// erroring — TestUntarErrorBranches asserts that, and a blanket
			// Remove silently replaced an empty one with a file. The fix is
			// the size of the defect.
			//
			// archive/tar bounds nothing: hdr.Size is whatever the header says,
			// and a compressed stream of zeros makes a multi-terabyte entry cost
			// a few KiB on the wire. Charge the declared size BEFORE a byte is
			// written, and BEFORE the unlink below: a refusal must not destroy a
			// symlink an earlier entry wrote. The LimitReader further down is
			// defence in depth only: archive/tar already ends each entry at
			// hdr.Size, so it adds nothing while the reader is archive/tar.
			if err := budget.charge(hdr.Name, hdr.Size); err != nil {
				return err
			}
			if fi, err := os.Lstat(target); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				_ = os.Remove(target)
			}
			if err := extWriteFile(target, extPermOr(mode, 0o644), io.LimitReader(tr, hdr.Size)); err != nil {
				return err
			}
			if err := extRestoreTime(target, hdr.ModTime); err != nil {
				return err
			}
		default:
			// Unsupported type (fifo, device, sparse...): skipped, but
			// archive/tar still decodes its body, so it is charged.
			if extBodyBearing(hdr.Typeflag) {
				if err := budget.charge(hdr.Name, hdr.Size); err != nil {
					return err
				}
			}
		}
	}
}

// extSafeTarget resolves an archive entry name to a path under dest after
// stripping strip leading components. ok is false when the entry is fully
// consumed by stripping (nothing to write). An absolute name, or one that
// escapes dest, yields ErrInsecurePath.
func extSafeTarget(dest, name string, strip int) (target string, ok bool, err error) {
	if path.IsAbs(name) || filepath.IsAbs(filepath.FromSlash(name)) {
		return "", false, fmt.Errorf("%w: %q", ErrInsecurePath, name)
	}
	parts := stripComponents(name)
	if len(parts) <= strip {
		return "", false, nil
	}
	rel := path.Join(parts[strip:]...)
	if rel == "." {
		return "", false, nil
	}
	target, inside := extInside(dest, rel)
	if !inside {
		return "", false, fmt.Errorf("%w: %q", ErrInsecurePath, name)
	}
	return target, true, nil
}

// extInside joins the slash-separated rel onto dest, and says whether the result
// stays inside dest. It is the one containment test of this file: filepath.IsLocal
// (Go's own answer to "does this path stay inside the directory it is joined
// to") refuses an empty or absolute rel, any `..` that climbs out, and on
// Windows the reserved device names, so no string prefix of a spelling of dest
// is ever compared.
func extInside(dest, rel string) (string, bool) {
	local := filepath.FromSlash(rel)
	if !filepath.IsLocal(local) {
		return "", false
	}
	return filepath.Join(dest, local), true
}

// extLinkSource resolves a hard-link source name to a path under dest, applying
// the same component STRIPPING and the same safety vetting as extSafeTarget.
//
// It used to apply only the vetting, and the comment saying "the same safety
// vetting" is what made that look complete. A tar entry's link target names the
// file as the ARCHIVE spells it, so with --strip-components it has to be
// stripped exactly like the entry's own name — otherwise the link points at a
// path that was never created:
//
//	fetch: link .../build/graphviz-16.0.0/redhat/graphviz.spec.fedora.in   <- source, unstripped
//	            .../build/redhat/graphviz.spec.fedora.in                   <- target, stripped
//
// graphviz.org 16.0.0 failed its whole rebuild on that, before compiling a
// line. Every archive that carries a hard link and needs stripping hits it; the
// reason it is not more visible is that hard links in source tarballs are rare.
func extLinkSource(dest, linkname string, strip int) (string, error) {
	if path.IsAbs(linkname) || filepath.IsAbs(filepath.FromSlash(linkname)) {
		return "", fmt.Errorf("%w: link %q", ErrInsecurePath, linkname)
	}
	parts := stripComponents(linkname)
	if len(parts) <= strip {
		// The target is above the stripped root, so the file it names is not in
		// the extracted tree at all. Refusing names it; os.Link would fail with
		// a path nobody asked for.
		return "", fmt.Errorf("%w: link target %q is above the %d stripped component(s)", ErrInsecurePath, linkname, strip)
	}
	source, inside := extInside(dest, path.Join(parts[strip:]...))
	if !inside {
		return "", fmt.Errorf("%w: link %q", ErrInsecurePath, linkname)
	}
	return source, nil
}

// extSafeParents refuses a target whose path crosses an existing SYMLINK.
//
// extSafeTarget keeps an entry's NAME inside dest, lexically. That is not the
// same as keeping the WRITE inside dest: an earlier entry can make a
// directory component a symlink, and every later entry under it resolves
// through that link. The name passes, the write escapes.
//
//	a   -> /somewhere/else     (symlink entry)
//	a/b                        (regular entry)
//
// `dest/a/b` is lexically inside dest, MkdirAll FOLLOWS `a`, and the body
// lands in /somewhere/else/b. Measured before this existed: the probe found
// the payload outside dest, with Extract returning nil.
//
// This is the sibling of the leaf case fixed one release earlier, which
// unlinked a symlink standing where a regular file goes. That fix covered the
// LAST component only. A defect in an extractor rarely has just one.
//
// Refused rather than unlinked. A leaf can be replaced, because the archive
// says what belongs there; a directory component that is ALREADY a symlink
// says the archive contradicts itself, and rebuilding the path silently would
// discard whatever the link pointed at.
//
// This used to trim the raw `dest + "/"` off target: with a trailing slash,
// `/./`, `//` or a leading `./` the spellings disagreed, the first Lstat missed,
// and the function returned nil — the whole walk skipped, and every defence
// built on it with it. Now the path of target relative to dest is taken with
// filepath.Rel (which cleans both) and must be filepath.IsLocal; a target that
// is not under dest, or that IS dest, is a REFUSAL, never a pass: a check that
// cannot locate the path it is checking fails closed.
func extSafeParents(dest, target string) error {
	dest = filepath.Clean(dest)
	rel, rerr := filepath.Rel(dest, target)
	if rerr != nil || rel == "." || !filepath.IsLocal(rel) {
		return fmt.Errorf("%w: %q is not under the destination %q", ErrInsecurePath, target, dest)
	}
	parts := strings.Split(rel, string(filepath.Separator))
	cur := dest
	// Every component EXCEPT the last: the leaf is the caller's business, and
	// the regular-file branch replaces a symlink there on purpose.
	for _, p := range parts[:len(parts)-1] {
		cur = filepath.Join(cur, p)
		fi, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			// Not there yet: MkdirAll will create a real directory, and the
			// next entry under it sees that. Only ABSENCE passes; any other
			// failure (EACCES, ELOOP, ENOTDIR…) means we could not look.
			return nil
		}
		if errors.Is(err, syscall.ENOTDIR) {
			// A regular file where the archive wants a directory: a malformed
			// archive, not an attack. Reported as the plain error MkdirAll
			// would have given.
			// The *PathError names cur, which this message does not: unwrap
			// to the errno so the text names only target.
			return fmt.Errorf("artifact: cannot extract %q: %w", target, errors.Unwrap(err))
		}
		if err != nil {
			return fmt.Errorf("%w: cannot inspect %w", ErrInsecurePath, err)
		}
		// err == nil is not redundant with the refusal above: the symlink test
		// must not dereference a FileInfo that an Lstat failure left nil, so
		// that removing that refusal is a behaviour change an assertion sees,
		// not a crash.
		if err == nil && fi.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%w: %q crosses the symlink %q", ErrInsecurePath, target, cur)
		}
	}
	return nil
}

// extPermOr returns the permission bits of m, or fallback when m carries none
// (e.g. archive entries written without Unix modes).
func extPermOr(m, fallback fs.FileMode) fs.FileMode {
	if p := m.Perm(); p != 0 {
		return p
	}
	return fallback
}

// extCopyLink reproduces a hard-link entry as a copy, for a filesystem that
// refuses link(2). See the TypeLink branch for why a copy rather than a refusal
// or a symlink.
//
// The mode comes from the SOURCE file, not from the entry header: a hard link
// shares an inode, so it shares the permissions, and a tar hard-link header
// carries a mode that nothing on a real filesystem would have applied.
var extCopyLink = func(source, target string) error {
	// Lstat, not Stat: a source that is a symlink is refused, never followed,
	// and the io.LimitReader below caps the copy at the Lstat size.
	fi, err := os.Lstat(source)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: hard link source %q is not a regular file", ErrInsecurePath, source)
	}
	f, err := os.Open(source)
	if err != nil {
		return err
	}
	defer f.Close()
	return extWriteFile(target, extPermOr(fi.Mode(), 0o644), io.LimitReader(f, fi.Size()))
}

// extWriteFile creates target with perm and copies r into it.
func extWriteFile(target string, perm fs.FileMode, r io.Reader) error {
	f, err := extOpenFile(target, osWriteFlags, perm)
	if err != nil {
		return err
	}
	if _, err := extCopy(f, r); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// extRestoreTime stamps path with the archive's recorded modification time; a
// zero time (no record) is left as written.
func extRestoreTime(path string, mt time.Time) error {
	if mt.IsZero() {
		return nil
	}
	return extChtimes(path, mt, mt)
}

// stripComponents splits an archive member name the way `tar --strip-components`
// counts it: a leading "." IS a component.
//
// `path.Clean` removes it before the count, so N components off a `./`-prefixed
// archive strips N+1. That does not fail — it FLATTENS. `hdf5-2.2.0.tar.gz`
// ships `./hdf5-2.2.0/…` and its recipe says `strip-components: 2`; the
// top-level `CMakeLists.txt` was dropped and a subdirectory's namesake landed
// in its place, which cmake reported as
//
//	CMake Error at CMakeLists.txt:152 (TARGET_C_PROPERTIES):
//	  Unknown CMake command "TARGET_C_PROPERTIES".
//
// — line 152 of `testpar/CMakeLists.txt`, configured as if it were the root.
// Measured against GNU tar on a `./top/sub/f` archive: `--strip-components=2`
// yields `sub/f`, and this yielded `f`.
//
// Empty segments (from "//" or a trailing "/") are not components and are
// dropped; "." is kept.
func stripComponents(name string) []string {
	raw := strings.Split(name, "/")
	out := raw[:0]
	for _, p := range raw {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
