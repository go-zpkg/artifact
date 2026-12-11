package artifact

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	orascontent "oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/errdef"
)

// A source mirror: the bytes an artifact was BUILT FROM, stored in a registry so a
// rebuild does not depend on an upstream host answering.
//
// This matters more than "upstream might go away". 57% of the pkgx pantry is
// built from GitHub `/archive/refs/tags/…` tarballs, which are GENERATED on
// request rather than stored: of 165 such URLs probed, not one advertises a
// Content-Length, because the object does not exist until someone asks. The
// compression pipeline behind them has changed before and every checksum in the
// ecosystem changed with it. A mirror of those is not a copy of anything — it is
// the first and only stored artefact those sources have ever had.
//
// Addressed by CONTENT, not by URL. `SourceTag` turns the sha256 the fetcher
// already computed into the tag, so the digest recorded in an artifact's SBOM IS
// the address of the bytes, and nothing has to be named twice or kept in step.
const (
	// MediaSourceLayer marks the stored archive. Deliberately codec-agnostic:
	// what is stored is the upstream bytes exactly as they arrived, whatever
	// they were compressed with, because changing a byte would change the digest
	// that is the whole point.
	//
	// ⛔ `vnd.go-zpkg.*`, not `vnd.pkgx.*`. Upstream pkgx defines no OCI
	// artifacts at all — it serves plain tarballs from dist.pkgx.dev — so
	// these names were minted by us inside a vendor namespace belonging to
	// somebody who never agreed to them. See oci.go for the measurement and
	// the read-compatibility rule.
	MediaSourceLayer = "application/vnd.go-zpkg.source.layer.v1"
	// ArtifactTypeSource marks a source manifest, so a registry listing can tell
	// these from artifacts.
	ArtifactTypeSource = "application/vnd.go-zpkg.source"
)

// AnnotationSourceURI records where the bytes came from. It is provenance,
// not an address: two URLs can serve the same bytes and the digest is what
// identifies them. Declared in annotations.go, read through Annotation().

// ErrSourceAbsent is returned by PullSource when the store has no such digest.
var ErrSourceAbsent = errors.New("artifact: source not in the mirror")

// SourceTag is the registry tag for a source digest. OCI tags cannot contain a
// colon, so `sha256:abcd…` becomes `sha256-abcd…` — the same substitution the
// referrers fallback uses.
func SourceTag(sha256hex string) string { return "sha256-" + sha256hex }

// PinTag is the registry tag recording WHICH digest a URL served.
//
// SourceTag addresses bytes; this addresses a *source*. The mirror is
// content-addressed, which is right for storage and useless for the question
// that matters on a rebuild: "is this the same tarball the last build got?"
// Nothing in the pkgx recipe format answers it — exactly one recipe of 904
// carries a `sha:` at all, and that one points at a `.sha256` served by the
// same host, so it detects corruption and not substitution.
//
// A URL is hashed rather than escaped because an OCI tag may hold only
// [A-Za-z0-9_.-], at most 128 characters, and a distributable URL has slashes,
// colons and percent-escapes and is routinely longer than that.
func PinTag(uri string) string {
	sum := sha256.Sum256([]byte(uri))
	return "url-" + hex.EncodeToString(sum[:])
}

// SourceDigest is the sha256 of data in lowercase hex, the form SourceTag takes
// and the form an artifact's SBOM records.
func SourceDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// PushSource stores one source archive under project:sha256-<digest>.
//
// Idempotent by construction: the tag IS the content, so re-pushing the same
// bytes writes the same manifest. uri is recorded as an annotation for whoever
// later asks where this came from.
func (c *OCIClient) PushSource(project string, data []byte, uri string) (ocispec.Descriptor, error) {
	ctx := context.Background()
	repo, err := c.repository(project)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	layerDesc := orascontent.NewDescriptorFromBytes(MediaSourceLayer, data)
	if err := pushIfAbsent(ctx, repo, layerDesc, data); err != nil {
		return ocispec.Descriptor{}, fmt.Errorf("push source layer: %w", err)
	}
	ann := map[string]string{ocispec.AnnotationCreated: "1970-01-01T00:00:00Z"}
	if uri != "" {
		ann[AnnotationSourceURI] = uri
	}
	manDesc, err := oras.PackManifest(ctx, repo, oras.PackManifestVersion1_1, ArtifactTypeSource,
		oras.PackManifestOptions{
			Layers:              []ocispec.Descriptor{layerDesc},
			ManifestAnnotations: ann,
		})
	if err != nil {
		return ocispec.Descriptor{}, fmt.Errorf("pack source manifest: %w", err)
	}
	if _, err := oras.Tag(ctx, repo, manDesc.Digest.String(), SourceTag(SourceDigest(data))); err != nil {
		return manDesc, fmt.Errorf("tag source manifest: %w", err)
	}
	// A second tag, by URL, so the store can later answer what this URL
	// served. It points at the SAME manifest: no extra blob, and the pin
	// cannot drift from the bytes it describes.
	//
	// This overwrites an existing pin on purpose. The decision about whether
	// the digest MAY change belongs to the caller, which checks PinnedDigest
	// before pushing; a store that refused here would make a legitimate
	// version bump unstorable.
	if uri != "" {
		if _, err := oras.Tag(ctx, repo, manDesc.Digest.String(), PinTag(uri)); err != nil {
			return manDesc, fmt.Errorf("tag source url: %w", err)
		}
	}
	return manDesc, nil
}

// PinnedDigest returns the sha256 the store last recorded for a URL, or
// ErrSourceAbsent when it has never seen it.
//
// This is the read half of trust-on-first-use. The first fetch of a URL
// records what it served; every later fetch compares. It does not make an
// upstream trustworthy — it makes a CHANGE visible, which is the part nobody
// had.
//
// It reads the digest off the manifest's layer rather than parsing it out of
// the tag, so a pin can never claim a digest the stored bytes do not have.
func (c *OCIClient) PinnedDigest(project, uri string) (string, error) {
	ctx := context.Background()
	repo, err := c.repository(project)
	if err != nil {
		return "", err
	}
	manDesc, err := repo.Resolve(ctx, PinTag(uri))
	if err != nil {
		if errors.Is(err, errdef.ErrNotFound) {
			return "", fmt.Errorf("%w: %s %s", ErrSourceAbsent, project, uri)
		}
		return "", err
	}
	// The same manifest bound as PullSource.
	manBytes, err := readBounded(ctx, repo, manDesc, MaxSourceManifestBytes)
	if err != nil {
		return "", fmt.Errorf("pinned manifest for %s: %w", uri, err)
	}
	var man ocispec.Manifest
	if err := json.Unmarshal(manBytes, &man); err != nil {
		return "", fmt.Errorf("pinned manifest for %s: %w", uri, err)
	}
	if len(man.Layers) != 1 {
		return "", fmt.Errorf("pinned manifest for %s: %d layers, want 1", uri, len(man.Layers))
	}
	d := man.Layers[0].Digest
	if d.Algorithm() != "sha256" {
		return "", fmt.Errorf("pinned manifest for %s: layer digest is %s, want sha256", uri, d.Algorithm())
	}
	return d.Encoded(), nil
}

// PullSource fetches the archive stored for a sha256 digest, and VERIFIES that
// what came back hashes to it.
//
// The verification is not ceremony. A mirror exists so a rebuild need not trust
// the upstream host; trusting the mirror instead would move the problem rather
// than solve it. The digest is checked against the one the caller asked for, so
// a wrong or tampered blob is an error rather than a different build.
//
// It also bounds what a mirror can make the caller spend: a source layer that
// declares more than MaxSourceBytes, a negative size, or a body whose length
// differs from the declared size, is refused (ErrSourceTooLarge,
// ErrSourceBadSize, ErrSourceSizeMismatch). The result is still buffered whole;
// streaming to disk would change this signature and is tracked separately.
func (c *OCIClient) PullSource(project, sha256hex string) ([]byte, error) {
	ctx := context.Background()
	repo, err := c.repository(project)
	if err != nil {
		return nil, err
	}
	manDesc, err := repo.Resolve(ctx, SourceTag(sha256hex))
	if err != nil {
		if errors.Is(err, errdef.ErrNotFound) {
			return nil, fmt.Errorf("%w: %s %s", ErrSourceAbsent, project, sha256hex)
		}
		return nil, err
	}
	// readBounded refuses a manifest over the bound before fetching it.
	manBytes, err := readBounded(ctx, repo, manDesc, MaxSourceManifestBytes)
	if err != nil {
		return nil, fmt.Errorf("source manifest %s: %w", sha256hex, err)
	}
	layer, err := sourceLayer(sha256hex, manBytes, c.sourceLimit())
	if err != nil {
		return nil, err
	}
	data, err := readBounded(ctx, repo, layer, c.sourceLimit())
	if err != nil {
		return nil, fmt.Errorf("source %s: %w", sha256hex, err)
	}
	if got := SourceDigest(data); got != sha256hex {
		return nil, fmt.Errorf("source %s: mirror returned bytes hashing to %s", sha256hex, got)
	}
	return data, nil
}

// Refusals of PullSource that concern SIZE. All are resource bounds, not
// integrity checks (a wrong byte is refused by the digest, as before): a
// mirror is a third party, and what it declares or sends must not decide how
// much memory the caller spends.
var (
	// ErrSourceTooLarge: a descriptor (manifest or source layer) declares more
	// than MaxSourceManifestBytes / MaxSourceBytes. Refused BEFORE any byte of
	// the blob is requested.
	ErrSourceTooLarge = errors.New("artifact: source exceeds the size bound")
	// ErrSourceBadSize: a descriptor declares a negative size.
	ErrSourceBadSize = errors.New("artifact: source descriptor declares an impossible size")
	// ErrSourceSizeMismatch: the blob is longer or shorter than the size its
	// descriptor declared (OCI image-spec descriptor.md: content whose length
	// does not match "SHOULD NOT be trusted").
	ErrSourceSizeMismatch = errors.New("artifact: source length differs from its descriptor")
)

const (
	// MaxSourceBytes is the largest source archive PullSource accepts: 1 GiB.
	// The archive is held in memory (PullSource returns []byte), so the bound
	// is also a memory bound. Real sources are far below it: the largest a
	// recipe pulls are llvm-project / gcc / kernel-class tarballs, around
	// 100-250 MB compressed (not measured from the recipes: figures are the
	// published upstream sizes), so 1 GiB is 4x headroom over the largest known
	// and still refuses a mirror-sized lie. Raise it only together with
	// streaming (see the PullSource doc).
	MaxSourceBytes = 1 << 30
	// sourceFirstChunk caps the first buffer readBounded allocates (32 MiB,
	// the size oras' content.ReadAll starts at).
	sourceFirstChunk = 32 << 20
	// MaxSourceManifestBytes bounds the manifest JSON that names the layer: 4 MiB
	// (a one-layer manifest is under 1 KiB).
	MaxSourceManifestBytes = 4 << 20
)

func checkSourceSize(what string, size, max int64) error {
	if size < 0 {
		return fmt.Errorf("%w: %s size %d", ErrSourceBadSize, what, size)
	}
	if size > max {
		return fmt.Errorf("%w: %s declares %d bytes, maximum %d", ErrSourceTooLarge, what, size, max)
	}
	return nil
}

// sourceLayer parses a fetched source manifest and returns its one layer,
// already bounds-checked. Pure, so it can be fuzzed.
func sourceLayer(sha256hex string, manBytes []byte, max int64) (ocispec.Descriptor, error) {
	var man ocispec.Manifest
	if err := json.Unmarshal(manBytes, &man); err != nil {
		return ocispec.Descriptor{}, fmt.Errorf("source manifest %s: %w", sha256hex, err)
	}
	if len(man.Layers) != 1 {
		return ocispec.Descriptor{}, fmt.Errorf("source manifest %s: %d layers, want 1", sha256hex, len(man.Layers))
	}
	if err := checkSourceSize("layer", man.Layers[0].Size, max); err != nil {
		return ocispec.Descriptor{}, fmt.Errorf("source manifest %s: %w", sha256hex, err)
	}
	return man.Layers[0], nil
}

// readBounded reads exactly desc.Size bytes, and refuses anything else.
//
// The descriptor is checked against max FIRST, before the blob is requested or
// a byte is allocated, so the size check lives where the allocation is and
// cannot be bypassed by a caller. One further byte is probed after the
// declared length: a body longer than declared costs one byte past the
// declaration, never the body. A body that ends early, or breaks after the
// full length, is refused.
//
// Allocation follows the bytes that arrive, not the bytes declared: the buffer
// starts at min(desc.Size, sourceFirstChunk). A descriptor that lies upward
// (declares max, sends nothing or a short body) therefore costs one chunk,
// like oras' own reader. A layer up to sourceFirstChunk is a single exact
// allocation; a larger one, once the body has filled the first chunk, is
// moved into one buffer of exactly desc.Size (one copy of at most a chunk):
// the cost is desc.Size + one chunk, and a mirror must send a whole chunk of
// real bytes before it makes the client reserve the declared size.
func readBounded(ctx context.Context, f orascontent.Fetcher, desc ocispec.Descriptor, max int64) ([]byte, error) {
	// A bound above the platform int could let size overflow int below.
	max = min(max, math.MaxInt)
	if err := checkSourceSize("blob", desc.Size, max); err != nil {
		return nil, err
	}
	rc, err := f.Fetch(ctx, desc)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	// desc.Size <= max, and max is at most math.MaxInt (SetMaxSourceBytes), so
	// every size below fits an int on 32-bit targets too.
	size := int(desc.Size)
	data := make([]byte, min(size, sourceFirstChunk))
	n := 0
	for {
		m, err := io.ReadFull(rc, data[n:])
		n += m
		switch {
		case err == io.EOF || err == io.ErrUnexpectedEOF:
			return nil, fmt.Errorf("%w: descriptor says %d bytes, read %d", ErrSourceSizeMismatch, desc.Size, n)
		case err != nil:
			return nil, err
		}
		if n == size {
			break
		}
		// The first chunk is full and more is declared: allocate the declared
		// size once and copy at most one chunk.
		grown := make([]byte, size)
		copy(grown, data)
		data = grown
	}
	data = data[:size:size]
	var probe [1]byte
	m, err := io.ReadFull(rc, probe[:])
	switch {
	case m > 0:
		return nil, fmt.Errorf("%w: descriptor says %d bytes, body is longer", ErrSourceSizeMismatch, desc.Size)
	case err != io.EOF:
		return nil, err
	}
	return data, nil
}

// SetMaxSourceBytes overrides the largest source layer this client's
// PullSource accepts (default MaxSourceBytes). n must be positive; a value
// above the default is the caller's explicit choice to spend more memory.
func (c *OCIClient) SetMaxSourceBytes(n int64) error {
	if err := checkMaxSourceBytes(n, math.MaxInt); err != nil {
		return err
	}
	c.maxSource = n
	return nil
}

// checkMaxSourceBytes refuses a non-positive bound, and one above maxInt, the
// platform's largest int: where int is 32 bits a larger bound would let a
// descriptor reach make([]byte, size) and panic (runtime: makeslice: len out
// of range). maxInt is a parameter so a 64-bit test can exercise the 32-bit
// limit.
func checkMaxSourceBytes(n, maxInt int64) error {
	if n <= 0 {
		return fmt.Errorf("%w: maximum %d", ErrSourceBadSize, n)
	}
	if n > maxInt {
		return fmt.Errorf("%w: maximum %d exceeds this platform's largest buffer (%d)", ErrSourceBadSize, n, maxInt)
	}
	return nil
}

func (c *OCIClient) sourceLimit() int64 {
	if c.maxSource > 0 {
		return c.maxSource
	}
	return MaxSourceBytes
}

// HasSource reports whether the store already holds a digest, without fetching
// it — what a populate step asks before uploading megabytes for nothing.
func (c *OCIClient) HasSource(project, sha256hex string) (bool, error) {
	ctx := context.Background()
	repo, err := c.repository(project)
	if err != nil {
		return false, err
	}
	if _, err := repo.Resolve(ctx, SourceTag(sha256hex)); err != nil {
		if errors.Is(err, errdef.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}
