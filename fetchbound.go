package artifact

import (
	"context"
	"fmt"

	orascontent "oras.land/oras-go/v2/content"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

const (
	// MaxManifestBytes bounds every manifest, index and referrer manifest read
	// from a registry: 4 MiB. The OCI distribution-spec (spec.md, "Push" section:
	// "Client and registry implementations SHOULD expect to be able to support
	// manifest pushes of at least 4 megabytes") makes 4 MB the size every
	// conforming registry must carry, so a manifest above it is not one a
	// registry is required to serve: refusing it costs no honest artifact.
	// Same value as MaxSourceManifestBytes.
	MaxManifestBytes = MaxSourceManifestBytes
	// MaxAttestationPayloadBytes bounds the single layer of a referrer manifest
	// (a cosign simple-signing document, an in-toto provenance statement, an
	// SBOM): 64 MiB. The OCI specs set no limit for a blob; this is a chosen
	// memory bound (signatures and provenance are a few KiB, SBOMs of large
	// images reach tens of MiB), not a measured one.
	MaxAttestationPayloadBytes = 64 << 20
)

// fetchVerified is orascontent.FetchAll with a ceiling: the descriptor is
// checked against max BEFORE the blob is requested (readBounded: ErrSourceTooLarge,
// ErrSourceBadSize), the body must be exactly the declared size
// (ErrSourceSizeMismatch), and the bytes must hash to the descriptor's digest,
// which FetchAll also verified. readBounded is reused, not duplicated: its
// semantics (refuse on declared size, exact length) are what a registry read
// needs; only the digest check is added here because source blobs are verified
// by the caller against a digest of their own.
func fetchVerified(ctx context.Context, f orascontent.Fetcher, desc ocispec.Descriptor, max int64) ([]byte, error) {
	if err := desc.Digest.Validate(); err != nil {
		return nil, fmt.Errorf("descriptor digest %q: %w", desc.Digest, err)
	}
	data, err := readBounded(ctx, f, desc, max)
	if err != nil {
		return nil, err
	}
	if got := desc.Digest.Algorithm().FromBytes(data); got != desc.Digest {
		return nil, fmt.Errorf("artifact: content hashes to %s, descriptor says %s", got, desc.Digest)
	}
	return data, nil
}
