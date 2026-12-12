package artifact

import (
	"context"
	"fmt"
	"io"
	"math"
	"net/http"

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
	// MaxAttestationPayloadBytes bounds the single layer of an SBOM referrer
	// (or any referrer that is not a signature or provenance): 64 MiB. The OCI
	// specs set no limit for a blob; this is a chosen memory bound (SBOMs of
	// large images reach tens of MiB), not a measured one.
	MaxAttestationPayloadBytes = 64 << 20
	// MaxSignaturePayloadBytes bounds the layer of a signature or provenance
	// referrer: 2 MiB. A cosign simple-signing payload is a few hundred bytes
	// and an in-toto statement a few KiB to tens of KiB, so 2 MiB leaves two
	// orders of magnitude of headroom; up to MaxSignatures payloads are held at
	// once, so the worst case is 64 MiB instead of 2 GiB. Chosen, not measured.
	MaxSignaturePayloadBytes = 2 << 20
	// MaxHTTPArtifactBytes bounds an artifact tarball read whole from the
	// plain-HTTP dist path: 2 GiB (llvm.org, the largest package, is ~1.7 GiB).
	// Chosen, not measured.
	MaxHTTPArtifactBytes = 2 << 30
)

// payloadCap is the bound for the layer of a referrer of the given artifact
// type: signatures and provenance are small documents, anything else (an SBOM)
// may be large.
func payloadCap(artifactType string) int64 {
	switch artifactType {
	case ArtifactTypeSignature, ArtifactTypeProvenance:
		return MaxSignaturePayloadBytes
	}
	return MaxAttestationPayloadBytes
}

// openedBody adapts a body FetchReference already opened to the Fetcher that
// fetchVerified takes, so a tag manifest goes through the same bound, exact-length
// and digest checks as every other read: one implementation.
type openedBody struct{ rc io.ReadCloser }

func (o openedBody) Fetch(context.Context, ocispec.Descriptor) (io.ReadCloser, error) {
	return o.rc, nil
}

// readTagManifest reads the body FetchReference returned for a tag, at most
// MaxManifestBytes, verified against desc. It closes rc. oras' own ReadAll
// grows its buffer with whatever the registry sends, and MaxMetadataBytes does
// not apply to FetchReference.
func readTagManifest(ctx context.Context, rc io.ReadCloser, desc ocispec.Descriptor) ([]byte, error) {
	defer rc.Close()
	return fetchVerified(ctx, openedBody{rc}, desc, MaxManifestBytes)
}

// readHTTPBody reads a plain-HTTP response body, at most max bytes: a declared
// Content-Length above max is refused before a byte is read, and a body that
// turns out longer than max (no or false Content-Length) costs max+1 bytes, not
// the body. The refusal is ErrSourceTooLarge.
func readHTTPBody(resp *http.Response, max int64) ([]byte, error) {
	max = min(max, math.MaxInt-1)
	if resp.ContentLength > max {
		return nil, fmt.Errorf("%w: response declares %d bytes, maximum %d", ErrSourceTooLarge, resp.ContentLength, max)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%w: response body exceeds %d bytes", ErrSourceTooLarge, max)
	}
	return b, nil
}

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
