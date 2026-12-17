package internal

import (
	"fmt"
	"io"

	"github.com/cdot65/prisma-airs-go/aisec"
)

// Package-level response size bounds default to the public constants and may be
// overridden by internal tests to verify overflow handling without large allocations.
var (
	maxResponseBytes  int64 = aisec.DefaultMaxResponseBytes
	maxErrorBodyBytes int64 = aisec.DefaultMaxErrorBodyBytes
)

// readBoundedBody reads up to limit bytes from r and returns a typed SDK error
// if r yields more than limit bytes.
func readBoundedBody(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, aisec.WrapError("failed to read response body", aisec.AISecSDKInternalError, err)
	}
	if int64(len(data)) > limit {
		return nil, aisec.NewAISecSDKError(
			fmt.Sprintf("response body exceeded limit of %d bytes", limit),
			aisec.AISecSDKInternalError,
		)
	}
	return data, nil
}

// ReadBoundedResponse reads up to DefaultMaxResponseBytes from r and returns a typed
// SDK error if the body exceeds the configured limit.
func ReadBoundedResponse(r io.Reader) ([]byte, error) {
	return readBoundedBody(r, maxResponseBytes)
}

// readBoundedErrorBody reads at most limit bytes of an error body so oversized
// server error responses cannot exhaust memory.
func readBoundedErrorBody(r io.Reader, limit int64) []byte {
	data, _ := io.ReadAll(io.LimitReader(r, limit))
	return data
}

// drainBounded discards at most maxErrorBodyBytes before closing a response body
// so keep-alive connections can be reused without unbounded reads.
func drainBounded(r io.Reader) {
	_, _ = io.CopyN(io.Discard, r, maxErrorBodyBytes)
}
