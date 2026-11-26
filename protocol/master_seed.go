package protocol

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	masterseed "github.com/bsv8/MasterSeed"
)

// MasterSeedHash computes the MasterSeed Seed Hash of exact complete-file
// bytes using the official MasterSeed SDK.
func MasterSeedHash(data []byte) (Digest, error) {
	return MasterSeedHashContext(context.Background(), data)
}

// MasterSeedHashContext is MasterSeedHash with context cancellation.
func MasterSeedHashContext(ctx context.Context, data []byte) (Digest, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Digest{}, NewError(ErrorCancelled, err)
	}
	info, err := masterseed.CreateSeed(ctx, bytes.NewReader(data), io.Discard)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || masterseed.IsCode(err, masterseed.Aborted) {
			return Digest{}, NewError(ErrorCancelled, err)
		}
		return Digest{}, NewError(ErrorSeedHashFailure, fmt.Errorf("MasterSeed Seed Hash calculation failed: %w", err))
	}
	return NewDigest(info.SeedHash.Bytes())
}
