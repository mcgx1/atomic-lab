//go:build !linux

package stress

import (
	"context"
	"errors"
)

// ErrRawSocket is returned when raw SYN sockets cannot be used on this OS.
var ErrRawSocket = errors.New("stress: raw socket unavailable")

func runSYN(ctx context.Context, cfg VectorConfig) (VectorStats, error) {
	return VectorStats{}, ErrRawSocket
}
