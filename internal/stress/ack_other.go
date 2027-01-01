//go:build !linux

package stress

import "context"

func runACK(context.Context, VectorConfig) (VectorStats, error) {
	return VectorStats{}, ErrRawSocket
}
