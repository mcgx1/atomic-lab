//go:build !windows && !linux

package evasion

import "context"

func platformClean(ctx context.Context, o CleanOptions) ([]string, map[string]string) {
	return nil, nil
}
