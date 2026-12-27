//go:build !windows

package stealer

import "context"

func (h *harvester) harvestWindowsCredentials(ctx context.Context) {}
