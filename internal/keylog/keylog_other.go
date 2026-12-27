//go:build !windows && !linux

package keylog

import (
	"context"
	"errors"
)

func platformRun(ctx context.Context, k *Keylogger) error {
	return errors.New("keylog: keyboard capture not implemented on this OS")
}
