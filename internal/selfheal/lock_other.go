//go:build !windows && !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package selfheal

import (
	"errors"
	"os"
)

// Fallback for platforms without flock/LockFileEx: an exclusive-create PID
// file. Stale files are not detected here; these platforms are not agent
// targets.
func tryLockFile(f *os.File) error {
	return errors.New("selfheal: file locking unsupported on this platform")
}

func unlockFile(f *os.File) error { return nil }
