//go:build windows

package selfheal

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// lockByteOffset is where the byte-range lock is taken. The PID text at the
// start of the file stays outside the locked range so another process can
// read it while the lock is held (LockFileEx would otherwise block reads of
// the locked bytes).
const lockByteOffset = 1 << 20

// tryLockFile takes an exclusive non-blocking LockFileEx lock. The lock is
// released by unlockFile or when the handle is closed at process exit.
func tryLockFile(f *os.File) error {
	var ol windows.Overlapped
	ol.Offset = lockByteOffset
	err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ol)
	if err == nil {
		return nil
	}
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return errLockBusy
	}
	return err
}

func unlockFile(f *os.File) error {
	var ol windows.Overlapped
	ol.Offset = lockByteOffset
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ol)
}
