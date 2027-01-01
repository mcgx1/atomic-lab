//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package selfheal

import (
	"errors"
	"os"
	"syscall"
)

// tryLockFile takes a non-blocking exclusive flock(2) on f. The lock is held
// until unlockFile or process exit (including SIGKILL), which makes it safe
// against stale PID files. Go opens files with O_CLOEXEC, so a supervised
// child does not inherit the lock.
func tryLockFile(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err == nil {
		return nil
	}
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
		return errLockBusy
	}
	return err
}

func unlockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
