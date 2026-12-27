//go:build linux

package evasion

import (
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// masqueradePlatform sets the thread name (/proc/self/comm) via prctl and
// rewrites argv strings so `ps` shows the chosen disguise.
func masqueradePlatform(name string) error {
	if len(name) > 15 {
		name = name[:15]
	}
	buf := make([]byte, 16)
	copy(buf, name)
	if _, _, errno := unix.RawSyscall6(unix.SYS_PRCTL, unix.PR_SET_NAME, uintptr(unsafe.Pointer(&buf[0])), 0, 0, 0, 0); errno != 0 {
		return errno
	}
	for i := range os.Args {
		os.Args[i] = name
	}
	return nil
}
