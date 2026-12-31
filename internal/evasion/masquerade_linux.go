//go:build linux

package evasion

import (
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// origArgv holds string headers pointing at the kernel-provided argv memory
// (arg_start..arg_end). Go's runtime builds os.Args with gostringnocopy, so
// these strings alias that memory; capturing them at package init keeps the
// pointers valid even after a previous call reassigned os.Args.
var origArgv = append([]string(nil), os.Args...)

// masqueradePlatform sets the thread name (/proc/self/comm) via prctl and
// overwrites the original argv memory in place, so /proc/self/cmdline and
// `ps` actually show the chosen disguise (reassigning os.Args alone does not).
// Names longer than the original argv entry are truncated to that entry's
// length; shorter names have the remainder of the entry zeroed so no tail of
// the old command line leaks.
func masqueradePlatform(name string) error {
	comm := name
	if len(comm) > 15 {
		comm = comm[:15]
	}
	buf := make([]byte, 16)
	copy(buf, comm)
	if _, _, errno := unix.RawSyscall6(unix.SYS_PRCTL, unix.PR_SET_NAME, uintptr(unsafe.Pointer(&buf[0])), 0, 0, 0, 0); errno != 0 {
		return errno
	}
	for _, orig := range origArgv {
		if len(orig) == 0 {
			continue
		}
		p := unsafe.StringData(orig)
		if p == nil {
			continue
		}
		mem := unsafe.Slice(p, len(orig))
		for j := range mem {
			if j < len(name) {
				mem[j] = name[j]
			} else {
				mem[j] = 0
			}
		}
	}
	for i := range os.Args {
		os.Args[i] = name
	}
	return nil
}
