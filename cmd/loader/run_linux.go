//go:build linux

package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func writeAllFD(fd int, data []byte) error {
	for len(data) > 0 {
		n, err := unix.Write(fd, data)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return err
		}
		data = data[n:]
	}
	return nil
}

// runPayload executes the decrypted ELF from an anonymous memfd: the payload
// never touches disk. Falls back to an unlinked temp file when memfd_create
// is unavailable (old kernel or seccomp policy).
func runPayload(payload []byte) error {
	argv := append([]string{os.Args[0]}, os.Args[1:]...)
	if fd, err := unix.MemfdCreate("", 0); err == nil {
		ok := writeAllFD(fd, payload) == nil && unix.Fchmod(fd, 0o700) == nil
		if ok {
			// unix.Exec only returns on failure.
			err = unix.Exec(fmt.Sprintf("/proc/self/fd/%d", fd), argv, os.Environ())
		}
		_ = unix.Close(fd)
		if ok && err == nil {
			return nil
		}
	}
	f, err := os.CreateTemp("", ".alpk-*")
	if err != nil {
		return err
	}
	name := f.Name()
	if _, err := f.Write(payload); err != nil {
		f.Close()
		os.Remove(name)
		return err
	}
	if err := f.Chmod(0o700); err != nil {
		f.Close()
		os.Remove(name)
		return err
	}
	fd := int(f.Fd())
	// Unlink while keeping the fd open; /proc/self/fd still resolves the inode.
	_ = os.Remove(name)
	err = unix.Exec(fmt.Sprintf("/proc/self/fd/%d", fd), argv, os.Environ())
	_ = f.Close()
	return err
}
