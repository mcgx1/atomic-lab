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
// never touches disk. The memfd is created MFD_CLOEXEC so the payload does not
// inherit it, and is sealed (WRITE|GROW|SHRINK|SEAL) after the image is
// written so neither the payload nor a child can modify the executable image.
// Falls back to an unlinked temp file when memfd_create or sealing is
// unavailable (old kernel or seccomp policy).
//
// The payload environment is filtered to remove ALPK_* secrets and argv[0] is
// the requested payload name. Note: Linux resets comm at execve time to the
// basename of the exec path ("/proc/self/fd/N" -> "N"); the loader cannot set
// the payload's comm after exec. The memfd name is set so /proc/self/exe shows
// /memfd:<name>.
func runPayload(payload []byte) error {
	argv := append([]string(nil), os.Args...)
	env := filterPackEnv(os.Environ())
	name := processName(os.Args[0])
	if fd, err := unix.MemfdCreate(name, unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING); err == nil {
		ok := writeAllFD(fd, payload) == nil && unix.Fchmod(fd, 0o700) == nil
		if ok {
			seals := unix.F_SEAL_SEAL | unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE
			if _, serr := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, seals); serr != nil {
				ok = false
			}
		}
		if ok {
			// unix.Exec only returns on failure.
			err = unix.Exec(fmt.Sprintf("/proc/self/fd/%d", fd), argv, env)
		}
		_ = unix.Close(fd)
		if ok && err == nil {
			return nil
		}
	}
	pattern := ".alpk-*"
	if name != "" {
		pattern = "." + name + "-*"
	}
	f, err := os.CreateTemp("", pattern)
	if err != nil {
		return err
	}
	tempName := f.Name()
	if _, err := f.Write(payload); err != nil {
		f.Close()
		os.Remove(tempName)
		return err
	}
	if err := f.Chmod(0o700); err != nil {
		f.Close()
		os.Remove(tempName)
		return err
	}
	fd := int(f.Fd())
	// Unlink while keeping the fd open; /proc/self/fd still resolves the inode.
	_ = os.Remove(tempName)
	err = unix.Exec(fmt.Sprintf("/proc/self/fd/%d", fd), argv, env)
	_ = f.Close()
	return err
}
