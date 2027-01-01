//go:build linux

package stress

import "golang.org/x/sys/unix"

func recvBufSupported() bool { return true }

func setRecvBuf(fd uintptr, n int) error {
	return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, n)
}
