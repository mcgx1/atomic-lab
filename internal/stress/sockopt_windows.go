//go:build windows

package stress

import "golang.org/x/sys/windows"

func recvBufSupported() bool { return true }

func setRecvBuf(fd uintptr, n int) error {
	return windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_RCVBUF, n)
}
