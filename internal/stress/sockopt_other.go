//go:build !windows && !linux

package stress

import "errors"

func recvBufSupported() bool { return false }

func setRecvBuf(fd uintptr, n int) error {
	return errors.New("stress: SO_RCVBUF is unsupported on this platform")
}
