package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

const (
	defaultListenAddr = "127.0.0.1:48101"
	maxCredentialLen  = 255
)

func validCredential(b []byte) bool {
	for _, c := range b {
		if c <= 0x20 || c == 0x7f || c == ':' {
			return false
		}
	}
	return true
}

func readXBytes(conn net.Conn, amount int) ([]byte, error) {
	if amount < 0 || amount > maxCredentialLen {
		return nil, errors.New("invalid read length")
	}
	buf := make([]byte, amount)
	if amount == 0 {
		return buf, nil
	}
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func handleConnection(conn net.Conn, timeout time.Duration, out *sync.Mutex) {
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return
	}

	bufChk, err := readXBytes(conn, 1)
	if err != nil {
		return
	}

	var ipBuf []byte
	var port uint16
	if bufChk[0] == 0 {
		ipBuf, err = readXBytes(conn, 4)
		if err != nil {
			return
		}
		portBuf, err := readXBytes(conn, 2)
		if err != nil {
			return
		}
		port = binary.BigEndian.Uint16(portBuf)
	} else {
		rest, err := readXBytes(conn, 3)
		if err != nil {
			return
		}
		ipBuf = append(bufChk, rest...)
		port = 23
	}
	if port == 0 {
		return
	}

	uLenBuf, err := readXBytes(conn, 1)
	if err != nil {
		return
	}
	username, err := readXBytes(conn, int(uLenBuf[0]))
	if err != nil {
		return
	}

	pLenBuf, err := readXBytes(conn, 1)
	if err != nil {
		return
	}
	password, err := readXBytes(conn, int(pLenBuf[0]))
	if err != nil {
		return
	}

	// Keep the line-oriented loader protocol unambiguous: credentials with
	// whitespace, CR/LF, NUL, or ':' would inject extra fields or lines.
	if !validCredential(username) || !validCredential(password) {
		return
	}

	ip := net.IP(ipBuf)
	if ip.To4() == nil {
		return
	}

	out.Lock()
	_, _ = fmt.Fprintf(os.Stdout, "%s:%d %s:%s\n", ip.String(), port, username, password)
	out.Unlock()
}

func run() error {
	listenAddr := flag.String("listen", defaultListenAddr, "TCP listen address (default loopback)")
	maxConns := flag.Int("max-conns", 256, "maximum concurrent scanner connections")
	timeout := flag.Duration("timeout", 10*time.Second, "per-connection read deadline")
	flag.Parse()

	if *maxConns < 1 || *maxConns > 4096 {
		return errors.New("-max-conns must be in the range 1..4096")
	}
	if *timeout <= 0 || *timeout > 5*time.Minute {
		return errors.New("-timeout must be greater than 0 and at most 5m")
	}

	listener, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		return err
	}
	defer listener.Close()

	fmt.Fprintf(os.Stderr, "scanListen: listening on %s\n", listener.Addr())
	sem := make(chan struct{}, *maxConns)
	var outMu sync.Mutex
	backoff := 50 * time.Millisecond

	for {
		conn, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			time.Sleep(backoff)
			if backoff < 2*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 50 * time.Millisecond

		select {
		case sem <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-sem }()
				handleConnection(c, *timeout, &outMu)
			}(conn)
		default:
			// Bound goroutines and file descriptors under a scanner burst.
			_ = conn.Close()
		}
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "scanListen: %v\n", err)
		os.Exit(1)
	}
}
