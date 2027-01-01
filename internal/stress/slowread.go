package stress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"atomic-lab/internal/propagation"
)

const (
	slowReadDefaultInterval = time.Second
	slowReadMinInterval     = 100 * time.Millisecond
	slowReadMaxInterval     = time.Minute
	slowReadMaxBytes        = 256
	slowReadMaxHeader       = 32 << 10
	slowReadMinRecvBuf      = 1024
	slowReadMaxRecvBuf      = 4 << 20
)

var errSlowReadHeaderTooLarge = errors.New("stress: slowread response header exceeds 32KiB")

type slowReadTarget struct {
	addr    string
	host    string
	request string
	head    []byte
}

func validateSlowReadURL(raw string, scope *propagation.Scope) (slowReadTarget, error) {
	var out slowReadTarget
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return out, fmt.Errorf("stress: invalid slowread URL %q", raw)
	}
	if u.Scheme != "http" {
		return out, fmt.Errorf("stress: slowread currently supports http:// URLs only (got %q)", u.Scheme)
	}
	if u.User != nil || u.Hostname() == "" {
		return out, fmt.Errorf("stress: invalid slowread URL %q", raw)
	}
	port, err := scopePortForURL(u)
	if err != nil {
		return out, fmt.Errorf("stress: invalid slowread URL %q: %w", raw, err)
	}
	if err := scope.Check(propagation.Target{Address: u.Hostname(), Port: port, Protocol: "http"}); err != nil {
		return out, fmt.Errorf("%w: %s", ErrOutOfScope, raw)
	}
	requestURI := u.RequestURI()
	if requestURI == "" {
		requestURI = "/"
	}
	out.addr = net.JoinHostPort(u.Hostname(), strconv.Itoa(port))
	out.host = u.Host
	out.request = requestURI
	out.head = []byte(fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: atomic-lab/1\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: keep-alive\r\n\r\n",
		requestURI, u.Host,
	))
	return out, nil
}

func readSlowReadHeader(conn net.Conn, ctx context.Context, timeout time.Duration) (extra []byte, total int, err error) {
	_ = conn.SetReadDeadline(writeDeadline(ctx, timeout))
	buf := make([]byte, 512)
	header := make([]byte, 0, 1024)
	delim := []byte("\r\n\r\n")
	for {
		n, readErr := conn.Read(buf)
		total += n
		if n > 0 {
			header = append(header, buf[:n]...)
			if len(header) > slowReadMaxHeader {
				return nil, total, errSlowReadHeaderTooLarge
			}
			if idx := bytes.Index(header, delim); idx >= 0 {
				extra = append([]byte(nil), header[idx+len(delim):]...)
				return extra, total, nil
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil, total, io.ErrUnexpectedEOF
			}
			return nil, total, readErr
		}
	}
}

// runSlowRead sends one HTTP/1.1 GET over plain TCP, reads a bounded response
// head, then holds the connection while deliberately not reading the body (or
// reading only a tiny amount at a slow configured interval). One worker holds
// at most one connection and MaxRequests counts connection attempts.
func runSlowRead(ctx context.Context, cfg VectorConfig) (VectorStats, error) {
	if cfg.Scope == nil {
		return VectorStats{}, ErrScopeRequired
	}
	if cfg.SlowReadBytes < 0 || cfg.SlowReadBytes > slowReadMaxBytes {
		return VectorStats{}, fmt.Errorf("stress: slow_read_bytes %d outside 0..%d", cfg.SlowReadBytes, slowReadMaxBytes)
	}
	if cfg.SlowReadRecvBuf < 0 || (cfg.SlowReadRecvBuf != 0 && (cfg.SlowReadRecvBuf < slowReadMinRecvBuf || cfg.SlowReadRecvBuf > slowReadMaxRecvBuf)) {
		return VectorStats{}, fmt.Errorf("stress: slow_read_recv_buf %d outside 0 or %d..%d", cfg.SlowReadRecvBuf, slowReadMinRecvBuf, slowReadMaxRecvBuf)
	}
	if cfg.SlowReadRecvBuf > 0 && !recvBufSupported() {
		return VectorStats{}, errors.New("stress: slow_read_recv_buf is unsupported on this platform")
	}
	interval := cfg.SlowReadInterval
	if interval == 0 {
		interval = slowReadDefaultInterval
	}
	if interval < slowReadMinInterval || interval > slowReadMaxInterval {
		return VectorStats{}, fmt.Errorf("stress: slow_read_interval %v outside %v..%v", interval, slowReadMinInterval, slowReadMaxInterval)
	}
	if len(cfg.URLs) == 0 {
		return VectorStats{}, errors.New("stress: slowread requires URLs")
	}
	targets := make([]slowReadTarget, 0, len(cfg.URLs))
	for _, raw := range cfg.URLs {
		t, err := validateSlowReadURL(raw, cfg.Scope)
		if err != nil {
			return VectorStats{}, err
		}
		targets = append(targets, t)
	}

	limiter := newRateLimiter(cfg.RateLimit)
	runCtx, cancel := context.WithTimeout(ctx, cfg.Duration)
	defer cancel()
	start := time.Now()
	var attempts, sent, bytesSent, bytesReadTotal, errCount, timeouts atomic.Int64
	var connectionsOpened, active, peakActive atomic.Int64
	var next atomic.Uint64
	var wg sync.WaitGroup
	dialer := net.Dialer{Timeout: cfg.Timeout}
	if cfg.SlowReadRecvBuf > 0 {
		bufSize := cfg.SlowReadRecvBuf
		dialer.Control = func(network, address string, raw syscall.RawConn) error {
			var setErr error
			if err := raw.Control(func(fd uintptr) {
				setErr = setRecvBuf(fd, bufSize)
			}); err != nil {
				return err
			}
			return setErr
		}
	}

	for w := 0; w < cfg.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if runCtx.Err() != nil {
					return
				}
				if !limiter.wait(runCtx) {
					return
				}
				if !reserve(&attempts, cfg.MaxRequests) {
					return
				}
				tgt := targets[int(next.Add(1)-1)%len(targets)]
				conn, err := dialer.DialContext(runCtx, "tcp", tgt.addr)
				if err != nil {
					if localStop(runCtx, err) {
						return
					}
					errCount.Add(1)
					if isTimeoutError(err) {
						timeouts.Add(1)
					}
					continue
				}
				connectionsOpened.Add(1)
				cur := active.Add(1)
				observePeak(&peakActive, cur)
				stop := context.AfterFunc(runCtx, func() {
					_ = conn.SetDeadline(time.Now())
				})
				cleanup := func() {
					stop()
					_ = conn.Close()
					active.Add(-1)
				}

				_ = conn.SetWriteDeadline(writeDeadline(runCtx, cfg.Timeout))
				n, writeErr := conn.Write(tgt.head)
				if n > 0 {
					bytesSent.Add(int64(n))
				}
				if writeErr != nil || n != len(tgt.head) {
					if !localStop(runCtx, writeErr) {
						errCount.Add(1)
						if isTimeoutError(writeErr) {
							timeouts.Add(1)
						}
					}
					cleanup()
					if localStop(runCtx, writeErr) {
						return
					}
					continue
				}
				sent.Add(1)

				extra, readN, headErr := readSlowReadHeader(conn, runCtx, cfg.Timeout)
				if readN > 0 {
					bytesReadTotal.Add(int64(readN))
				}
				if headErr != nil {
					if !localStop(runCtx, headErr) {
						errCount.Add(1)
						if isTimeoutError(headErr) {
							timeouts.Add(1)
						}
					}
					cleanup()
					if localStop(runCtx, headErr) {
						return
					}
					continue
				}
				_ = conn.SetReadDeadline(time.Time{})

				if cfg.SlowReadBytes == 0 {
					<-runCtx.Done()
				} else {
					ticker := time.NewTicker(interval)
					scratch := make([]byte, cfg.SlowReadBytes)
				readLoop:
					for {
						select {
						case <-runCtx.Done():
							break readLoop
						case <-ticker.C:
							if len(extra) > 0 {
								take := len(extra)
								if take > len(scratch) {
									take = len(scratch)
								}
								extra = extra[take:]
								continue
							}
							rn, readErr := conn.Read(scratch)
							if rn > 0 {
								bytesReadTotal.Add(int64(rn))
							}
							if readErr != nil {
								if !localStop(runCtx, readErr) && !errors.Is(readErr, io.EOF) {
									errCount.Add(1)
									if isTimeoutError(readErr) {
										timeouts.Add(1)
									}
								}
								break readLoop
							}
						}
					}
					ticker.Stop()
				}
				cleanup()
				if localStop(runCtx, nil) {
					return
				}
			}
		}()
	}
	wg.Wait()
	return VectorStats{
		Vector:            "slowread",
		Attempts:          attempts.Load(),
		Sent:              sent.Load(),
		Bytes:             bytesSent.Load(),
		Errors:            errCount.Load(),
		DurationMs:        time.Since(start).Milliseconds(),
		ConnectionsOpened: connectionsOpened.Load(),
		PeakActive:        peakActive.Load(),
		Timeouts:          timeouts.Load(),
		BytesRead:         bytesReadTotal.Load(),
	}, nil
}
