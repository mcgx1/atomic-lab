package stress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const maxTLSCAPEM = 1 << 20

type countingConn struct {
	net.Conn
	wrote atomic.Bool
	bytes atomic.Int64
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.wrote.Store(true)
		c.bytes.Add(int64(n))
	}
	return n, err
}

type cancelAfterFirstWriteConn struct {
	net.Conn
	once   sync.Once
	cancel context.CancelFunc
}

func (c *cancelAfterFirstWriteConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.once.Do(c.cancel)
	}
	return n, err
}

func validateALPN(protos []string) error {
	if len(protos) > 8 {
		return fmt.Errorf("stress: tls_alpn has %d entries, max 8", len(protos))
	}
	total := 0
	for _, p := range protos {
		if len(p) < 1 || len(p) > 255 {
			return fmt.Errorf("stress: tls_alpn entry %q length outside 1..255", p)
		}
		total += len(p)
		if total > 1024 {
			return fmt.Errorf("stress: tls_alpn total length exceeds 1024")
		}
		for i := 0; i < len(p); i++ {
			if p[i] < 0x20 || p[i] > 0x7e {
				return fmt.Errorf("stress: tls_alpn entry contains non-printable byte 0x%02x", p[i])
			}
		}
	}
	return nil
}

func validateTLSServerName(name string) error {
	if name == "" {
		return nil
	}
	if len(name) > 253 {
		return fmt.Errorf("stress: tls_server_name exceeds 253 bytes")
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if b <= 0x20 || b >= 0x7f || b == '/' || b == '\\' {
			return fmt.Errorf("stress: tls_server_name contains invalid byte 0x%02x", b)
		}
	}
	return nil
}

func loadTLSRoots(file string) (*x509.CertPool, error) {
	if file == "" {
		return nil, nil
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("stress: read tls_ca_file: %w", err)
	}
	if len(data) > maxTLSCAPEM {
		return nil, fmt.Errorf("stress: tls_ca_file exceeds %d bytes", maxTLSCAPEM)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("stress: tls_ca_file contains no usable PEM certificate")
	}
	return pool, nil
}

type tlsTarget struct {
	addr       string
	serverName string
}

// runTLSHandshake opens a fresh TCP connection per attempt and performs a
// complete TLS handshake (default), or aborts immediately after the first
// successful handshake write (ClientHello). It never sends HTTP data and never
// disables certificate verification. TLS 1.2 is the minimum version; session
// resumption is not configured, so full mode exercises a fresh handshake.
func runTLSHandshake(ctx context.Context, cfg VectorConfig) (VectorStats, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.TLSHandshakeMode))
	if mode == "" {
		mode = "full"
	}
	if mode != "full" && mode != "clienthello" {
		return VectorStats{}, fmt.Errorf("stress: unsupported tls_handshake_mode %q", cfg.TLSHandshakeMode)
	}
	if err := validateALPN(cfg.TLSALPN); err != nil {
		return VectorStats{}, err
	}
	if err := validateTLSServerName(cfg.TLSServerName); err != nil {
		return VectorStats{}, err
	}
	roots, err := loadTLSRoots(cfg.TLSCAFile)
	if err != nil {
		return VectorStats{}, err
	}
	baseTLS := &tls.Config{
		RootCAs:    roots,
		NextProtos: append([]string(nil), cfg.TLSALPN...),
		MinVersion: tls.VersionTLS12,
	}
	if cfg.TLSServerName != "" {
		baseTLS.ServerName = cfg.TLSServerName
	}
	targets := make([]tlsTarget, 0, len(cfg.Targets))
	for _, raw := range cfg.Targets {
		a, err := net.ResolveTCPAddr("tcp", raw)
		if err != nil {
			return VectorStats{}, err
		}
		name := a.IP.String()
		if cfg.TLSServerName != "" {
			name = cfg.TLSServerName
		}
		targets = append(targets, tlsTarget{addr: a.String(), serverName: name})
	}

	limiter := newRateLimiter(cfg.RateLimit)
	runCtx, cancel := context.WithTimeout(ctx, cfg.Duration)
	defer cancel()
	start := time.Now()
	var attempts, sent, bytesSent, errCount, timeouts atomic.Int64
	var handshakesOK, handshakesFailed, connectionsOpened, active, peakActive atomic.Int64
	var next atomic.Uint64
	var wg sync.WaitGroup
	dialer := net.Dialer{Timeout: cfg.Timeout}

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
				raw, err := dialer.DialContext(runCtx, "tcp", tgt.addr)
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
					_ = raw.SetDeadline(time.Now())
				})
				counted := &countingConn{Conn: raw}
				tlsCfg := baseTLS.Clone()
				tlsCfg.ServerName = tgt.serverName
				_ = raw.SetDeadline(writeDeadline(runCtx, cfg.Timeout))

				hctx, hcancel := context.WithTimeout(runCtx, cfg.Timeout)
				var handshakeErr error
				if mode == "clienthello" {
					wrapped := &cancelAfterFirstWriteConn{Conn: counted, cancel: hcancel}
					tlsConn := tls.Client(wrapped, tlsCfg)
					handshakeErr = tlsConn.HandshakeContext(hctx)
					hcancel()
					if counted.wrote.Load() {
						// The first handshake write (ClientHello) succeeded;
						// cancellation here is intentional, not a target error.
						sent.Add(1)
					} else if handshakeErr != nil && !localStop(runCtx, handshakeErr) {
						errCount.Add(1)
						handshakesFailed.Add(1)
						if isTimeoutError(handshakeErr) {
							timeouts.Add(1)
						}
					}
				} else {
					tlsConn := tls.Client(counted, tlsCfg)
					handshakeErr = tlsConn.HandshakeContext(hctx)
					hcancel()
					if counted.wrote.Load() {
						sent.Add(1)
					}
					if handshakeErr == nil {
						handshakesOK.Add(1)
					} else if !localStop(runCtx, handshakeErr) {
						errCount.Add(1)
						handshakesFailed.Add(1)
						if isTimeoutError(handshakeErr) {
							timeouts.Add(1)
						}
					}
				}
				bytesSent.Add(counted.bytes.Load())
				stop()
				_ = raw.Close()
				active.Add(-1)
				if localStop(runCtx, nil) {
					return
				}
			}
		}()
	}
	wg.Wait()
	return VectorStats{
		Vector:            "tls-handshake",
		Attempts:          attempts.Load(),
		Sent:              sent.Load(),
		Bytes:             bytesSent.Load(),
		Errors:            errCount.Load(),
		DurationMs:        time.Since(start).Milliseconds(),
		ConnectionsOpened: connectionsOpened.Load(),
		PeakActive:        peakActive.Load(),
		Timeouts:          timeouts.Load(),
		HandshakesOK:      handshakesOK.Load(),
		HandshakesFailed:  handshakesFailed.Load(),
	}, nil
}
