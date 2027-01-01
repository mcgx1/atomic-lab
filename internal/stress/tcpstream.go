package stress

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	tcpStreamDefaultChunk = 512
	tcpStreamMaxChunk     = 64 << 10
	tcpStreamDefaultGap   = 200 * time.Millisecond
	tcpStreamMinGap       = 50 * time.Millisecond
	tcpStreamMaxGap       = time.Minute
)

func writeStreamChunk(conn net.Conn, chunk []byte, ctx context.Context, timeout time.Duration) (int, error) {
	_ = conn.SetWriteDeadline(writeDeadline(ctx, timeout))
	n, err := conn.Write(chunk)
	if err == nil && n != len(chunk) {
		err = io.ErrShortWrite
	}
	return n, err
}

// runTCPStream implements the persistent tcp data/stomp mode. Every worker
// holds at most one established connection and writes a chunk immediately,
// then one chunk per interval until the run ends or the peer stops accepting
// data. Both connection attempts and periodic writes consume rate tokens.
// MaxRequests counts connection attempts, not chunks.
func runTCPStream(ctx context.Context, cfg VectorConfig) (VectorStats, error) {
	size := cfg.PayloadSize
	if size < 0 || size > tcpStreamMaxChunk {
		return VectorStats{}, fmt.Errorf("stress: tcp stream chunk size %d outside 0..%d", cfg.PayloadSize, tcpStreamMaxChunk)
	}
	if size == 0 {
		size = tcpStreamDefaultChunk
	}
	interval := cfg.TCPInterval
	if interval == 0 {
		interval = tcpStreamDefaultGap
	}
	if interval < tcpStreamMinGap || interval > tcpStreamMaxGap {
		return VectorStats{}, fmt.Errorf("stress: tcp_interval %v outside %v..%v", interval, tcpStreamMinGap, tcpStreamMaxGap)
	}
	targets := make([]string, 0, len(cfg.Targets))
	for _, t := range cfg.Targets {
		a, err := net.ResolveTCPAddr("tcp", t)
		if err != nil {
			return VectorStats{}, err
		}
		targets = append(targets, a.String())
	}

	payload := randomPayload(size)
	limiter := newRateLimiter(cfg.RateLimit)
	runCtx, cancel := context.WithTimeout(ctx, cfg.Duration)
	defer cancel()
	start := time.Now()
	var attempts, sent, bytesSent, errCount, timeouts atomic.Int64
	var chunksSent, connectionsOpened, active, peakActive atomic.Int64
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
				conn, err := dialer.DialContext(runCtx, "tcp", tgt)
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

				firstSent := false
				if limiter.wait(runCtx) {
					n, writeErr := writeStreamChunk(conn, payload, runCtx, cfg.Timeout)
					if n > 0 {
						bytesSent.Add(int64(n))
					}
					if writeErr == nil && n == len(payload) {
						sent.Add(1)
						chunksSent.Add(1)
						firstSent = true
					} else if !localStop(runCtx, writeErr) {
						errCount.Add(1)
						if isTimeoutError(writeErr) {
							timeouts.Add(1)
						}
					}
				}

				if firstSent {
					ticker := time.NewTicker(interval)
				streamLoop:
					for {
						select {
						case <-runCtx.Done():
							break streamLoop
						case <-ticker.C:
							if !limiter.wait(runCtx) {
								break streamLoop
							}
							n, writeErr := writeStreamChunk(conn, payload, runCtx, cfg.Timeout)
							if n > 0 {
								bytesSent.Add(int64(n))
							}
							if writeErr != nil || n != len(payload) {
								if !localStop(runCtx, writeErr) {
									errCount.Add(1)
									if isTimeoutError(writeErr) {
										timeouts.Add(1)
									}
								}
								break streamLoop
							}
							chunksSent.Add(1)
						}
					}
					ticker.Stop()
				}

				stop()
				_ = conn.Close()
				active.Add(-1)
				if localStop(runCtx, nil) {
					return
				}
			}
		}()
	}
	wg.Wait()
	return VectorStats{
		Vector:            "tcp",
		Attempts:          attempts.Load(),
		Sent:              sent.Load(),
		Bytes:             bytesSent.Load(),
		Errors:            errCount.Load(),
		DurationMs:        time.Since(start).Milliseconds(),
		ConnectionsOpened: connectionsOpened.Load(),
		PeakActive:        peakActive.Load(),
		Timeouts:          timeouts.Load(),
		ChunksSent:        chunksSent.Load(),
	}, nil
}
