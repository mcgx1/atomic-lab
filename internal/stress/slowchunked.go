package stress

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	slowBodyMinInterval = 100 * time.Millisecond
	slowBodyMaxInterval = time.Minute
)

func slowBodyInterval(d time.Duration) (time.Duration, error) {
	if d == 0 {
		return slowPostDefaultInterval, nil
	}
	if d < slowBodyMinInterval || d > slowBodyMaxInterval {
		return 0, fmt.Errorf("stress: slow_post_interval %v outside %v..%v", d, slowBodyMinInterval, slowBodyMaxInterval)
	}
	return d, nil
}

// runSlowPostChunked sends a complete HTTP/1.1 POST head with
// Transfer-Encoding: chunked and declares one very large chunk. It then
// dribbles small body chunks without ever completing that chunk or writing the
// terminating zero-size chunk. The connection is held until the run ends or a
// write fails. MaxRequests counts connection attempts; periodic writes consume
// rate tokens without incrementing Attempts.
func runSlowPostChunked(ctx context.Context, cfg VectorConfig, interval time.Duration) (VectorStats, error) {
	if cfg.PayloadSize < 0 || cfg.PayloadSize > slowPostMaxChunk {
		return VectorStats{}, fmt.Errorf("stress: slowpost chunk size %d outside 1..%d", cfg.PayloadSize, slowPostMaxChunk)
	}
	chunkSize := cfg.PayloadSize
	if chunkSize == 0 {
		chunkSize = slowPostDefaultChunk
	}
	if interval <= 0 {
		interval = slowPostDefaultInterval
	}
	if len(cfg.Targets) == 0 {
		return VectorStats{}, fmt.Errorf("stress: no targets")
	}
	targets := make([]string, 0, len(cfg.Targets))
	for _, t := range cfg.Targets {
		a, err := net.ResolveTCPAddr("tcp", t)
		if err != nil {
			return VectorStats{}, err
		}
		targets = append(targets, a.String())
	}

	limiter := newRateLimiter(cfg.RateLimit)
	runCtx, cancel := context.WithTimeout(ctx, cfg.Duration)
	defer cancel()
	start := time.Now()
	var attempts, sent, bytesSent, errCount, chunksSent, connectionsOpened atomic.Int64
	var next atomic.Uint64
	var wg sync.WaitGroup
	dialer := net.Dialer{Timeout: cfg.Timeout}
	chunk := randomPayload(chunkSize)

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
				id := next.Add(1)
				tgt := targets[int(id-1)%len(targets)]
				conn, err := dialer.DialContext(runCtx, "tcp", tgt)
				if err != nil {
					if localStop(runCtx, err) {
						return
					}
					errCount.Add(1)
					continue
				}
				connectionsOpened.Add(1)
				head := fmt.Sprintf(
					"POST /%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: atomic-lab/1\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n%x\r\n",
					id, tgt, slowPostContentLength,
				)
				_ = conn.SetWriteDeadline(writeDeadline(runCtx, cfg.Timeout))
				n, writeErr := conn.Write([]byte(head))
				if n > 0 {
					bytesSent.Add(int64(n))
				}
				if writeErr != nil || n != len(head) {
					if !localStop(runCtx, writeErr) {
						errCount.Add(1)
					}
					_ = conn.Close()
					if localStop(runCtx, nil) {
						return
					}
					continue
				}
				sent.Add(1)

				ticker := time.NewTicker(interval)
			dribble:
				for {
					select {
					case <-runCtx.Done():
						break dribble
					case <-ticker.C:
						if !limiter.wait(runCtx) {
							break dribble
						}
						_ = conn.SetWriteDeadline(writeDeadline(runCtx, cfg.Timeout))
						n, writeErr := conn.Write(chunk)
						if n > 0 {
							bytesSent.Add(int64(n))
						}
						if writeErr != nil || n != len(chunk) {
							if !localStop(runCtx, writeErr) {
								errCount.Add(1)
							}
							break dribble
						}
						chunksSent.Add(1)
					}
				}
				ticker.Stop()
				_ = conn.Close()
				if localStop(runCtx, nil) {
					return
				}
			}
		}()
	}
	wg.Wait()
	return VectorStats{
		Vector:            "slowpost-chunked",
		Attempts:          attempts.Load(),
		Sent:              sent.Load(),
		Bytes:             bytesSent.Load(),
		Errors:            errCount.Load(),
		DurationMs:        time.Since(start).Milliseconds(),
		ConnectionsOpened: connectionsOpened.Load(),
		ChunksSent:        chunksSent.Load(),
	}, nil
}
