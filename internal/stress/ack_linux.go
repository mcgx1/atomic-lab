//go:build linux

package stress

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// runACK sends standalone TCP ACK segments through a Linux raw IPv4 socket.
// The source address is the real route-selected local IPv4 address (no
// spoofing), the source port/sequence/acknowledgment numbers are random, and
// each segment has ACK set without SYN/FIN/RST/PSH/URG. Root or CAP_NET_RAW is
// required. The vector is Linux-only and IPv4-only.
func runACK(ctx context.Context, cfg VectorConfig) (VectorStats, error) {
	targets := make([]synTarget, 0, len(cfg.Targets))
	for _, t := range cfg.Targets {
		a, err := net.ResolveTCPAddr("tcp4", t)
		if err != nil {
			return VectorStats{}, err
		}
		ip4 := a.IP.To4()
		if ip4 == nil {
			return VectorStats{}, errors.New("stress: ack vector supports IPv4 targets only")
		}
		src, err := sourceIPv4For(ip4)
		if err != nil {
			return VectorStats{}, err
		}
		targets = append(targets, synTarget{ip: ip4, port: uint16(a.Port), src: src})
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
	if err != nil {
		return VectorStats{}, fmt.Errorf("%w: socket: %v (root/CAP_NET_RAW required)", ErrRawSocket, err)
	}
	defer unix.Close(fd)
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_HDRINCL, 1)

	limiter := newRateLimiter(cfg.RateLimit)
	runCtx, cancel := context.WithTimeout(ctx, cfg.Duration)
	defer cancel()
	start := time.Now()
	var attempts, sent, bytesSent, errCount atomic.Int64
	var lastErrno atomic.Int32
	var next atomic.Uint64
	var wg sync.WaitGroup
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
				srcPort := uint16(1024 + rand.IntN(64512))
				pkt, buildErr := buildRawTCPPacket(rawTCPSegment{
					srcIP: tgt.src, dstIP: tgt.ip, srcPort: srcPort, dstPort: tgt.port,
					seq: rand.Uint32(), ack: rand.Uint32(), flags: 0x10, window: 64240,
				})
				if buildErr != nil {
					errCount.Add(1)
					continue
				}
				sa := &unix.SockaddrInet4{Port: int(tgt.port)}
				copy(sa.Addr[:], tgt.ip)
				if err := unix.Sendto(fd, pkt, 0, sa); err != nil {
					errCount.Add(1)
					var errno unix.Errno
					if errors.As(err, &errno) {
						lastErrno.Store(int32(errno))
					}
					continue
				}
				sent.Add(1)
				bytesSent.Add(int64(len(pkt)))
			}
		}()
	}
	wg.Wait()
	stats := VectorStats{
		Vector: "ack", Attempts: attempts.Load(), Sent: sent.Load(),
		Bytes: bytesSent.Load(), Errors: errCount.Load(), DurationMs: time.Since(start).Milliseconds(),
	}
	if stats.Sent == 0 && stats.Errors > 0 {
		return stats, fmt.Errorf("%w: sendto errno %d (root/CAP_NET_RAW required)", ErrRawSocket, lastErrno.Load())
	}
	return stats, nil
}
