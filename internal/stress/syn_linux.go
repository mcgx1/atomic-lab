//go:build linux

package stress

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// ErrRawSocket is returned when raw SYN sockets cannot be used (no root or
// CAP_NET_RAW, or the kernel refuses the packet).
var ErrRawSocket = errors.New("stress: raw socket unavailable")

func inetChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// buildSYNPacket crafts a 40-byte IPv4 + TCP SYN segment with valid IPv4 and
// TCP checksums for the given real source address (no source spoofing).
func buildSYNPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq uint32) []byte {
	src4, dst4 := srcIP.To4(), dstIP.To4()
	pkt := make([]byte, 40)
	// IPv4 header
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	binary.BigEndian.PutUint16(pkt[4:6], uint16(rand.Uint32()))
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // DF
	pkt[8] = 64
	pkt[9] = unix.IPPROTO_TCP
	copy(pkt[12:16], src4)
	copy(pkt[16:20], dst4)
	binary.BigEndian.PutUint16(pkt[10:12], inetChecksum(pkt[:20]))
	// TCP header
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint32(pkt[24:28], seq)
	pkt[32] = 0x50 // data offset 5 words
	pkt[33] = 0x02 // SYN
	binary.BigEndian.PutUint16(pkt[34:36], 64240)
	// TCP checksum over pseudo-header + TCP header.
	pseudo := make([]byte, 12+20)
	copy(pseudo[0:4], src4)
	copy(pseudo[4:8], dst4)
	pseudo[9] = unix.IPPROTO_TCP
	binary.BigEndian.PutUint16(pseudo[10:12], 20)
	copy(pseudo[12:], pkt[20:40])
	binary.BigEndian.PutUint16(pkt[36:38], inetChecksum(pseudo))
	return pkt
}

func sourceIPv4For(dst net.IP) (net.IP, error) {
	c, err := net.Dial("udp4", net.JoinHostPort(dst.String(), "9"))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	la, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil, errors.New("stress: cannot determine source address")
	}
	ip4 := la.IP.To4()
	if ip4 == nil {
		return nil, errors.New("stress: no IPv4 source address")
	}
	return ip4, nil
}

type synTarget struct {
	ip   net.IP
	port uint16
	src  net.IP
}

// runSYN sends TCP SYN segments through a raw IPv4 socket. Requires
// root/CAP_NET_RAW; use only against lab targets inside Scope.
func runSYN(ctx context.Context, cfg VectorConfig) (VectorStats, error) {
	targets := make([]synTarget, 0, len(cfg.Targets))
	for _, t := range cfg.Targets {
		a, err := net.ResolveTCPAddr("tcp4", t)
		if err != nil {
			return VectorStats{}, err
		}
		ip4 := a.IP.To4()
		if ip4 == nil {
			return VectorStats{}, errors.New("stress: syn vector supports IPv4 targets only")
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
				pkt := buildSYNPacket(tgt.src, tgt.ip, srcPort, tgt.port, rand.Uint32())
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
	stats := VectorStats{Vector: "syn", Attempts: attempts.Load(), Sent: sent.Load(), Bytes: bytesSent.Load(), Errors: errCount.Load(), DurationMs: time.Since(start).Milliseconds()}
	if stats.Sent == 0 && stats.Errors > 0 {
		return stats, fmt.Errorf("%w: sendto errno %d (root/CAP_NET_RAW required)", ErrRawSocket, lastErrno.Load())
	}
	return stats, nil
}
