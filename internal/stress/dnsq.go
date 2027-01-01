package stress

import (
	"context"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// runDNSQ performs a DNS query flood: random subdomains over UDP to the
// target resolver/authoritative server (NXDOMAIN pressure). Queries are sent
// from the lab host's real address (no spoofing/amplification).
func runDNSQ(ctx context.Context, cfg VectorConfig) (VectorStats, error) {
	targets := make([]*net.UDPAddr, 0, len(cfg.Targets))
	for _, t := range cfg.Targets {
		a, err := net.ResolveUDPAddr("udp", t)
		if err != nil {
			return VectorStats{}, err
		}
		targets = append(targets, a)
	}
	labelMax := cfg.PayloadSize
	if labelMax <= 0 {
		labelMax = 24
	}
	if labelMax > 63 {
		labelMax = 63
	}
	plan, err := newDNSQueryPlan(cfg, labelMax)
	if err != nil {
		return VectorStats{}, err
	}
	limiter := newRateLimiter(cfg.RateLimit)
	runCtx, cancel := context.WithTimeout(ctx, cfg.Duration)
	defer cancel()
	start := time.Now()
	var attempts, sent, bytesSent, errCount atomic.Int64
	var next atomic.Uint64
	var wg sync.WaitGroup
	for w := 0; w < cfg.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var conn *net.UDPConn
			var cur *net.UDPAddr
			defer func() {
				if conn != nil {
					_ = conn.Close()
				}
			}()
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
				if conn == nil || cur != tgt {
					if conn != nil {
						_ = conn.Close()
					}
					c, err := net.DialUDP("udp", nil, tgt)
					if err != nil {
						errCount.Add(1)
						conn = nil
						continue
					}
					conn, cur = c, tgt
				}
				pkt, buildErr := plan.build()
				if buildErr != nil {
					errCount.Add(1)
					_ = conn.Close()
					conn = nil
					continue
				}
				_ = conn.SetWriteDeadline(time.Now().Add(cfg.Timeout))
				n, err := conn.Write(pkt)
				if err != nil {
					errCount.Add(1)
					_ = conn.Close()
					conn = nil
					continue
				}
				sent.Add(1)
				bytesSent.Add(int64(n))
			}
		}()
	}
	wg.Wait()
	return VectorStats{Vector: "dnsq", Attempts: attempts.Load(), Sent: sent.Load(), Bytes: bytesSent.Load(), Errors: errCount.Load(), DurationMs: time.Since(start).Milliseconds()}, nil
}

const dnsqChars = "abcdefghijklmnopqrstuvwxyz0123456789"

func randomLabel(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = dnsqChars[rand.IntN(len(dnsqChars))]
	}
	return out
}

// buildDNSQuery builds one 12-byte-header DNS query with 2-3 random labels of
// total (encoded) length <= labelMax, QTYPE=A, QCLASS=IN.
func buildDNSQuery(labelMax int) []byte {
	pkt := make([]byte, 12, 12+255+4)
	binary.BigEndian.PutUint16(pkt[0:2], uint16(rand.Uint32())) // random ID
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100)                // RD
	// qdcount=1, ancount/nscount/arcount=0
	pkt[4], pkt[5] = 0, 1
	budget := labelMax
	labels := 1 + rand.IntN(3)
	for i := 0; i < labels && budget > 1; i++ {
		remaining := labels - i - 1
		take := budget - remaining // leave at least 1 byte per later label
		if take > budget {
			take = budget
		}
		if take < 1 {
			break
		}
		label := randomLabel(1 + rand.IntN(take))
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
		budget -= 1 + len(label)
	}
	pkt = append(pkt, 0x00)       // root label
	pkt = append(pkt, 0x00, 0x01) // QTYPE=A
	pkt = append(pkt, 0x00, 0x01) // QCLASS=IN
	return pkt
}

// ParseDNSQuestionName is a helper for mock servers/tests: decodes the QNAME
// of a query packet into dot-separated labels.
func ParseDNSQuestionName(pkt []byte) (string, error) {
	if len(pkt) < 17 {
		return "", fmt.Errorf("stress: short dns packet %d", len(pkt))
	}
	var labels []string
	i := 12
	for {
		n := int(pkt[i])
		if n == 0 {
			break
		}
		if n > 63 || i+1+n >= len(pkt) {
			return "", fmt.Errorf("stress: malformed qname at %d", i)
		}
		labels = append(labels, string(pkt[i+1:i+1+n]))
		i += 1 + n
	}
	name := ""
	for j, l := range labels {
		if j > 0 {
			name += "."
		}
		name += l
	}
	return name, nil
}
