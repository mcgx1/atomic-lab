package stress

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// maxProtocolDatagram is the per-packet ceiling for protocol-shaped UDP
// vectors. Their wire formats are much smaller; staying below the common
// 1500-byte Ethernet MTU avoids fragmentation.
const maxProtocolDatagram = 1472

// ErrProtocolPayloadSize is returned when PayloadSize cannot fit the fixed
// protocol packet or exceeds the protocol datagram cap.
var ErrProtocolPayloadSize = errors.New("stress: invalid protocol payload_size")

// Response-validation errors. Returned only when VectorConfig.ValidateResponse
// is true and the single pre-flood probe fails.
var (
	ErrProtocolResponseMismatch = errors.New("stress: protocol response mismatch")
	ErrProtocolResponseTimeout  = errors.New("stress: protocol validation timed out")
)

const (
	teamspeakStatusQueryLen  = 34
	raknetUnconnectedPingLen = 33
	openvpnHardResetLen      = 54
	vseA2SInfoQueryLen       = 25
	// raknetOpenConnectionRequest1Len is the minimal
	// ID_OPEN_CONNECTION_REQUEST_1 packet: ID (1) + offline magic (16) +
	// protocol version (1). The standard MTU padding is intentionally omitted;
	// OpenConnectionRequest2 is not implemented.
	raknetOpenConnectionRequest1Len = 18
	// raknetProtocolVersion is the RakNet protocol version advertised in
	// OpenConnectionRequest1 (the version used by current Bedrock clients).
	raknetProtocolVersion = 11
)

// teamspeakStatusQuery is the 34-byte TS3INIT1 status/init packet used by
// ToxNetV2's UDPTS payload, including its trailing zero padding.
var teamspeakStatusQuery = func() []byte {
	pkt := []byte{
		'T', 'S', '3', 'I', 'N', 'I', 'T', '1', 0x00,
		0x65, 0x00, 0x00, 0x88, 0x02, 0xfd, 0x66, 0xd3,
	}
	return append(pkt, make([]byte, 17)...)
}()

// raknetOfflineMagic is RakNet's standard offline message data ID.
var raknetOfflineMagic = [16]byte{
	0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe,
	0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78,
}

// vseA2SInfoQuery is a Source Engine A2S_INFO server query
// (four 0xff bytes, "TSource Engine Query", NUL terminator).
var vseA2SInfoQuery = append([]byte{0xff, 0xff, 0xff, 0xff}, []byte("TSource Engine Query\x00")...)

type protocolPacketBuilder func(dst []byte)

func buildTeamSpeakStatusQuery(dst []byte) {
	copy(dst, teamspeakStatusQuery)
}

func buildRakNetUnconnectedPing(dst []byte) {
	dst[0] = 0x01 // ID_UNCONNECTED_PING
	binary.BigEndian.PutUint64(dst[1:9], uint64(time.Now().UnixNano()))
	copy(dst[9:25], raknetOfflineMagic[:])
	binary.BigEndian.PutUint64(dst[25:33], rand.Uint64()) // client GUID
}

// buildRakNetOpenConnectionRequest1 builds the fixed 18-byte experimental
// RakNet handshake packet: ID_OPEN_CONNECTION_REQUEST_1 (0x05), the offline
// magic, and the protocol version.
func buildRakNetOpenConnectionRequest1(dst []byte) {
	dst[0] = 0x05 // ID_OPEN_CONNECTION_REQUEST_1
	copy(dst[1:17], raknetOfflineMagic[:])
	dst[17] = raknetProtocolVersion
}

func buildOpenVPNHardReset(dst []byte) {
	dst[0] = 0x38 // P_CONTROL_HARD_RESET_CLIENT_V2, key-id 0
	fillRandomBytes(dst[1:9])
	// Byte 9 is a zero ACK count; bytes 10..13 are the fixed packet id
	// 0x00000163 retained from ToxNetV2's OpenVPN payload.
	copy(dst[9:14], []byte{0x00, 0x00, 0x00, 0x01, 0x63})
	fillRandomBytes(dst[14:54])
}

func buildVSEA2SInfoQuery(dst []byte) {
	copy(dst, vseA2SInfoQuery)
}

func fillRandomBytes(dst []byte) {
	for len(dst) >= 8 {
		binary.BigEndian.PutUint64(dst[:8], rand.Uint64())
		dst = dst[8:]
	}
	if len(dst) > 0 {
		var tail [8]byte
		binary.BigEndian.PutUint64(tail[:], rand.Uint64())
		copy(dst, tail[:])
	}
}

// protocolHasResponseValidator reports whether a reply marker for the
// protocol is confidently documented enough to validate a probe. The reply to
// the fixed TeamSpeak 3 TS3INIT1 status probe is not documented confidently
// here, so ValidateResponse is skipped for teamspeak rather than guessing.
func protocolHasResponseValidator(name string) bool {
	switch name {
	case "vse", "raknet", "raknet-handshake", "openvpn":
		return true
	default:
		return false
	}
}

// validateProtocolResponse checks the first bytes of a probe reply.
//
// Confidently documented markers used:
//   - vse: four 0xff bytes followed by 0x49 (A2S_INFO reply, S2C_INFO) or
//     0x41 (S2C_CHALLENGE, which modern Source servers may return instead).
//   - raknet: 0x1c (ID_UNCONNECTED_PONG) in reply to an unconnected ping.
//   - raknet-handshake: 0x06 (ID_OPEN_CONNECTION_REPLY_1) in reply to an
//     OpenConnectionRequest1.
//   - openvpn: opcode P_CONTROL_HARD_RESET_SERVER_V2 (0x40) or the legacy
//     P_CONTROL_HARD_RESET_SERVER_V1 (0x10) in the top 5 bits.
func validateProtocolResponse(name string, resp []byte) error {
	switch name {
	case "vse":
		if len(resp) < 5 || resp[0] != 0xff || resp[1] != 0xff || resp[2] != 0xff || resp[3] != 0xff {
			return fmt.Errorf("%w: vse expected 0xffffffff header, got %x", ErrProtocolResponseMismatch, headBytes(resp, 8))
		}
		if resp[4] != 0x49 && resp[4] != 0x41 {
			return fmt.Errorf("%w: vse expected 0x49 or 0x41 after header, got 0x%02x", ErrProtocolResponseMismatch, resp[4])
		}
		return nil
	case "raknet":
		if len(resp) < 1 || resp[0] != 0x1c {
			return fmt.Errorf("%w: raknet expected ID_UNCONNECTED_PONG 0x1c, got %x", ErrProtocolResponseMismatch, headBytes(resp, 4))
		}
		return nil
	case "raknet-handshake":
		if len(resp) < 1 || resp[0] != 0x06 {
			return fmt.Errorf("%w: raknet-handshake expected ID_OPEN_CONNECTION_REPLY_1 0x06, got %x", ErrProtocolResponseMismatch, headBytes(resp, 4))
		}
		return nil
	case "openvpn":
		if len(resp) < 1 {
			return fmt.Errorf("%w: openvpn empty reply", ErrProtocolResponseMismatch)
		}
		opcode := resp[0] >> 3
		if opcode != 8 && opcode != 2 { // SERVER_V2 / legacy SERVER_V1
			return fmt.Errorf("%w: openvpn expected hard-reset opcode 8 or 2, got %d (byte 0x%02x)", ErrProtocolResponseMismatch, opcode, resp[0])
		}
		return nil
	default:
		return nil
	}
}

func headBytes(b []byte, n int) []byte {
	if len(b) > n {
		return b[:n]
	}
	return b
}

// probeProtocolResponse sends one fixed packet to the first target and waits
// for a matching reply. It is read-only: one probe, no retries, no flood
// traffic until it succeeds. Protocols without a documented marker are
// skipped entirely.
func probeProtocolResponse(ctx context.Context, cfg VectorConfig, name string, target *net.UDPAddr, packetLen int, build protocolPacketBuilder) error {
	if !protocolHasResponseValidator(name) {
		return nil
	}
	timeout := cfg.ResponseTimeout
	if timeout <= 0 {
		timeout = cfg.Timeout
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	conn, err := net.DialUDP("udp", nil, target)
	if err != nil {
		return fmt.Errorf("stress: %s validation probe dial: %w", name, err)
	}
	defer conn.Close()
	// Unblock a pending Read if the caller cancels or the duration expires.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()

	pkt := make([]byte, packetLen)
	build(pkt)
	writeDeadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(writeDeadline) {
		writeDeadline = dl
	}
	_ = conn.SetWriteDeadline(writeDeadline)
	if _, err := conn.Write(pkt); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			if errors.Is(ctxErr, context.DeadlineExceeded) {
				return fmt.Errorf("%w: %s probe: %v", ErrProtocolResponseTimeout, name, ctxErr)
			}
			return fmt.Errorf("stress: %s validation probe: %w", name, ctxErr)
		}
		return fmt.Errorf("stress: %s validation probe write: %w", name, err)
	}
	readDeadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(readDeadline) {
		readDeadline = dl
	}
	_ = conn.SetReadDeadline(readDeadline)
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			if errors.Is(ctxErr, context.DeadlineExceeded) {
				return fmt.Errorf("%w: %s probe: %v", ErrProtocolResponseTimeout, name, ctxErr)
			}
			return fmt.Errorf("stress: %s validation probe: %w", name, ctxErr)
		}
		var netErr net.Error
		if (errors.As(err, &netErr) && netErr.Timeout()) || errors.Is(err, os.ErrDeadlineExceeded) {
			return fmt.Errorf("%w: %s probe: %v", ErrProtocolResponseTimeout, name, err)
		}
		return fmt.Errorf("stress: %s validation probe read: %w", name, err)
	}
	return validateProtocolResponse(name, buf[:n])
}

// runProtocolUDP sends fixed-shape protocol packets over ordinary UDP sockets
// from the lab host's real source address. It never waits for replies, spoofs
// source addresses, or forwards arbitrary user-supplied bytes. When
// cfg.ValidateResponse is set, it first sends one probe to the first target
// and validates the reply; nothing is flooded if the probe fails.
func runProtocolUDP(ctx context.Context, cfg VectorConfig, name string, packetLen int, build protocolPacketBuilder) (VectorStats, error) {
	if cfg.Scope == nil {
		return VectorStats{}, ErrScopeRequired
	}
	if packetLen < 1 || packetLen > maxProtocolDatagram {
		return VectorStats{}, fmt.Errorf("%w: %s packet length %d outside 1..%d", ErrProtocolPayloadSize, name, packetLen, maxProtocolDatagram)
	}
	if cfg.PayloadSize < 0 || cfg.PayloadSize > maxProtocolDatagram {
		return VectorStats{}, fmt.Errorf("%w: %d outside 0..%d", ErrProtocolPayloadSize, cfg.PayloadSize, maxProtocolDatagram)
	}
	if cfg.PayloadSize > 0 && cfg.PayloadSize < packetLen {
		return VectorStats{}, fmt.Errorf("%w: %d smaller than %s packet (%d)", ErrProtocolPayloadSize, cfg.PayloadSize, name, packetLen)
	}
	if len(cfg.Targets) == 0 {
		return VectorStats{}, errors.New("stress: no targets")
	}

	targets := make([]*net.UDPAddr, 0, len(cfg.Targets))
	for _, raw := range cfg.Targets {
		t, _, err := ParseScopedTarget(raw, cfg.Scope, name)
		if err != nil {
			return VectorStats{}, err
		}
		a, err := net.ResolveUDPAddr("udp", t)
		if err != nil {
			return VectorStats{}, err
		}
		targets = append(targets, a)
	}

	limiter := newRateLimiter(cfg.RateLimit)
	runCtx, cancel := context.WithTimeout(ctx, cfg.Duration)
	defer cancel()
	if cfg.ValidateResponse && protocolHasResponseValidator(name) {
		if err := probeProtocolResponse(runCtx, cfg, name, targets[0], packetLen, build); err != nil {
			return VectorStats{}, err
		}
	}
	start := time.Now()
	var attempts, sent, bytesSent, errCount atomic.Int64
	var next atomic.Uint64
	var wg sync.WaitGroup
	for w := 0; w < cfg.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pkt := make([]byte, packetLen)
			var conn *net.UDPConn
			var cur string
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
				if conn == nil || cur != tgt.String() {
					if conn != nil {
						_ = conn.Close()
						conn = nil
					}
					c, err := net.DialUDP("udp", nil, tgt)
					if err != nil {
						errCount.Add(1)
						continue
					}
					conn, cur = c, tgt.String()
				}
				build(pkt)
				deadline := time.Now().Add(cfg.Timeout)
				if dl, ok := runCtx.Deadline(); ok && dl.Before(deadline) {
					deadline = dl
				}
				_ = conn.SetWriteDeadline(deadline)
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
	return VectorStats{
		Vector:     name,
		Attempts:   attempts.Load(),
		Sent:       sent.Load(),
		Bytes:      bytesSent.Load(),
		Errors:     errCount.Load(),
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
}
