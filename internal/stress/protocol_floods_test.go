package stress

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"atomic-lab/internal/propagation"
)

type protocolVectorCase struct {
	name      string
	packetLen int
	validate  func(t *testing.T, pkt []byte)
}

func protocolVectorTestCases() []protocolVectorCase {
	return []protocolVectorCase{
		{
			name:      "teamspeak",
			packetLen: 34,
			validate: func(t *testing.T, pkt []byte) {
				t.Helper()
				want := append([]byte("TS3INIT1\x00\x65\x00\x00\x88\x02\xfd\x66\xd3"), make([]byte, 17)...)
				if !bytes.Equal(pkt, want) {
					t.Fatalf("teamspeak packet = % x, want % x", pkt, want)
				}
			},
		},
		{
			name:      "raknet",
			packetLen: 33,
			validate: func(t *testing.T, pkt []byte) {
				t.Helper()
				wantMagic := []byte{
					0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe,
					0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78,
				}
				if pkt[0] != 0x01 {
					t.Fatalf("raknet packet id = 0x%02x, want 0x01", pkt[0])
				}
				if !bytes.Equal(pkt[9:25], wantMagic) {
					t.Fatalf("raknet offline magic = % x, want % x", pkt[9:25], wantMagic)
				}
			},
		},
		{
			name:      "raknet-handshake",
			packetLen: 18,
			validate: func(t *testing.T, pkt []byte) {
				t.Helper()
				if pkt[0] != 0x05 {
					t.Fatalf("raknet-handshake packet id = 0x%02x, want 0x05", pkt[0])
				}
				wantMagic := []byte{
					0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe,
					0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78,
				}
				if !bytes.Equal(pkt[1:17], wantMagic) {
					t.Fatalf("raknet-handshake offline magic = % x, want % x", pkt[1:17], wantMagic)
				}
				if pkt[17] != raknetProtocolVersion {
					t.Fatalf("raknet-handshake protocol version = %d, want %d", pkt[17], raknetProtocolVersion)
				}
			},
		},
		{
			name:      "openvpn",
			packetLen: 54,
			validate: func(t *testing.T, pkt []byte) {
				t.Helper()
				if pkt[0] != 0x38 {
					t.Fatalf("openvpn opcode/key-id = 0x%02x, want 0x38", pkt[0])
				}
				wantFixed := []byte{0x00, 0x00, 0x00, 0x01, 0x63}
				if !bytes.Equal(pkt[9:14], wantFixed) {
					t.Fatalf("openvpn control header = % x, want % x", pkt[9:14], wantFixed)
				}
			},
		},
		{
			name:      "vse",
			packetLen: 25,
			validate: func(t *testing.T, pkt []byte) {
				t.Helper()
				want := append([]byte{0xff, 0xff, 0xff, 0xff}, []byte("TSource Engine Query\x00")...)
				if !bytes.Equal(pkt, want) {
					t.Fatalf("vse packet = % x, want % x", pkt, want)
				}
			},
		},
	}
}

func listenUDPCollector(t *testing.T, capacity int) (*net.UDPConn, <-chan []byte) {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan []byte, capacity)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			select {
			case ch <- pkt:
			default:
			}
		}
	}()
	return pc, ch
}

func collectUDPPackets(t *testing.T, ch <-chan []byte, want int) [][]byte {
	t.Helper()
	packets := make([][]byte, 0, want)
	timeout := time.NewTimer(2 * time.Second)
	defer timeout.Stop()
	for len(packets) < want {
		select {
		case pkt := <-ch:
			packets = append(packets, pkt)
		case <-timeout.C:
			t.Fatalf("received %d/%d udp packets", len(packets), want)
		}
	}
	return packets
}

func TestProtocolVectorPacketsLoopback(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	const attempts int64 = 12
	for _, vc := range protocolVectorTestCases() {
		t.Run(vc.name, func(t *testing.T) {
			pc, ch := listenUDPCollector(t, int(attempts))
			defer pc.Close()
			stats, err := RunVector(context.Background(), VectorConfig{
				Vector:      vc.name,
				Targets:     []string{pc.LocalAddr().String()},
				Scope:       scope,
				Concurrency: 3,
				Duration:    3 * time.Second,
				MaxRequests: attempts,
				// The CLI defaults to 512; protocol vectors must keep their
				// fixed wire shape within that datagram budget.
				PayloadSize: 512,
				RateLimit:   20000,
				Timeout:     time.Second,
			})
			if err != nil {
				t.Fatalf("RunVector: %v", err)
			}
			if stats.Vector != vc.name {
				t.Fatalf("stats.Vector = %q, want %q", stats.Vector, vc.name)
			}
			if stats.Attempts != attempts || stats.Sent != attempts || stats.Errors != 0 {
				t.Fatalf("stats = %+v, want attempts=%d sent=%d errors=0", stats, attempts, attempts)
			}
			if stats.Bytes != attempts*int64(vc.packetLen) {
				t.Fatalf("stats.Bytes = %d, want %d", stats.Bytes, attempts*int64(vc.packetLen))
			}
			packets := collectUDPPackets(t, ch, int(attempts))
			for i, pkt := range packets {
				if len(pkt) != vc.packetLen {
					t.Fatalf("packet %d length = %d, want %d", i, len(pkt), vc.packetLen)
				}
				vc.validate(t, pkt)
			}
		})
	}
}

func TestProtocolVectorsRejectOutOfScopeBeforeSending(t *testing.T) {
	scope, err := propagation.NewScope([]string{"10.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, vc := range protocolVectorTestCases() {
		t.Run(vc.name, func(t *testing.T) {
			pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			_, err = RunVector(context.Background(), VectorConfig{
				Vector:      vc.name,
				Targets:     []string{pc.LocalAddr().String()},
				Scope:       scope,
				Concurrency: 1,
				Duration:    time.Second,
				MaxRequests: 1,
			})
			if !errors.Is(err, ErrOutOfScope) {
				t.Fatalf("RunVector error = %v, want ErrOutOfScope", err)
			}
			_ = pc.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
			n, _, readErr := pc.ReadFromUDP(make([]byte, 2048))
			if readErr == nil {
				t.Fatalf("received %d bytes after rejected out-of-scope target", n)
			}
			var netErr net.Error
			if !errors.As(readErr, &netErr) || !netErr.Timeout() {
				t.Fatalf("read after rejected target = %v, want timeout", readErr)
			}
		})
	}
}

func TestProtocolVectorConfigValidation(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, vc := range protocolVectorTestCases() {
		t.Run(vc.name, func(t *testing.T) {
			base := VectorConfig{
				Vector:      vc.name,
				Targets:     []string{"127.0.0.1:9"},
				Scope:       scope,
				Concurrency: 1,
				Duration:    time.Second,
				MaxRequests: 1,
				Timeout:     time.Second,
			}
			cases := []struct {
				name    string
				mutate  func(*VectorConfig)
				wantErr error
			}{
				{
					name:    "missing scope",
					mutate:  func(c *VectorConfig) { c.Scope = nil },
					wantErr: ErrScopeRequired,
				},
				{
					name:    "hostname target",
					mutate:  func(c *VectorConfig) { c.Targets = []string{"stress-target.invalid:27015"} },
					wantErr: ErrOutOfScope,
				},
				{
					name:   "missing targets",
					mutate: func(c *VectorConfig) { c.Targets = nil },
				},
				{
					name:   "concurrency cap",
					mutate: func(c *VectorConfig) { c.Concurrency = 257 },
				},
				{
					name:   "duration cap",
					mutate: func(c *VectorConfig) { c.Duration = 6 * time.Minute },
				},
				{
					name:   "attempt cap",
					mutate: func(c *VectorConfig) { c.MaxRequests = 10_000_001 },
				},
				{
					name:    "oversized payload_size",
					mutate:  func(c *VectorConfig) { c.PayloadSize = maxProtocolDatagram + 1 },
					wantErr: ErrProtocolPayloadSize,
				},
				{
					name:    "negative payload_size",
					mutate:  func(c *VectorConfig) { c.PayloadSize = -1 },
					wantErr: ErrProtocolPayloadSize,
				},
				{
					name:    "payload_size below packet",
					mutate:  func(c *VectorConfig) { c.PayloadSize = vc.packetLen - 1 },
					wantErr: ErrProtocolPayloadSize,
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					cfg := base
					tc.mutate(&cfg)
					_, err := RunVector(context.Background(), cfg)
					if err == nil {
						t.Fatal("RunVector succeeded, want validation error")
					}
					if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
						t.Fatalf("RunVector error = %v, want %v", err, tc.wantErr)
					}
				})
			}
		})
	}
}

func TestProtocolVectorRateLimitAndCancellation(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pc, ch := listenUDPCollector(t, 8)
	defer pc.Close()

	start := time.Now()
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector:      "teamspeak",
		Targets:     []string{pc.LocalAddr().String()},
		Scope:       scope,
		Concurrency: 4,
		Duration:    2 * time.Second,
		MaxRequests: 3,
		RateLimit:   30,
		Timeout:     time.Second,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("RunVector: %v", err)
	}
	if stats.Sent != 3 || stats.Errors != 0 {
		t.Fatalf("rate-limited stats = %+v", stats)
	}
	if elapsed < 55*time.Millisecond {
		t.Fatalf("rate limit not enforced: 3 packets at 30/s took %v", elapsed)
	}
	for i, pkt := range collectUDPPackets(t, ch, 3) {
		if len(pkt) != 34 {
			t.Fatalf("packet %d length = %d, want 34", i, len(pkt))
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	start = time.Now()
	stats, err = RunVector(ctx, VectorConfig{
		Vector:      "raknet",
		Targets:     []string{pc.LocalAddr().String()},
		Scope:       scope,
		Concurrency: 4,
		Duration:    5 * time.Second,
		MaxRequests: 1_000_000,
		RateLimit:   20,
		Timeout:     time.Second,
	})
	elapsed = time.Since(start)
	if err != nil {
		t.Fatalf("cancelled RunVector: %v", err)
	}
	if stats.Sent < 1 || stats.Sent > 4 {
		t.Fatalf("cancelled run sent %d packets, want 1..4", stats.Sent)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("cancelled run took %v", elapsed)
	}
}

type protocolValidationCase struct {
	name  string
	valid []byte
}

func protocolValidationCases() []protocolValidationCase {
	return []protocolValidationCase{
		{name: "vse", valid: []byte{0xff, 0xff, 0xff, 0xff, 0x49, 0x11, 0x00}},
		{name: "raknet", valid: []byte{0x1c, 0x00, 0x01, 0x02}},
		{name: "raknet-handshake", valid: []byte{0x06, 0x00, 0x01, 0x02}},
		{name: "openvpn", valid: []byte{0x40, 0x00, 0x00, 0x01}},
	}
}

// listenReplyingUDP replies only to the first packet with reply (when
// non-nil) and counts every packet received. Subsequent flood packets are
// drained silently.
func listenReplyingUDP(t *testing.T, reply []byte) (*net.UDPConn, *atomic.Int64) {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	var received atomic.Int64
	go func() {
		buf := make([]byte, 2048)
		for {
			_, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if received.Add(1) == 1 && reply != nil {
				_, _ = pc.WriteToUDP(reply, addr)
			}
		}
	}()
	return pc, &received
}

func TestProtocolResponseValidationAcceptsValidReplies(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, vc := range protocolValidationCases() {
		t.Run(vc.name, func(t *testing.T) {
			pc, received := listenReplyingUDP(t, vc.valid)
			defer pc.Close()
			const attempts int64 = 2
			stats, err := RunVector(context.Background(), VectorConfig{
				Vector:           vc.name,
				Targets:          []string{pc.LocalAddr().String()},
				Scope:            scope,
				Concurrency:      2,
				Duration:         3 * time.Second,
				MaxRequests:      attempts,
				RateLimit:        20000,
				Timeout:          time.Second,
				ResponseTimeout:  200 * time.Millisecond,
				ValidateResponse: true,
			})
			if err != nil {
				t.Fatalf("RunVector: %v", err)
			}
			if stats.Sent != attempts || stats.Errors != 0 {
				t.Fatalf("stats = %+v, want sent=%d errors=0", stats, attempts)
			}
			// 1 probe + 2 flood packets.
			deadline := time.Now().Add(2 * time.Second)
			for received.Load() < attempts+1 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if got := received.Load(); got != attempts+1 {
				t.Fatalf("mock received %d packets, want %d (1 probe + %d flood)", got, attempts+1, attempts)
			}
		})
	}
}

func TestProtocolResponseValidationRejectsInvalidReplies(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	badReplies := map[string][]byte{
		"vse":              {0xff, 0xff, 0xff, 0xff, 0x00, 0x01},
		"raknet":           {0x01, 0x00, 0x00},
		"raknet-handshake": {0x1c, 0x00, 0x00},
		"openvpn":          {0x38, 0x00, 0x00},
	}
	for _, vc := range protocolValidationCases() {
		t.Run(vc.name, func(t *testing.T) {
			pc, received := listenReplyingUDP(t, badReplies[vc.name])
			defer pc.Close()
			_, err := RunVector(context.Background(), VectorConfig{
				Vector:           vc.name,
				Targets:          []string{pc.LocalAddr().String()},
				Scope:            scope,
				Concurrency:      1,
				Duration:         3 * time.Second,
				MaxRequests:      5,
				Timeout:          time.Second,
				ResponseTimeout:  300 * time.Millisecond,
				ValidateResponse: true,
			})
			if !errors.Is(err, ErrProtocolResponseMismatch) {
				t.Fatalf("RunVector error = %v, want ErrProtocolResponseMismatch", err)
			}
			time.Sleep(60 * time.Millisecond)
			if got := received.Load(); got != 1 {
				t.Fatalf("mock received %d packets after mismatch, want only the probe", got)
			}
		})
	}
}

func TestProtocolResponseValidationRejectsShortVseReply(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pc, _ := listenReplyingUDP(t, []byte{0xff, 0xff})
	defer pc.Close()
	_, err = RunVector(context.Background(), VectorConfig{
		Vector: "vse", Targets: []string{pc.LocalAddr().String()}, Scope: scope,
		Concurrency: 1, Duration: time.Second, MaxRequests: 1,
		Timeout: time.Second, ResponseTimeout: 300 * time.Millisecond, ValidateResponse: true,
	})
	if !errors.Is(err, ErrProtocolResponseMismatch) {
		t.Fatalf("short vse reply: error = %v, want ErrProtocolResponseMismatch", err)
	}
}

func TestProtocolResponseValidationTimesOutWithoutFlood(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, vc := range protocolValidationCases() {
		t.Run(vc.name, func(t *testing.T) {
			pc, received := listenReplyingUDP(t, nil)
			defer pc.Close()
			start := time.Now()
			_, err := RunVector(context.Background(), VectorConfig{
				Vector:           vc.name,
				Targets:          []string{pc.LocalAddr().String()},
				Scope:            scope,
				Concurrency:      1,
				Duration:         3 * time.Second,
				MaxRequests:      5,
				Timeout:          time.Second,
				ResponseTimeout:  120 * time.Millisecond,
				ValidateResponse: true,
			})
			elapsed := time.Since(start)
			if !errors.Is(err, ErrProtocolResponseTimeout) {
				t.Fatalf("RunVector error = %v, want ErrProtocolResponseTimeout", err)
			}
			if elapsed > 1500*time.Millisecond {
				t.Fatalf("response timeout took too long: %v", elapsed)
			}
			time.Sleep(60 * time.Millisecond)
			if got := received.Load(); got != 1 {
				t.Fatalf("mock received %d packets after timeout, want only the probe", got)
			}
		})
	}
}

func TestProtocolResponseValidationSkipsTeamSpeak(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Silent server: if validation ran for teamspeak this would time out.
	pc, received := listenReplyingUDP(t, nil)
	defer pc.Close()
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "teamspeak", Targets: []string{pc.LocalAddr().String()}, Scope: scope,
		Concurrency: 1, Duration: 3 * time.Second, MaxRequests: 2,
		Timeout: time.Second, ResponseTimeout: 100 * time.Millisecond, ValidateResponse: true,
	})
	if err != nil {
		t.Fatalf("teamspeak validation should be skipped, got %v", err)
	}
	if stats.Sent != 2 {
		t.Fatalf("teamspeak stats = %+v, want 2 flood packets", stats)
	}
	deadline := time.Now().Add(2 * time.Second)
	for received.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := received.Load(); got != 2 {
		t.Fatalf("mock received %d packets, want 2 flood packets (no probe)", got)
	}
}
