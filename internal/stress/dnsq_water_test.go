package stress

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"atomic-lab/internal/propagation"
)

func collectUDP(t *testing.T, pc *net.UDPConn, want int) [][]byte {
	t.Helper()
	out := make([][]byte, 0, want)
	buf := make([]byte, 2048)
	deadline := time.Now().Add(3 * time.Second)
	for len(out) < want {
		if err := pc.SetReadDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		n, _, err := pc.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("received %d/%d UDP packets: %v", len(out), want, err)
		}
		out = append(out, append([]byte(nil), buf[:n]...))
	}
	return out
}

func TestDNSWaterTortureSuffixAndEDNS0(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	const requests = 24
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "dnsq", Targets: []string{pc.LocalAddr().String()}, Scope: scope,
		Concurrency: 2, Duration: 3 * time.Second, MaxRequests: requests, RateLimit: 100000,
		PayloadSize: 24, DNSSuffix: "Lab.Example.", DNSRandomLabels: 2,
		EDNS0: true, EDNSUDPSize: 1232,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Attempts != requests || stats.Sent != requests || stats.Errors != 0 {
		t.Fatalf("stats=%+v", stats)
	}
	packets := collectUDP(t, pc, requests)
	wantOPT := []byte{0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	var total int64
	seen := make(map[string]bool)
	for i, pkt := range packets {
		total += int64(len(pkt))
		if len(pkt) < 12 {
			t.Fatalf("packet %d too short: %d", i, len(pkt))
		}
		if pkt[4] != 0 || pkt[5] != 1 {
			t.Fatalf("packet %d QDCOUNT=% x", i, pkt[4:6])
		}
		if pkt[10] != 0 || pkt[11] != 1 {
			t.Fatalf("packet %d ARCOUNT=% x, want 1", i, pkt[10:12])
		}
		if len(pkt) < 11 || !bytes.Equal(pkt[len(pkt)-11:], wantOPT) {
			t.Fatalf("packet %d missing EDNS0 OPT: % x", i, pkt[len(pkt)-11:])
		}
		if pkt[2] != 0x01 || pkt[3] != 0x00 {
			t.Fatalf("packet %d flags=% x", i, pkt[2:4])
		}
		name, err := ParseDNSQuestionName(pkt)
		if err != nil {
			t.Fatalf("packet %d qname: %v", i, err)
		}
		const suffix = ".lab.example"
		if !strings.HasSuffix(name, suffix) {
			t.Fatalf("packet %d qname=%q lacks %q", i, name, suffix)
		}
		prefix := strings.TrimSuffix(name, suffix)
		labels := strings.Split(prefix, ".")
		if len(labels) != 2 {
			t.Fatalf("packet %d random labels=%q, want 2", i, prefix)
		}
		for _, label := range labels {
			if label == "" {
				t.Fatalf("packet %d has empty random label in %q", i, name)
			}
			for j := 0; j < len(label); j++ {
				c := label[j]
				if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
					t.Fatalf("packet %d label %q contains invalid byte %q", i, label, c)
				}
			}
		}
		seen[name] = true
	}
	if total != stats.Bytes {
		t.Fatalf("stats.Bytes=%d, packet bytes=%d", stats.Bytes, total)
	}
	if len(seen) < requests-1 {
		t.Fatalf("only %d/%d unique qnames", len(seen), requests)
	}
}

func TestDNSEDNSDefaultUDPSizeAndLegacy(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "dnsq", Targets: []string{pc.LocalAddr().String()}, Scope: scope,
		Concurrency: 1, Duration: 2 * time.Second, MaxRequests: 4, RateLimit: 100000,
		EDNS0: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Sent != 4 {
		t.Fatalf("stats=%+v", stats)
	}
	packets := collectUDP(t, pc, 4)
	for i, pkt := range packets {
		if pkt[10] != 0 || pkt[11] != 1 {
			t.Fatalf("EDNS packet %d ARCOUNT=% x", i, pkt[10:12])
		}
		opt := pkt[len(pkt)-11:]
		if opt[2] != 0x29 || opt[3] != 0x04 || opt[4] != 0xd0 {
			t.Fatalf("EDNS packet %d OPT=% x, want default UDP size 1232", i, opt)
		}
	}

	// Legacy path: no DNS extensions, ARCOUNT=0 and no OPT record.
	stats, err = RunVector(context.Background(), VectorConfig{
		Vector: "dnsq", Targets: []string{pc.LocalAddr().String()}, Scope: scope,
		Concurrency: 1, Duration: 2 * time.Second, MaxRequests: 3, RateLimit: 100000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Sent != 3 {
		t.Fatalf("legacy stats=%+v", stats)
	}
	legacy := collectUDP(t, pc, 3)
	for i, pkt := range legacy {
		if pkt[10] != 0 || pkt[11] != 0 {
			t.Fatalf("legacy packet %d ARCOUNT=% x, want 0", i, pkt[10:12])
		}
		tail := pkt[len(pkt)-4:]
		if !bytes.Equal(tail, []byte{0x00, 0x01, 0x00, 0x01}) {
			t.Fatalf("legacy packet %d tail=% x, want A/IN", i, tail)
		}
	}
}

func TestDNSOptionsValidationBeforeSend(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	cases := []struct {
		name string
		cfg  VectorConfig
	}{
		{name: "bad suffix double dot", cfg: VectorConfig{DNSSuffix: "bad..zone"}},
		{name: "bad suffix underscore", cfg: VectorConfig{DNSSuffix: "bad_zone.example"}},
		{name: "too many labels", cfg: VectorConfig{DNSRandomLabels: 4}},
		{name: "edns size without edns", cfg: VectorConfig{EDNSUDPSize: 1232}},
		{name: "edns size too small", cfg: VectorConfig{EDNS0: true, EDNSUDPSize: 511}},
		{name: "edns size too large", cfg: VectorConfig{EDNS0: true, EDNSUDPSize: 1233}},
		{name: "budget cannot fit labels", cfg: VectorConfig{DNSSuffix: "lab.example", DNSRandomLabels: 2, PayloadSize: 3}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			cfg.Vector = "dnsq"
			cfg.Targets = []string{pc.LocalAddr().String()}
			cfg.Scope = scope
			cfg.Concurrency = 1
			cfg.Duration = time.Second
			cfg.MaxRequests = 1
			cfg.RateLimit = 100000
			if _, err := RunVector(context.Background(), cfg); err == nil {
				t.Fatal("RunVector accepted invalid DNS options")
			}
		})
	}
	_ = pc.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	buf := make([]byte, 512)
	if n, _, readErr := pc.ReadFromUDP(buf); readErr == nil {
		t.Fatalf("invalid DNS options sent %d bytes", n)
	}
}

func TestDNSSuffixBudgetFitsWireLimit(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	// 30 labels of 8 chars: suffix wire is 270 bytes, which cannot fit a
	// random label plus root in a 255-byte QNAME.
	longZone := strings.TrimSuffix(strings.Repeat("abcdefgh.", 30), ".")
	_, err = RunVector(context.Background(), VectorConfig{
		Vector: "dnsq", Targets: []string{pc.LocalAddr().String()}, Scope: scope,
		Concurrency: 1, Duration: time.Second, MaxRequests: 1, RateLimit: 100000,
		DNSSuffix: longZone,
	})
	if err == nil {
		t.Fatal("RunVector accepted an overlong DNS suffix")
	}
}
