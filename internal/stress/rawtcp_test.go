package stress

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"runtime"
	"testing"

	"atomic-lab/internal/propagation"
)

func TestBuildRawTCPACKPacket(t *testing.T) {
	src := net.ParseIP("192.0.2.10")
	dst := net.ParseIP("198.51.100.20")
	const (
		srcPort = uint16(40000)
		dstPort = uint16(443)
		seq     = uint32(0x11223344)
		ack     = uint32(0x55667788)
		window  = uint16(64240)
	)
	pkt, err := buildRawTCPPacket(rawTCPSegment{
		srcIP: src, dstIP: dst, srcPort: srcPort, dstPort: dstPort,
		seq: seq, ack: ack, flags: 0x10, window: window,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pkt) != 40 {
		t.Fatalf("packet length=%d, want 40", len(pkt))
	}
	if pkt[0] != 0x45 || pkt[9] != 6 {
		t.Fatalf("IPv4 version/IHL/proto=%x/%d", pkt[0], pkt[9])
	}
	if total := binary.BigEndian.Uint16(pkt[2:4]); total != 40 {
		t.Fatalf("IPv4 total length=%d, want 40", total)
	}
	if ttl := pkt[8]; ttl != 64 {
		t.Fatalf("TTL=%d, want 64", ttl)
	}
	if !net.IP(pkt[12:16]).Equal(src) || !net.IP(pkt[16:20]).Equal(dst) {
		t.Fatalf("src/dst=%v/%v", net.IP(pkt[12:16]), net.IP(pkt[16:20]))
	}
	hdrNoSum := append([]byte(nil), pkt[:20]...)
	hdrNoSum[10], hdrNoSum[11] = 0, 0
	if got, want := binary.BigEndian.Uint16(pkt[10:12]), inetChecksum(hdrNoSum); got != want {
		t.Fatalf("IPv4 checksum field=%#x, want %#x", got, want)
	}
	if inetChecksum(pkt[:20]) != 0 {
		t.Fatalf("IPv4 header checksum does not verify: %#x", inetChecksum(pkt[:20]))
	}
	if binary.BigEndian.Uint16(pkt[20:22]) != srcPort || binary.BigEndian.Uint16(pkt[22:24]) != dstPort {
		t.Fatalf("TCP ports=%d/%d", binary.BigEndian.Uint16(pkt[20:22]), binary.BigEndian.Uint16(pkt[22:24]))
	}
	if binary.BigEndian.Uint32(pkt[24:28]) != seq || binary.BigEndian.Uint32(pkt[28:32]) != ack {
		t.Fatalf("seq/ack=%#x/%#x", binary.BigEndian.Uint32(pkt[24:28]), binary.BigEndian.Uint32(pkt[28:32]))
	}
	if pkt[32] != 0x50 || pkt[33] != 0x10 {
		t.Fatalf("data offset/flags=%#x/%#x, want 0x50/0x10(ACK only)", pkt[32], pkt[33])
	}
	if pkt[33]&0x02 != 0 || pkt[33]&0x04 != 0 {
		t.Fatalf("ACK packet unexpectedly has SYN or RST: %#x", pkt[33])
	}
	if binary.BigEndian.Uint16(pkt[34:36]) != window {
		t.Fatalf("window=%d, want %d", binary.BigEndian.Uint16(pkt[34:36]), window)
	}
	pseudo := make([]byte, 12+20)
	copy(pseudo[0:4], pkt[12:16])
	copy(pseudo[4:8], pkt[16:20])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], 20)
	copy(pseudo[12:], pkt[20:40])
	if inetChecksum(pseudo) != 0 {
		t.Fatalf("TCP checksum does not verify over pseudo-header: %#x", inetChecksum(pseudo))
	}
}

func TestBuildRawTCPPacketRejectsIPv6(t *testing.T) {
	_, err := buildRawTCPPacket(rawTCPSegment{
		srcIP: net.ParseIP("2001:db8::1"), dstIP: net.ParseIP("2001:db8::2"),
		srcPort: 12345, dstPort: 80, flags: 0x10, window: 64240,
	})
	if err == nil {
		t.Fatal("buildRawTCPPacket accepted IPv6 addresses")
	}
}

func TestACKUnavailableOutsideLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux raw ACK is covered by cross-compilation; runtime requires CAP_NET_RAW")
	}
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = RunVector(context.Background(), VectorConfig{
		Vector: "ack", Targets: []string{"127.0.0.1:9"}, Scope: scope, MaxRequests: 1,
	})
	if !errors.Is(err, ErrRawSocket) {
		t.Fatalf("ack on %s error=%v, want ErrRawSocket", runtime.GOOS, err)
	}
}
