package stress

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
)

// inetChecksum computes the RFC 1071 one's-complement checksum used by IPv4
// and TCP pseudo-headers. It is kept platform-neutral so packet layouts can be
// tested on non-Linux hosts.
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

type rawTCPSegment struct {
	srcIP, dstIP     net.IP
	srcPort, dstPort uint16
	seq, ack         uint32
	flags            uint8
	window           uint16
	payload          []byte
}

// buildRawTCPPacket crafts one IPv4 + TCP segment with valid IPv4 and TCP
// checksums. The caller supplies the source address; no source spoofing is
// performed by this module.
func buildRawTCPPacket(seg rawTCPSegment) ([]byte, error) {
	src4, dst4 := seg.srcIP.To4(), seg.dstIP.To4()
	if src4 == nil || dst4 == nil {
		return nil, errors.New("stress: raw TCP segment requires IPv4 addresses")
	}
	if len(seg.payload) > 65535-20-20 {
		return nil, errors.New("stress: raw TCP payload too large")
	}
	tcpLen := 20 + len(seg.payload)
	totalLen := 20 + tcpLen
	pkt := make([]byte, totalLen)
	// IPv4 header
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], uint16(rand.Uint32()))
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // DF
	pkt[8] = 64
	pkt[9] = 6 // TCP
	copy(pkt[12:16], src4)
	copy(pkt[16:20], dst4)
	binary.BigEndian.PutUint16(pkt[10:12], inetChecksum(pkt[:20]))
	// TCP header
	binary.BigEndian.PutUint16(pkt[20:22], seg.srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], seg.dstPort)
	binary.BigEndian.PutUint32(pkt[24:28], seg.seq)
	binary.BigEndian.PutUint32(pkt[28:32], seg.ack)
	pkt[32] = 0x50 // data offset: five 32-bit words
	pkt[33] = seg.flags
	binary.BigEndian.PutUint16(pkt[34:36], seg.window)
	copy(pkt[40:], seg.payload)
	pseudo := make([]byte, 12+tcpLen)
	copy(pseudo[0:4], src4)
	copy(pseudo[4:8], dst4)
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(tcpLen))
	copy(pseudo[12:], pkt[20:])
	binary.BigEndian.PutUint16(pkt[36:38], inetChecksum(pseudo))
	return pkt, nil
}
