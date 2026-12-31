package main

import "testing"

func TestPrefixesOverlapAllPrefixLengths(t *testing.T) {
	cases := []struct {
		name  string
		aAddr uint32
		aBits uint8
		bAddr uint32
		bBits uint8
		want  bool
	}{
		{"default route overlaps anything", 0, 0, 0x7f000001, 32, true},
		{"anything overlaps default route", 0x7f000001, 32, 0, 0, true},
		{"two default routes", 0, 0, 0, 0, true},
		{"host inside /8", 0x0a000000, 8, 0x0a010203, 32, true},
		{"disjoint /8s", 0x0a000000, 8, 0x0b000001, 32, false},
		{"superset /8 vs /9", 0x0a000000, 8, 0x0a000000, 9, true},
		{"other half of /9", 0x0a000000, 9, 0x0a800000, 9, false},
		{"exact /32 match", 0x7f000001, 32, 0x7f000001, 32, true},
		{"exact /32 mismatch", 0x7f000001, 32, 0x7f000002, 32, false},
		{"duplicate /24", 0xc0a80100, 24, 0xc0a801ff, 24, true},
		{"neighbouring /24", 0xc0a80100, 24, 0xc0a80200, 24, false},
		{"loopback /8 vs /32", 0x7f000000, 8, 0x7f000001, 32, true},
		{"mask 33 rejected", 0x0a000000, 33, 0x0a000001, 32, false},
		{"mask 33 rejected on other side", 0x0a000001, 32, 0x0a000000, 33, false},
		{"both /31", 0xc0a80100, 31, 0xc0a80101, 31, true},
		{"adjacent /31", 0xc0a80100, 31, 0xc0a80102, 31, false},
	}
	for _, tc := range cases {
		if got := prefixesOverlap(tc.aAddr, tc.aBits, tc.bAddr, tc.bBits); got != tc.want {
			t.Errorf("%s: prefixesOverlap(%x/%d, %x/%d) = %v, want %v",
				tc.name, tc.aAddr, tc.aBits, tc.bAddr, tc.bBits, got, tc.want)
		}
	}
}

func TestParseWhitelistEntry(t *testing.T) {
	addr, bits, ok := parseWhitelistEntry("10.0.0.0", 8)
	if !ok || addr != 0x0a000000 || bits != 8 {
		t.Errorf("parse 10.0.0.0/8 = %x/%d ok=%v", addr, bits, ok)
	}
	addr, bits, ok = parseWhitelistEntry(" 192.168.1.5 ", 32)
	if !ok || addr != 0xc0a80105 || bits != 32 {
		t.Errorf("parse padded 192.168.1.5/32 = %x/%d ok=%v", addr, bits, ok)
	}
	// IPv4-mapped IPv6 is a valid IPv4 address and must be accepted via To4.
	if _, _, ok := parseWhitelistEntry("::ffff:10.0.0.1", 32); !ok {
		t.Error("IPv4-mapped IPv6 rejected")
	}
	for _, bad := range []struct {
		prefix string
		mask   uint8
	}{
		{"garbage", 8},
		{"", 8},
		{"::1", 128},
		{"2001:db8::1", 64},
		{"10.0.0.0", 33},
		{"10.0.0.0", 255},
		{"10.0.0.0/8", 8},
	} {
		if _, _, ok := parseWhitelistEntry(bad.prefix, bad.mask); ok {
			t.Errorf("parseWhitelistEntry(%q, %d) accepted, want invalid", bad.prefix, bad.mask)
		}
	}
}
