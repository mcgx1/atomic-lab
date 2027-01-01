package stress

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"strings"
)

// dnsQueryPlan holds validated dnsq options. The zero/legacy form delegates to
// buildDNSQuery so existing random-only callers keep their exact behavior.
type dnsQueryPlan struct {
	labelMax     int
	suffixWire   []byte
	suffixName   string
	randomLabels int
	edns         bool
	udpSize      uint16
	enhanced     bool
}

func isALNUM(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func validDNSLabel(label string) error {
	if len(label) < 1 || len(label) > 63 {
		return fmt.Errorf("label length %d outside 1..63", len(label))
	}
	if !isALNUM(label[0]) || !isALNUM(label[len(label)-1]) {
		return fmt.Errorf("label %q must start and end with a letter or digit", label)
	}
	for i := 1; i < len(label)-1; i++ {
		c := label[i]
		if !isALNUM(c) && c != '-' {
			return fmt.Errorf("label %q contains invalid byte 0x%02x", label, c)
		}
	}
	return nil
}

// encodeDNSSuffix normalizes a configured zone suffix and returns both its
// wire-format bytes (without the terminating root zero) and canonical text.
func encodeDNSSuffix(raw string) ([]byte, string, error) {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimSuffix(raw, ".")
	if raw == "" {
		return nil, "", fmt.Errorf("empty dns suffix")
	}
	raw = strings.ToLower(raw)
	labels := strings.Split(raw, ".")
	wire := make([]byte, 0, len(raw)+len(labels))
	for _, label := range labels {
		if err := validDNSLabel(label); err != nil {
			return nil, "", err
		}
		wire = append(wire, byte(len(label)))
		wire = append(wire, label...)
	}
	if len(wire)+1+2 > 255 {
		// Leave at least the root label and the smallest possible random label.
		return nil, "", fmt.Errorf("dns suffix wire length %d leaves no room for random labels", len(wire))
	}
	return wire, strings.Join(labels, "."), nil
}

func newDNSQueryPlan(cfg VectorConfig, labelMax int) (*dnsQueryPlan, error) {
	if cfg.DNSRandomLabels < 0 || cfg.DNSRandomLabels > 3 {
		return nil, fmt.Errorf("stress: dns_random_labels %d outside 0..3", cfg.DNSRandomLabels)
	}
	if cfg.EDNSUDPSize < 0 {
		return nil, fmt.Errorf("stress: edns_udp_size %d is negative", cfg.EDNSUDPSize)
	}
	if !cfg.EDNS0 && cfg.EDNSUDPSize != 0 {
		return nil, fmt.Errorf("stress: edns_udp_size requires edns0=true")
	}
	udpSize := 0
	if cfg.EDNS0 {
		udpSize = cfg.EDNSUDPSize
		if udpSize == 0 {
			udpSize = 1232
		}
		if udpSize < 512 || udpSize > 1232 {
			return nil, fmt.Errorf("stress: edns_udp_size %d outside 512..1232", udpSize)
		}
	}

	plan := &dnsQueryPlan{
		labelMax:     labelMax,
		randomLabels: cfg.DNSRandomLabels,
		edns:         cfg.EDNS0,
		udpSize:      uint16(udpSize),
	}
	if raw := strings.TrimSpace(cfg.DNSSuffix); raw != "" {
		wire, name, err := encodeDNSSuffix(raw)
		if err != nil {
			return nil, fmt.Errorf("stress: invalid dns_suffix %q: %w", cfg.DNSSuffix, err)
		}
		plan.suffixWire = wire
		plan.suffixName = name
	}
	plan.enhanced = len(plan.suffixWire) > 0 || plan.randomLabels > 0 || plan.edns || cfg.EDNSUDPSize != 0
	if !plan.enhanced {
		return plan, nil
	}

	maxRandomWire := 255 - 1 - len(plan.suffixWire)
	if maxRandomWire < 2 {
		return nil, fmt.Errorf("stress: dns suffix leaves no room for a random subdomain")
	}
	budget := labelMax
	if budget > maxRandomWire {
		budget = maxRandomWire
	}
	if plan.randomLabels > 0 {
		if budget < 2*plan.randomLabels {
			return nil, fmt.Errorf("stress: payload_size %d cannot encode %d non-empty random labels", labelMax, plan.randomLabels)
		}
	} else if budget < 2 {
		return nil, fmt.Errorf("stress: payload_size %d cannot encode a non-empty random label", labelMax)
	}
	plan.labelMax = budget
	return plan, nil
}

func (p *dnsQueryPlan) build() ([]byte, error) {
	if !p.enhanced {
		return buildDNSQuery(p.labelMax), nil
	}
	n := p.randomLabels
	if n == 0 {
		maxN := p.labelMax / 2
		if maxN < 1 {
			return nil, fmt.Errorf("stress: dns label budget %d too small", p.labelMax)
		}
		if maxN > 3 {
			maxN = 3
		}
		n = 1 + rand.IntN(maxN)
	}
	if p.labelMax < 2*n {
		return nil, fmt.Errorf("stress: dns label budget %d too small for %d labels", p.labelMax, n)
	}

	lengths := make([]int, n)
	for i := range lengths {
		lengths[i] = 1 // each label already costs one length byte + one character
	}
	remaining := p.labelMax - 2*n
	for i := 0; i < n && remaining > 0; i++ {
		maxAdd := 62 // 63-character label minus the initial one character
		if remaining < maxAdd {
			maxAdd = remaining
		}
		add := rand.IntN(maxAdd + 1)
		lengths[i] += add
		remaining -= add
	}

	capacity := 12 + p.labelMax + len(p.suffixWire) + 1 + 4
	if p.edns {
		capacity += 11
	}
	pkt := make([]byte, 12, capacity)
	binary.BigEndian.PutUint16(pkt[0:2], uint16(rand.Uint32()))
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // RD=1
	pkt[4], pkt[5] = 0, 1                        // QDCOUNT=1
	if p.edns {
		pkt[10], pkt[11] = 0, 1 // ARCOUNT=1
	}
	for _, length := range lengths {
		label := randomLabel(length)
		pkt = append(pkt, byte(length))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, p.suffixWire...)
	pkt = append(pkt, 0x00)       // root label
	pkt = append(pkt, 0x00, 0x01) // QTYPE=A
	pkt = append(pkt, 0x00, 0x01) // QCLASS=IN
	if p.edns {
		pkt = append(pkt,
			0x00,       // OPT owner name: root
			0x00, 0x29, // TYPE=OPT (41)
			byte(p.udpSize>>8), byte(p.udpSize),
			0x00, 0x00, 0x00, 0x00, // extended RCODE/version/flags (DO=0)
			0x00, 0x00, // RDLENGTH=0, no options
		)
	}

	qnameEnd := len(pkt) - 4
	if p.edns {
		qnameEnd -= 11
	}
	if qnameEnd-12 > 255 {
		return nil, fmt.Errorf("stress: encoded qname %d bytes exceeds 255", qnameEnd-12)
	}
	return pkt, nil
}
