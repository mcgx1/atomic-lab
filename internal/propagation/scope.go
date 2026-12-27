package propagation

import (
	"fmt"
	"net"
	"strings"
)

// Scope enforces that lab propagation only touches explicitly allowed CIDRs
// and never protected addresses (C2, propagator, gateway, etc.).
type Scope struct {
	allowed   []*net.IPNet
	protected map[string]bool
}

// NewScope compiles allowed CIDRs and protected IPs. An empty allow-list
// denies every target (fail closed).
func NewScope(allowedCIDRs, protectedIPs []string) (*Scope, error) {
	s := &Scope{protected: make(map[string]bool)}
	for _, raw := range allowedCIDRs {
		cidr := strings.TrimSpace(raw)
		if cidr == "" {
			continue
		}
		_, ipnet, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("propagation: invalid allowed CIDR %q: %w", raw, err)
		}
		s.allowed = append(s.allowed, ipnet)
	}
	for _, raw := range protectedIPs {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil {
			return nil, fmt.Errorf("propagation: invalid protected IP %q", raw)
		}
		s.protected[ip.String()] = true
	}
	return s, nil
}

// Contains reports whether ip is inside an allowed CIDR and not protected.
func (s *Scope) Contains(ip net.IP) bool {
	if s == nil || ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if s.protected[ip.String()] {
		return false
	}
	for _, n := range s.allowed {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// CheckAddr validates a target IP/host literal. Hostnames are rejected because
// they could resolve outside the allow-list between check and use.
func (s *Scope) CheckAddr(addr string) error {
	ip := net.ParseIP(strings.TrimSpace(addr))
	if ip == nil {
		return fmt.Errorf("%w: %q is not an IP literal", ErrOutOfScope, addr)
	}
	if !s.Contains(ip) {
		return fmt.Errorf("%w: %s", ErrOutOfScope, addr)
	}
	return nil
}

// CheckCIDR verifies that an entire CIDR is inside the allowed networks and
// contains no protected IP. It is used by C2-side policy enforcement before
// persisting jobs or expanding autopilot/discovery targets.
func (s *Scope) CheckCIDR(raw string) error {
	if s == nil {
		return ErrOutOfScope
	}
	_, n, err := net.ParseCIDR(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("%w: invalid CIDR %q", ErrOutOfScope, raw)
	}
	ones, bits := n.Mask.Size()
	allowed := false
	for _, a := range s.allowed {
		aones, abits := a.Mask.Size()
		if abits == bits && aones <= ones && a.Contains(n.IP) {
			allowed = true
			break
		}
	}
	if !allowed {
		return fmt.Errorf("%w: CIDR %s", ErrOutOfScope, raw)
	}
	return nil
}

// Check validates a target address and port.
func (s *Scope) Check(t Target) error {
	if t.Port < 1 || t.Port > 65535 {
		return fmt.Errorf("%w: invalid port %d", ErrOutOfScope, t.Port)
	}
	return s.CheckAddr(t.Address)
}

// Allowed returns the normalized allowed CIDR strings (for diagnostics).
func (s *Scope) Allowed() []string {
	if s == nil {
		return nil
	}
	out := make([]string, 0, len(s.allowed))
	for _, n := range s.allowed {
		out = append(out, n.String())
	}
	return out
}
