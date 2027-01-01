package campaign

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"atomic-lab/internal/propagation"
)

const (
	DefaultRate           = 100
	DefaultConcurrency    = 16
	DefaultDurationSec    = 10
	DefaultMaxRequests    = int64(100000)
	DefaultTimeoutMs      = 3000
	MaxRate               = 1_000_000
	MaxConcurrency        = 256
	MaxDurationSec        = 300
	MaxRequestsCap        = int64(10_000_000)
	MaxTimeoutMs          = 600_000
	MaxCampaignNodes      = 1000
	MaxDispatchConcurrent = 32
	APINoScheduledStart   = "C2 API/agent schema has no start_at field; launch waits client-side until start_at, then POSTs tasks. Clock skew and per-request latency limit synchronization."
)

var (
	campaignNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$`)
	campaignIDRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`)
)

var knownVectors = map[string]bool{
	"http": true, "http2": true, "h2-rapid-reset": true, "h2-continuation": true,
	"h2-settings": true, "h2-ping": true, "h2-empty-data": true,
	"udp": true, "tcp": true, "syn": true, "ack": true, "slowloris": true,
	"slowpost": true, "slowpost-chunked": true, "slowread": true,
	"dnsq": true, "dns": true, "nxdomain": true, "tls-handshake": true,
	"teamspeak": true, "raknet": true, "raknet-handshake": true,
	"openvpn": true, "vse": true,
}

var reservedPayloadKeys = map[string]bool{
	"vector": true, "targets": true, "urls": true, "allowed_cidrs": true,
	"protected_ips": true, "rate": true, "concurrency": true, "duration_sec": true,
	"max_requests": true, "timeout_ms": true, "start_at": true, "campaign_id": true,
}

// PlanInput is the campaign-level request before fan-out. Core fields are
// explicit arguments; ExtraOptions carries vector-specific agent payload
// options (for example h2_mode, edns0, tcp_stream, cache_bust).
type PlanInput struct {
	CampaignID      string
	Name            string
	Vector          string
	URLs            []string
	Targets         []string
	AllowedCIDRs    []string
	ProtectedIPs    []string
	Rate            int
	Concurrency     int
	DurationSec     int
	MaxRequests     int64
	TimeoutMs       int
	Priority        int
	StartAt         *time.Time
	ExtraOptions    map[string]any
	AllowPublicCIDR bool
}

// NodePlan is one per-agent payload plan. Payload is a JSON object ready to be
// embedded in an attack task request.
type NodePlan struct {
	Index   int             `json:"index"`
	AgentID string          `json:"agent_id"`
	Arch    string          `json:"arch,omitempty"`
	OS      string          `json:"os,omitempty"`
	TaskID  string          `json:"task_id"`
	StartAt *time.Time      `json:"start_at,omitempty"`
	Payload json.RawMessage `json:"payload"`
}

// Plan is the dry-run/launch plan.
type Plan struct {
	CampaignID      string     `json:"campaign_id"`
	Name            string     `json:"name"`
	GeneratedAt     time.Time  `json:"generated_at"`
	Vector          string     `json:"vector"`
	StartAt         *time.Time `json:"start_at,omitempty"`
	APIScheduling   string     `json:"api_scheduling"`
	Priority        int        `json:"priority"`
	Rate            int        `json:"rate"`
	Concurrency     int        `json:"concurrency"`
	DurationSec     int        `json:"duration_sec"`
	MaxRequests     int64      `json:"max_requests"`
	TimeoutMs       int        `json:"timeout_ms"`
	AllowedCIDRs    []string   `json:"allowed_cidrs"`
	ProtectedIPs    []string   `json:"protected_ips,omitempty"`
	NodeCount       int        `json:"node_count"`
	Nodes           []NodePlan `json:"nodes"`
	Notes           []string   `json:"notes"`
	AllowPublicCIDR bool       `json:"allow_public_cidr,omitempty"`
}

func ValidateCampaignName(name string) error {
	if !campaignNameRE.MatchString(name) {
		return fmt.Errorf("campaign: invalid campaign name %q (use 1..48 chars [A-Za-z0-9._-], starting alphanumeric)", name)
	}
	return nil
}

func ValidateCampaignID(id string) error {
	if !campaignIDRE.MatchString(id) {
		return fmt.Errorf("campaign: invalid campaign id %q", id)
	}
	return nil
}

// GenerateCampaignID returns a unique, filename-safe campaign ID.
func GenerateCampaignID(name string, now time.Time, randomBytes []byte) (string, error) {
	if err := ValidateCampaignName(name); err != nil {
		return "", err
	}
	if len(randomBytes) < 4 {
		return "", errors.New("campaign: need at least 4 random bytes for campaign id")
	}
	id := fmt.Sprintf("%s-%s-%s", name, now.UTC().Format("20060102T150405Z"), hex.EncodeToString(randomBytes[:4]))
	return id, ValidateCampaignID(id)
}

func isURLVector(vector string) bool {
	switch vector {
	case "http", "http2", "slowread", "h2-rapid-reset", "h2-continuation", "h2-settings", "h2-ping", "h2-empty-data":
		return true
	default:
		return false
	}
}

func isH2Vector(vector string) bool {
	return vector == "http2" || strings.HasPrefix(vector, "h2-")
}

var labCIDRTexts = []string{
	"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
	"169.254.0.0/16", "100.64.0.0/10", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
	"::1/128", "fc00::/7", "fe80::/10", "2001:db8::/32",
}

// IsLabCIDR reports whether the CIDR lies wholly within a loopback, private,
// link-local, shared, IPv6 ULA, or documentation range.
func IsLabCIDR(n *net.IPNet) bool {
	if n == nil {
		return false
	}
	nn, nbits := n.Mask.Size()
	for _, raw := range labCIDRTexts {
		_, outer, err := net.ParseCIDR(raw)
		if err != nil {
			continue
		}
		on, obits := outer.Mask.Size()
		if obits == nbits && nn >= on && outer.Contains(n.IP) {
			return true
		}
	}
	return false
}

func normalizeScope(allowed, protected []string, allowPublic bool) (*propagation.Scope, []string, []string, error) {
	if len(allowed) == 0 {
		return nil, nil, nil, errors.New("campaign: allowed_cidrs is required (explicit lab scope)")
	}
	normAllowed := make([]string, 0, len(allowed))
	seen := make(map[string]bool)
	for _, raw := range allowed {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return nil, nil, nil, errors.New("campaign: empty CIDR in allowed_cidrs")
		}
		_, n, err := net.ParseCIDR(raw)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("campaign: invalid allowed CIDR %q: %w", raw, err)
		}
		if !allowPublic && !IsLabCIDR(n) {
			return nil, nil, nil, fmt.Errorf("campaign: allowed CIDR %s is not a lab/private range (use --allow-public-cidr only for an explicitly isolated range)", n.String())
		}
		s := n.String()
		if !seen[s] {
			seen[s] = true
			normAllowed = append(normAllowed, s)
		}
	}
	normProtected := make([]string, 0, len(protected))
	for _, raw := range protected {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		ip := net.ParseIP(raw)
		if ip == nil {
			return nil, nil, nil, fmt.Errorf("campaign: invalid protected IP %q", raw)
		}
		normProtected = append(normProtected, ip.String())
	}
	scope, err := propagation.NewScope(normAllowed, normProtected)
	if err != nil {
		return nil, nil, nil, err
	}
	return scope, normAllowed, normProtected, nil
}

func urlPort(u *url.URL) (int, error) {
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return 0, fmt.Errorf("invalid port %q", p)
		}
		return n, nil
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return 80, nil
	case "https":
		return 443, nil
	default:
		return 0, fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
}

func normalizeScopedURL(raw, vector, h2Mode string, scope *propagation.Scope) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return nil, fmt.Errorf("campaign: invalid URL %q", raw)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("campaign: unsupported URL scheme in %q", raw)
	}
	if u.User != nil {
		return nil, fmt.Errorf("campaign: URL userinfo is not allowed: %q", raw)
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil {
		return nil, fmt.Errorf("%w: URL host %q is not an IP literal", ErrOutOfScope, u.Hostname())
	}
	port, err := urlPort(u)
	if err != nil {
		return nil, fmt.Errorf("campaign: invalid URL %q: %w", raw, err)
	}
	if err := scope.Check(propagation.Target{Address: ip.String(), Port: port, Protocol: vector}); err != nil {
		return nil, fmt.Errorf("%w: URL %s outside allowed CIDRs", ErrOutOfScope, raw)
	}
	if vector == "slowread" && u.Scheme != "http" {
		return nil, fmt.Errorf("campaign: slowread only supports http:// URLs")
	}
	if isH2Vector(vector) {
		switch h2Mode {
		case "tls-alpn":
			if u.Scheme != "https" {
				return nil, errors.New("campaign: h2_mode tls-alpn requires https URLs")
			}
		case "h2c-prior":
			if u.Scheme != "http" {
				return nil, errors.New("campaign: h2_mode h2c-prior requires http URLs")
			}
		}
	}
	u.Fragment = ""
	return u, nil
}

func normalizeScopedTarget(raw, vector string, scope *propagation.Scope) (string, error) {
	raw = strings.TrimSpace(raw)
	host, portText, err := net.SplitHostPort(raw)
	if err != nil {
		return "", fmt.Errorf("campaign: invalid target %q (want IP:port): %w", raw, err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", fmt.Errorf("%w: target %q is not an IP literal", ErrOutOfScope, raw)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("campaign: invalid port in target %q", raw)
	}
	if err := scope.Check(propagation.Target{Address: ip.String(), Port: port, Protocol: vector}); err != nil {
		return "", fmt.Errorf("%w: target %s outside allowed CIDRs", ErrOutOfScope, raw)
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
}

var ErrOutOfScope = errors.New("campaign: target outside allowed CIDRs")
var ErrNoAgents = errors.New("campaign: no online agents selected")

func normalizeCore(in PlanInput) (rate, conc, duration, timeout, priority int, maxReq int64, err error) {
	rate = in.Rate
	if rate == 0 {
		rate = DefaultRate
	}
	if rate < 0 || rate > MaxRate {
		err = fmt.Errorf("campaign: rate %d outside 0..%d", in.Rate, MaxRate)
		return
	}
	conc = in.Concurrency
	if conc == 0 {
		conc = DefaultConcurrency
	}
	if conc < 1 || conc > MaxConcurrency {
		err = fmt.Errorf("campaign: concurrency %d outside 1..%d", in.Concurrency, MaxConcurrency)
		return
	}
	duration = in.DurationSec
	if duration == 0 {
		duration = DefaultDurationSec
	}
	if duration < 1 || duration > MaxDurationSec {
		err = fmt.Errorf("campaign: duration_sec %d outside 1..%d", in.DurationSec, MaxDurationSec)
		return
	}
	maxReq = in.MaxRequests
	if maxReq == 0 {
		maxReq = DefaultMaxRequests
	}
	if maxReq < 1 || maxReq > MaxRequestsCap {
		err = fmt.Errorf("campaign: max_requests %d outside 1..%d", in.MaxRequests, MaxRequestsCap)
		return
	}
	timeout = in.TimeoutMs
	if timeout == 0 {
		timeout = DefaultTimeoutMs
	}
	if timeout < 1 || timeout > MaxTimeoutMs {
		err = fmt.Errorf("campaign: timeout_ms %d outside 1..%d", in.TimeoutMs, MaxTimeoutMs)
		return
	}
	priority = in.Priority
	if priority < 0 || priority > 100 {
		err = fmt.Errorf("campaign: priority %d outside 0..100", in.Priority)
		return
	}
	return
}

// BuildPlan validates all campaign inputs, enforces explicit lab CIDR Scope,
// builds one attack payload per selected agent, and assigns deterministic task
// IDs. It performs no network I/O.
func BuildPlan(in PlanInput, agents []Agent, now time.Time) (*Plan, error) {
	if err := ValidateCampaignName(in.Name); err != nil {
		return nil, err
	}
	if err := ValidateCampaignID(in.CampaignID); err != nil {
		return nil, err
	}
	vector := strings.ToLower(strings.TrimSpace(in.Vector))
	if !knownVectors[vector] {
		return nil, fmt.Errorf("campaign: unknown vector %q", in.Vector)
	}
	rate, conc, duration, timeout, priority, maxReq, err := normalizeCore(in)
	if err != nil {
		return nil, err
	}
	scope, normAllowed, normProtected, err := normalizeScope(in.AllowedCIDRs, in.ProtectedIPs, in.AllowPublicCIDR)
	if err != nil {
		return nil, err
	}

	extra := make(map[string]any, len(in.ExtraOptions))
	for k, v := range in.ExtraOptions {
		if reservedPayloadKeys[k] {
			return nil, fmt.Errorf("campaign: attack-options must not override reserved key %q", k)
		}
		extra[k] = v
	}
	h2Mode := ""
	if raw, ok := extra["h2_mode"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, errors.New("campaign: attack-options h2_mode must be a string")
		}
		h2Mode = strings.ToLower(strings.TrimSpace(s))
		switch h2Mode {
		case "", "tls-alpn", "h2c-prior":
		default:
			return nil, fmt.Errorf("campaign: unsupported h2_mode %q", s)
		}
	}

	urlVector := isURLVector(vector)
	if urlVector {
		if len(in.URLs) == 0 {
			return nil, fmt.Errorf("campaign: vector %s requires at least one --url", vector)
		}
		if len(in.Targets) != 0 {
			return nil, fmt.Errorf("campaign: vector %s uses --url, not --target", vector)
		}
	} else {
		if len(in.Targets) == 0 {
			return nil, fmt.Errorf("campaign: vector %s requires at least one --target IP:port", vector)
		}
		if len(in.URLs) != 0 {
			return nil, fmt.Errorf("campaign: vector %s uses --target, not --url", vector)
		}
	}

	normURLs := make([]string, 0, len(in.URLs))
	firstScheme := ""
	for _, raw := range in.URLs {
		u, err := normalizeScopedURL(raw, vector, h2Mode, scope)
		if err != nil {
			return nil, err
		}
		if isH2Vector(vector) {
			if firstScheme == "" {
				firstScheme = u.Scheme
			} else if u.Scheme != firstScheme {
				return nil, errors.New("campaign: HTTP/2 URLs must all use the same scheme")
			}
			if h2Mode == "" {
				if firstScheme == "https" {
					// inferred mode; validated per URL scheme below by the final check
				}
			}
		}
		normURLs = append(normURLs, u.String())
	}
	if isH2Vector(vector) && h2Mode == "" && firstScheme != "" {
		if firstScheme == "https" {
			h2Mode = "tls-alpn"
		} else {
			h2Mode = "h2c-prior"
		}
	}
	normTargets := make([]string, 0, len(in.Targets))
	for _, raw := range in.Targets {
		t, err := normalizeScopedTarget(raw, vector, scope)
		if err != nil {
			return nil, err
		}
		normTargets = append(normTargets, t)
	}

	payload := map[string]any{
		"vector": vector, "allowed_cidrs": normAllowed, "rate": rate, "concurrency": conc,
		"duration_sec": duration, "max_requests": maxReq, "timeout_ms": timeout,
	}
	if len(normURLs) > 0 {
		payload["urls"] = normURLs
	}
	if len(normTargets) > 0 {
		payload["targets"] = normTargets
	}
	if len(normProtected) > 0 {
		payload["protected_ips"] = normProtected
	}
	for k, v := range extra {
		payload[k] = v
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("campaign: encode attack payload: %w", err)
	}

	if len(agents) == 0 {
		return nil, ErrNoAgents
	}
	if len(agents) > MaxCampaignNodes {
		return nil, fmt.Errorf("campaign: %d agents exceeds cap %d", len(agents), MaxCampaignNodes)
	}
	sortedAgents := append([]Agent(nil), agents...)
	sort.Slice(sortedAgents, func(i, j int) bool { return sortedAgents[i].AgentID < sortedAgents[j].AgentID })
	seen := make(map[string]bool, len(sortedAgents))
	for _, ag := range sortedAgents {
		if strings.TrimSpace(ag.AgentID) == "" {
			return nil, errors.New("campaign: selected agent has empty agent_id")
		}
		if seen[ag.AgentID] {
			return nil, fmt.Errorf("campaign: duplicate agent %q in selection", ag.AgentID)
		}
		seen[ag.AgentID] = true
	}

	var start *time.Time
	if in.StartAt != nil {
		t := in.StartAt.UTC()
		start = &t
	}
	nodes := make([]NodePlan, 0, len(sortedAgents))
	for i, ag := range sortedAgents {
		sum := sha256.Sum256([]byte(ag.AgentID))
		taskID := fmt.Sprintf("task-%s-%03d-%s", in.CampaignID, i+1, hex.EncodeToString(sum[:4]))
		if len(taskID) > 128 {
			return nil, fmt.Errorf("campaign: generated task id exceeds 128 characters")
		}
		raw := append(json.RawMessage(nil), payloadBytes...)
		nodes = append(nodes, NodePlan{
			Index: i + 1, AgentID: ag.AgentID, Arch: ag.Arch, OS: ag.OS,
			TaskID: taskID, StartAt: start, Payload: raw,
		})
	}
	scheduling := "immediate"
	if start != nil {
		scheduling = "client_wait_until_start_at"
	}
	notes := []string{
		"One attack task is created per selected online agent with target_selector=agent_id.",
		APINoScheduledStart,
	}
	if urlVector {
		notes = append(notes, "Only IP-literal URLs inside the explicit allowed CIDRs are accepted; no DNS resolution is performed.")
	} else {
		notes = append(notes, "Only IP:port targets inside the explicit allowed CIDRs are accepted; no DNS resolution is performed.")
	}
	if h2Mode != "" {
		notes = append(notes, "http2 mode: "+h2Mode+".")
	}
	return &Plan{
		CampaignID: in.CampaignID, Name: in.Name, GeneratedAt: now.UTC(), Vector: vector,
		StartAt: start, APIScheduling: scheduling, Priority: priority, Rate: rate,
		Concurrency: conc, DurationSec: duration, MaxRequests: maxReq, TimeoutMs: timeout,
		AllowedCIDRs: normAllowed, ProtectedIPs: normProtected, NodeCount: len(nodes),
		Nodes: nodes, Notes: notes, AllowPublicCIDR: in.AllowPublicCIDR,
	}, nil
}

// TaskRequests converts a plan into per-agent POST /api/v1/tasks bodies.
func (p *Plan) TaskRequests() []TaskRequest {
	out := make([]TaskRequest, 0, len(p.Nodes))
	for _, n := range p.Nodes {
		out = append(out, TaskRequest{
			ID: n.TaskID, Type: "attack", Payload: append(json.RawMessage(nil), n.Payload...),
			Priority: p.Priority, TargetSelector: n.AgentID,
		})
	}
	return out
}

// StartDelay returns how long a local launcher should wait before creating
// tasks. The C2 API has no scheduled-start field, so this wait is local-only.
func StartDelay(startAt *time.Time, now time.Time) time.Duration {
	if startAt == nil {
		return 0
	}
	d := startAt.Sub(now)
	if d < 0 {
		return 0
	}
	return d
}
