// Package automation wraps optional external lab tools (masscan/zmap/hydra/
// medusa) and intelligence APIs (Shodan/Censys) behind an explicit lab Scope.
// No external binary or network API is contacted unless Run is called by an
// operator in an isolated laboratory.
package automation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"atomic-lab/internal/propagation"
)

var (
	ErrScopeRequired = errors.New("automation: lab scope required")
	ErrOutOfScope    = errors.New("automation: target outside lab scope")
	ErrBinaryMissing = errors.New("automation: external binary not found")
)

func validateTargets(scope *propagation.Scope, targets []string) error {
	if scope == nil {
		return ErrScopeRequired
	}
	if len(targets) == 0 {
		return errors.New("automation: no targets")
	}
	for _, t := range targets {
		host := t
		if h, _, err := net.SplitHostPort(t); err == nil {
			host = h
		}
		if err := scope.Check(propagation.Target{Address: host, Port: 443, Protocol: "tcp"}); err != nil {
			return fmt.Errorf("%w: %s", ErrOutOfScope, t)
		}
	}
	return nil
}

func validatePorts(ports []int) error {
	if len(ports) == 0 {
		return errors.New("automation: no ports")
	}
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("automation: invalid port %d", p)
		}
	}
	return nil
}

func joinPorts(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ",")
}

// OpenPort is a normalized scan result.
type OpenPort struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

// MasscanRunner wraps the masscan binary. Output is expected as `-oL -` lines:
// open tcp PORT HOST timestamp ...
type MasscanRunner struct {
	Binary  string
	Scope   *propagation.Scope
	Rate    int
	Extra   []string
	Timeout time.Duration
}

func (m *MasscanRunner) binary() string {
	if m.Binary != "" {
		return m.Binary
	}
	return "masscan"
}

func (m *MasscanRunner) Args(targets []string, ports []int) ([]string, error) {
	if len(m.Extra) > 0 {
		return nil, errors.New("automation: Extra arguments are disabled (target/config/rate/thread overrides rejected)")
	}
	if err := validateTargets(m.Scope, targets); err != nil {
		return nil, err
	}
	if err := validatePorts(ports); err != nil {
		return nil, err
	}
	rate := m.Rate
	if rate <= 0 {
		rate = 100
	}
	args := []string{"-p", joinPorts(ports), "--rate", strconv.Itoa(rate), "-oL", "-"}
	args = append(args, m.Extra...)
	args = append(args, targets...)
	return args, nil
}

// RunTargets executes masscan for validated targets/ports and parses open lines.
func (m *MasscanRunner) RunTargets(ctx context.Context, targets []string, ports []int) ([]OpenPort, error) {
	args, err := m.Args(targets, ports)
	if err != nil {
		return nil, err
	}
	bin := m.binary()
	path, err := exec.LookPath(bin)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrBinaryMissing, bin)
	}
	timeout := m.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(runCtx, path, args...).Output()
	if err != nil {
		return nil, fmt.Errorf("automation: masscan: %w", err)
	}
	var res []OpenPort
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[0] == "open" {
			p, _ := strconv.Atoi(fields[2])
			if p > 0 {
				res = append(res, OpenPort{Host: fields[3], Port: p})
			}
		}
	}
	return res, nil
}

// ZmapRunner wraps zmap (single port per invocation).
type ZmapRunner struct {
	Binary  string
	Scope   *propagation.Scope
	Rate    int
	Extra   []string
	Timeout time.Duration
}

func (z *ZmapRunner) Args(targets []string, port int) ([]string, error) {
	if len(z.Extra) > 0 {
		return nil, errors.New("automation: Extra arguments are disabled (target/config/rate/thread overrides rejected)")
	}
	if err := validateTargets(z.Scope, targets); err != nil {
		return nil, err
	}
	if err := validatePorts([]int{port}); err != nil {
		return nil, err
	}
	rate := z.Rate
	if rate <= 0 {
		rate = 100
	}
	args := []string{"-p", strconv.Itoa(port), "-r", strconv.Itoa(rate), "-n", strconv.Itoa(len(targets))}
	args = append(args, z.Extra...)
	args = append(args, targets...)
	return args, nil
}

func (z *ZmapRunner) RunTargets(ctx context.Context, targets []string, port int) ([]OpenPort, error) {
	args, err := z.Args(targets, port)
	if err != nil {
		return nil, err
	}
	bin := z.Binary
	if bin == "" {
		bin = "zmap"
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrBinaryMissing, bin)
	}
	timeout := z.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(runCtx, path, args...).Output()
	if err != nil {
		return nil, fmt.Errorf("automation: zmap: %w", err)
	}
	var res []OpenPort
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if net.ParseIP(line) != nil {
			res = append(res, OpenPort{Host: line, Port: port})
		}
	}
	return res, nil
}

// HydraRunner builds argv for hydra (exec without shell).
type HydraRunner struct {
	Binary  string
	Scope   *propagation.Scope
	Extra   []string
	Timeout time.Duration
}

func (h *HydraRunner) binary() string {
	if h.Binary != "" {
		return h.Binary
	}
	return "hydra"
}

func (h *HydraRunner) Args(targets []string, service, userlist, passlist string) ([]string, error) {
	if len(h.Extra) > 0 {
		return nil, errors.New("automation: Extra arguments are disabled (target/config/rate/thread overrides rejected)")
	}
	if err := validateTargets(h.Scope, targets); err != nil {
		return nil, err
	}
	switch service {
	case "ssh", "telnet":
	default:
		return nil, fmt.Errorf("automation: unsupported hydra service %q", service)
	}
	if userlist == "" || passlist == "" {
		return nil, errors.New("automation: userlist and passlist required")
	}
	args := []string{"-L", userlist, "-P", passlist, "-t", "4", "-f"}
	args = append(args, h.Extra...)
	for _, t := range targets {
		args = append(args, service+"://"+t)
	}
	return args, nil
}

func (h *HydraRunner) RunTargets(ctx context.Context, targets []string, service, userlist, passlist string) (string, error) {
	args, err := h.Args(targets, service, userlist, passlist)
	if err != nil {
		return "", err
	}
	bin := h.binary()
	path, err := exec.LookPath(bin)
	if err != nil {
		return "", fmt.Errorf("%w: %s", ErrBinaryMissing, bin)
	}
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(runCtx, path, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("automation: hydra: %w", err)
	}
	return string(out), nil
}

// MedusaRunner builds argv for medusa.
type MedusaRunner struct {
	Binary  string
	Scope   *propagation.Scope
	Extra   []string
	Timeout time.Duration
}

func (m *MedusaRunner) Args(targets []string, service, userlist, passlist string) ([]string, error) {
	if len(m.Extra) > 0 {
		return nil, errors.New("automation: Extra arguments are disabled (target/config/rate/thread overrides rejected)")
	}
	if err := validateTargets(m.Scope, targets); err != nil {
		return nil, err
	}
	switch service {
	case "ssh", "telnet":
	default:
		return nil, fmt.Errorf("automation: unsupported medusa service %q", service)
	}
	if userlist == "" || passlist == "" {
		return nil, errors.New("automation: userlist and passlist required")
	}
	args := []string{"-M", service, "-U", userlist, "-P", passlist, "-t", "4", "-f"}
	args = append(args, m.Extra...)
	for _, t := range targets {
		host := t
		if h, _, err := net.SplitHostPort(t); err == nil {
			host = h
		}
		args = append(args, "-h", host)
	}
	return args, nil
}

func (m *MedusaRunner) RunTargets(ctx context.Context, targets []string, service, userlist, passlist string) (string, error) {
	args, err := m.Args(targets, service, userlist, passlist)
	if err != nil {
		return "", err
	}
	bin := m.Binary
	if bin == "" {
		bin = "medusa"
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		return "", fmt.Errorf("%w: %s", ErrBinaryMissing, bin)
	}
	timeout := m.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(runCtx, path, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("automation: medusa: %w", err)
	}
	return string(out), nil
}

// HostResult is a normalized intelligence API hit.
type HostResult struct {
	Host string `json:"host"`
	Port int    `json:"port,omitempty"`
	Data string `json:"data,omitempty"`
}

func filterScope(scope *propagation.Scope, in []HostResult) []HostResult {
	if scope == nil {
		return nil
	}
	var out []HostResult
	for _, h := range in {
		if ip := net.ParseIP(h.Host); ip != nil && scope.Contains(ip) {
			out = append(out, h)
		}
	}
	return out
}

// ShodanClient calls Shodan host search and filters results by lab scope.
type ShodanClient struct {
	BaseURL string
	APIKey  string
	Scope   *propagation.Scope
	HTTP    *http.Client
}

func (c *ShodanClient) Search(ctx context.Context, query string) ([]HostResult, error) {
	if c.Scope == nil {
		return nil, ErrScopeRequired
	}
	if c.APIKey == "" {
		return nil, errors.New("automation: Shodan API key required")
	}
	base := c.BaseURL
	if base == "" {
		base = "https://api.shodan.io"
	}
	u := strings.TrimRight(base, "/") + "/shodan/host/search?key=" + url.QueryEscape(c.APIKey) + "&query=" + url.QueryEscape(query)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	cli := c.HTTP
	if cli == nil {
		cli = &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	}
	resp, err := cli.Do(req)
	if err != nil {
		// Never propagate *url.Error verbatim: the Shodan key is in the query
		// string and would otherwise leak into caller logs.
		return nil, errors.New("automation: shodan request failed (details redacted)")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("automation: shodan status=%d body=%s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var payload struct {
		Matches []struct {
			IPStr string `json:"ip_str"`
			Port  int    `json:"port"`
			Data  string `json:"data"`
		} `json:"matches"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&payload); err != nil {
		return nil, err
	}
	var all []HostResult
	for _, m := range payload.Matches {
		all = append(all, HostResult{Host: m.IPStr, Port: m.Port, Data: m.Data})
	}
	return filterScope(c.Scope, all), nil
}

// CensysClient calls Censys v2 host search and filters results by lab scope.
type CensysClient struct {
	BaseURL string
	APIID   string
	Secret  string
	Scope   *propagation.Scope
	HTTP    *http.Client
}

func (c *CensysClient) Search(ctx context.Context, query string) ([]HostResult, error) {
	if c.Scope == nil {
		return nil, ErrScopeRequired
	}
	if c.APIID == "" || c.Secret == "" {
		return nil, errors.New("automation: Censys API id/secret required")
	}
	base := c.BaseURL
	if base == "" {
		base = "https://search.censys.io"
	}
	u := strings.TrimRight(base, "/") + "/api/v2/hosts/search?q=" + url.QueryEscape(query)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(c.APIID, c.Secret)
	cli := c.HTTP
	if cli == nil {
		cli = &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("automation: censys status=%d body=%s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var payload struct {
		Result struct {
			Hits []struct {
				IP       string `json:"ip"`
				Services []struct {
					Port int `json:"port"`
				} `json:"services"`
			} `json:"hits"`
		} `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&payload); err != nil {
		return nil, err
	}
	var all []HostResult
	for _, h := range payload.Result.Hits {
		if len(h.Services) == 0 {
			all = append(all, HostResult{Host: h.IP})
		}
		for _, s := range h.Services {
			all = append(all, HostResult{Host: h.IP, Port: s.Port})
		}
	}
	return filterScope(c.Scope, all), nil
}
