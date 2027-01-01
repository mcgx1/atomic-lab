package evolution

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	maxC2ResponseBytes = 4 << 20
)

// C2Config configures optional, read-only telemetry. There is intentionally
// no field for a raw token: use TokenEnv or TokenFile. TokenEnv takes
// precedence when it is set and non-empty.
type C2Config struct {
	Enabled        bool   `json:"enabled"`
	BaseURL        string `json:"base_url"`
	TokenEnv       string `json:"token_env"`
	TokenFile      string `json:"token_file"`
	CAFile         string `json:"ca_file"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

func DefaultC2Config() C2Config {
	return C2Config{
		Enabled:        false,
		BaseURL:        "https://127.0.0.1:8443",
		TokenEnv:       "ATOMIC_C2_API_TOKEN",
		TimeoutSeconds: 10,
	}
}

func (c C2Config) Validate() error {
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" {
		return errors.New("c2: base_url must be an https URL with a host")
	}
	if u.User != nil {
		return errors.New("c2: base_url must not contain userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("c2: base_url must not contain a query or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return errors.New("c2: base_url must not contain a path prefix")
	}
	if c.TimeoutSeconds < 1 || c.TimeoutSeconds > 60 {
		return errors.New("c2: timeout_seconds must be in [1,60]")
	}
	return nil
}

// ResolveToken reads the bearer token without logging or returning it in an
// error. A file should contain only the token and a trailing newline.
func (c C2Config) ResolveToken() (string, error) {
	if c.TokenEnv != "" {
		if v, ok := os.LookupEnv(c.TokenEnv); ok {
			if token := strings.TrimSpace(v); token != "" {
				return token, nil
			}
		}
	}
	if c.TokenFile != "" {
		b, err := os.ReadFile(c.TokenFile)
		if err != nil {
			return "", fmt.Errorf("c2: read token_file: %w", err)
		}
		if token := strings.TrimSpace(string(b)); token != "" {
			return token, nil
		}
		return "", errors.New("c2: token_file is empty")
	}
	if c.TokenEnv != "" {
		return "", fmt.Errorf("c2: bearer token not configured; set environment variable %s or token_file", c.TokenEnv)
	}
	return "", errors.New("c2: bearer token not configured; set token_env or token_file")
}

// C2MetricsSummary is a reduced copy of GET /api/v1/metrics. It is telemetry,
// not an arm reward: account-wide counters cannot be causally attributed to a
// generation, so the controller never turns them into Thompson samples.
type C2MetricsSummary struct {
	CollectedAt            int64            `json:"collected_at"`
	AgentsTotal            int64            `json:"agents_total"`
	AgentsByState          map[string]int64 `json:"agents_by_state"`
	TasksTotal             int64            `json:"tasks_total"`
	TasksByState           map[string]int64 `json:"tasks_by_state"`
	PropagationJobsTotal   int64            `json:"propagation_jobs_total"`
	PropagationJobsByState map[string]int64 `json:"propagation_jobs_by_state"`
	FindingsTotal          int64            `json:"findings_total"`
}

type C2AgentsSummary struct {
	Count           int            `json:"count"`
	OnlineCount     int            `json:"online_count"`
	OnlineByVersion map[string]int `json:"online_by_version"`
}

// C2Snapshot stores only reduced counts and online version labels. Agent IDs,
// source IPs and raw API bodies are not persisted.
type C2Snapshot struct {
	FetchedAt string           `json:"fetched_at"`
	BaseURL   string           `json:"base_url"`
	Metrics   C2MetricsSummary `json:"metrics"`
	Agents    C2AgentsSummary  `json:"agents"`
}

type c2Client struct {
	cfg     C2Config
	baseURL *url.URL
	token   string
	client  *http.Client
}

func tlsConfigForC2(cfg C2Config, u *url.URL) (*tls.Config, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("c2: read ca_file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("c2: ca_file contains no usable PEM certificate")
		}
		tc.RootCAs = pool
		return tc, nil
	}
	// The lab API uses a self-signed certificate on loopback. Skip
	// verification only for the literal IPv4 loopback host. No environment
	// proxy is used, so this exception cannot be redirected off-host.
	if u.Hostname() == "127.0.0.1" {
		tc.InsecureSkipVerify = true // #nosec G402 -- loopback-only lab telemetry, see above
	}
	return tc, nil
}

func newC2Client(cfg C2Config, token string) (*c2Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("c2: bearer token is empty")
	}
	u, err := url.Parse(cfg.BaseURL)
	if err != nil {
		return nil, errors.New("c2: invalid base_url")
	}
	tc, err := tlsConfigForC2(cfg, u)
	if err != nil {
		return nil, err
	}
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	tr := &http.Transport{
		Proxy:               nil,
		TLSClientConfig:     tc,
		TLSHandshakeTimeout: timeout,
		ForceAttemptHTTP2:   true,
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          2,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       30 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	return &c2Client{
		cfg:     cfg,
		baseURL: u,
		token:   token,
		client: &http.Client{
			Transport: tr,
			Timeout:   timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return errors.New("c2: redirects are not followed")
			},
		},
	}, nil
}

func (c *c2Client) get(ctx context.Context, path string) ([]byte, error) {
	endpoint := *c.baseURL
	endpoint.Path = path
	endpoint.RawPath = ""
	endpoint.RawQuery = ""
	endpoint.Fragment = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("c2: build GET %s: %w", path, err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		// url.Error can include the endpoint but never request headers. Strip
		// it to a compact, token-free error.
		return nil, fmt.Errorf("c2: GET %s failed: %v", path, unwrapURLError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("c2: GET %s returned HTTP %d", path, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxC2ResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("c2: GET %s read failed: %w", path, err)
	}
	if len(body) > maxC2ResponseBytes {
		return nil, fmt.Errorf("c2: GET %s response exceeds %d bytes", path, maxC2ResponseBytes)
	}
	return body, nil
}

func unwrapURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		// ue.Op and the sanitized endpoint are already in the outer message.
		return ue.Err
	}
	return err
}

type c2MetricsWire struct {
	CollectedAt int64 `json:"collected_at"`
	Agents      struct {
		Total   int64            `json:"total"`
		ByState map[string]int64 `json:"by_state"`
	} `json:"agents"`
	Tasks struct {
		Total   int64            `json:"total"`
		ByState map[string]int64 `json:"by_state"`
	} `json:"tasks"`
	PropagationJobs struct {
		Total   int64            `json:"total"`
		ByState map[string]int64 `json:"by_state"`
	} `json:"propagation_jobs"`
	Findings struct {
		Total int64 `json:"total"`
	} `json:"findings"`
	FindingsTotal int64 `json:"findings_total"`
}

type c2AgentsWire struct {
	Agents []struct {
		AgentVersion string `json:"agent_version"`
		Online       bool   `json:"online"`
	} `json:"agents"`
	Count       int `json:"count"`
	OnlineCount int `json:"online_count"`
}

func copyCountMap(in map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(in))
	for k, v := range in {
		if v >= 0 {
			out[k] = v
		}
	}
	return out
}

// FetchSnapshot performs exactly two authenticated GET requests:
// /api/v1/metrics and /api/v1/agents. It never POSTs or changes C2 state.
func (c *c2Client) FetchSnapshot(ctx context.Context) (C2Snapshot, error) {
	metricsBody, err := c.get(ctx, "/api/v1/metrics")
	if err != nil {
		return C2Snapshot{}, err
	}
	var mw c2MetricsWire
	if err := json.Unmarshal(metricsBody, &mw); err != nil {
		return C2Snapshot{}, errors.New("c2: metrics response is not valid JSON")
	}
	agentsBody, err := c.get(ctx, "/api/v1/agents")
	if err != nil {
		return C2Snapshot{}, err
	}
	var aw c2AgentsWire
	if err := json.Unmarshal(agentsBody, &aw); err != nil {
		return C2Snapshot{}, errors.New("c2: agents response is not valid JSON")
	}
	if aw.Count < 0 || aw.OnlineCount < 0 || len(aw.Agents) > 100000 {
		return C2Snapshot{}, errors.New("c2: agents response has invalid counts")
	}
	onlineByVersion := make(map[string]int)
	for _, a := range aw.Agents {
		if !a.Online {
			continue
		}
		version := a.AgentVersion
		if version == "" {
			version = "unknown"
		}
		if len(version) > 128 {
			version = version[:128]
		}
		onlineByVersion[version]++
	}
	findingsTotal := mw.Findings.Total
	if mw.FindingsTotal != 0 && findingsTotal == 0 {
		findingsTotal = mw.FindingsTotal
	}
	snap := C2Snapshot{
		FetchedAt: time.Now().UTC().Format(time.RFC3339Nano),
		BaseURL:   strings.TrimRight(c.cfg.BaseURL, "/"),
		Metrics: C2MetricsSummary{
			CollectedAt:            mw.CollectedAt,
			AgentsTotal:            mw.Agents.Total,
			AgentsByState:          copyCountMap(mw.Agents.ByState),
			TasksTotal:             mw.Tasks.Total,
			TasksByState:           copyCountMap(mw.Tasks.ByState),
			PropagationJobsTotal:   mw.PropagationJobs.Total,
			PropagationJobsByState: copyCountMap(mw.PropagationJobs.ByState),
			FindingsTotal:          findingsTotal,
		},
		Agents: C2AgentsSummary{
			Count:           aw.Count,
			OnlineCount:     aw.OnlineCount,
			OnlineByVersion: onlineByVersion,
		},
	}
	if snap.Metrics.AgentsTotal < 0 || snap.Metrics.TasksTotal < 0 || snap.Metrics.PropagationJobsTotal < 0 || snap.Metrics.FindingsTotal < 0 {
		return C2Snapshot{}, errors.New("c2: metrics response has invalid counts")
	}
	return snap, nil
}
