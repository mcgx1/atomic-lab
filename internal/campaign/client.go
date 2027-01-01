package campaign

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const maxAPIResponseBytes = 8 << 20

// ClientOptions configures the C2 REST client.
type ClientOptions struct {
	Timeout                 time.Duration
	CAFile                  string
	AllowLoopbackSelfSigned bool
}

// Client is a bearer-authenticated C2 REST API client. It never uses an
// environment proxy and never follows redirects.
type Client struct {
	base  *url.URL
	token string
	http  *http.Client
}

// APIError is a decoded C2 error response.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
	RequestID  string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("c2 api: HTTP %d %s: %s", e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("c2 api: HTTP %d: %s", e.StatusCode, e.Message)
}

func NewClient(baseURL, token string, opts ClientOptions) (*Client, error) {
	baseURL = strings.TrimSpace(baseURL)
	if baseURL == "" {
		return nil, errors.New("campaign: empty API base URL")
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("campaign: empty API bearer token")
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, errors.New("campaign: invalid API base URL")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("campaign: unsupported API URL scheme %q", u.Scheme)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("campaign: API base URL must not include userinfo, query, or fragment")
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if opts.CAFile != "" {
		pem, err := os.ReadFile(opts.CAFile)
		if err != nil {
			return nil, fmt.Errorf("campaign: read CA file: %w", err)
		}
		if len(pem) > 1<<20 {
			return nil, errors.New("campaign: CA file exceeds 1MiB")
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("campaign: CA file contains no usable PEM certificate")
		}
		tc.RootCAs = pool
	} else if opts.AllowLoopbackSelfSigned && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1") {
		// The lab C2 uses a self-signed certificate on loopback. This exception
		// is restricted to literal loopback hosts and cannot be redirected via
		// environment proxies (the transport explicitly has Proxy=nil).
		tc.InsecureSkipVerify = true // #nosec G402 -- loopback-only lab API
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	tr := &http.Transport{
		Proxy:               nil,
		TLSClientConfig:     tc,
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	hc := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errors.New("campaign: API redirects are not allowed")
		},
	}
	return &Client{base: u, token: token, http: hc}, nil
}

func (c *Client) endpoint(path string) string {
	return strings.TrimRight(c.base.String(), "/") + path
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("campaign: encode request: %w", err)
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint(path), reader)
	if err != nil {
		return fmt.Errorf("campaign: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "atomic-lab-ddoscampaign/1")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("campaign: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes+1))
	if err != nil {
		return fmt.Errorf("campaign: read API response: %w", err)
	}
	if len(data) > maxAPIResponseBytes {
		return errors.New("campaign: API response exceeds 8MiB")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{StatusCode: resp.StatusCode}
		var envelope struct {
			Error struct {
				Code      string `json:"code"`
				Message   string `json:"message"`
				RequestID string `json:"request_id"`
			} `json:"error"`
		}
		if json.Unmarshal(data, &envelope) == nil && (envelope.Error.Code != "" || envelope.Error.Message != "") {
			apiErr.Code = envelope.Error.Code
			apiErr.Message = envelope.Error.Message
			apiErr.RequestID = envelope.Error.RequestID
		} else {
			msg := strings.TrimSpace(string(data))
			if len(msg) > 300 {
				msg = msg[:300]
			}
			apiErr.Message = msg
		}
		return apiErr
	}
	if out != nil {
		if len(bytes.TrimSpace(data)) == 0 {
			return errors.New("campaign: empty API response")
		}
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("campaign: decode API response: %w", err)
		}
	}
	return nil
}

// ListAgents performs the read-only GET /api/v1/agents request.
func (c *Client) ListAgents(ctx context.Context) ([]Agent, error) {
	var resp struct {
		Agents []Agent `json:"agents"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/agents", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Agents, nil
}

// CreateTask performs POST /api/v1/tasks.
func (c *Client) CreateTask(ctx context.Context, in TaskRequest) (Task, error) {
	var out Task
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/tasks", in, &out); err != nil {
		return Task{}, err
	}
	return out, nil
}

// GetTask performs GET /api/v1/tasks/{id}.
func (c *Client) GetTask(ctx context.Context, id string) (Task, error) {
	var out Task
	path := "/api/v1/tasks/" + url.PathEscape(id)
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return Task{}, err
	}
	return out, nil
}

// CancelTask performs POST /api/v1/tasks/{id}/cancel.
func (c *Client) CancelTask(ctx context.Context, id string) (Task, error) {
	var out Task
	path := "/api/v1/tasks/" + url.PathEscape(id) + "/cancel"
	if err := c.doJSON(ctx, http.MethodPost, path, nil, &out); err != nil {
		return Task{}, err
	}
	return out, nil
}
