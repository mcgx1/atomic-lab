package propagatorrpc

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

// Client is the mTLS worker RPC client.
type Client struct {
	BaseURL  string
	WorkerID string
	HTTP     *http.Client
}

// NewClient loads the worker client certificate/key and CA and builds a client.
func NewClient(baseURL, certFile, keyFile, caFile, workerID string) (*Client, error) {
	if strings.TrimSpace(baseURL) == "" {
		return nil, errors.New("propagatorrpc: base URL required")
	}
	if _, err := url.ParseRequestURI(baseURL); err != nil {
		return nil, fmt.Errorf("propagatorrpc: invalid base URL: %w", err)
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("propagatorrpc: load client cert/key: %w", err)
	}
	caBytes, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("propagatorrpc: read CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		return nil, errors.New("propagatorrpc: invalid CA PEM")
	}
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: pool, MinVersion: tls.VersionTLS13}
	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}, Timeout: 30 * time.Second}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), WorkerID: workerID, HTTP: httpClient}, nil
}

func (c *Client) postJSON(ctx context.Context, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("propagatorrpc: %s status=%d body=%s", path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("propagatorrpc: decode response: %w", err)
		}
	}
	return nil
}

// Lease requests the next job. Returns (nil, nil) when no job is available.
func (c *Client) Lease(ctx context.Context) (*Job, error) {
	var resp LeaseResponse
	if err := c.postJSON(ctx, "/rpc/v1/lease", LeaseRequest{WorkerID: c.WorkerID}, &resp); err != nil {
		return nil, err
	}
	return resp.Job, nil
}

// Heartbeat extends the lease for job id. Deprecated: the server requires the
// lease_id issued at claim time, so callers should use HeartbeatLease.
func (c *Client) Heartbeat(ctx context.Context, id string) (*HeartbeatResponse, error) {
	return c.HeartbeatLease(ctx, id, "")
}

// HeartbeatLease extends the lease presenting the lease_id issued when the
// job was claimed. A stale lease is rejected by the server with HTTP 409.
func (c *Client) HeartbeatLease(ctx context.Context, id, leaseID string) (*HeartbeatResponse, error) {
	var resp HeartbeatResponse
	err := c.postJSON(ctx, "/rpc/v1/jobs/"+url.PathEscape(id)+"/heartbeat", HeartbeatRequest{WorkerID: c.WorkerID, LeaseID: leaseID}, &resp)
	if err != nil {
		return nil, err
	}
	return &resp, nil
}

// Report sends results/findings/stats and optionally finalizes the job.
func (c *Client) Report(ctx context.Context, id string, req ReportRequest) (*ReportResponse, error) {
	if req.WorkerID == "" {
		req.WorkerID = c.WorkerID
	}
	var resp ReportResponse
	if err := c.postJSON(ctx, "/rpc/v1/jobs/"+url.PathEscape(id)+"/results", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}
