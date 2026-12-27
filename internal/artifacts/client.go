package artifacts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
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

// DownloadClient fetches artifacts from the C2 HTTPS API using a bearer token
// to request a one-time download token, then downloads and checks the digest.
type DownloadClient struct {
	BaseURL     string
	BearerToken string
	HTTP        *http.Client
}

// NewDownloadClient builds a TLS client trusting caFile.
func NewDownloadClient(baseURL, caFile, bearerToken string) (*DownloadClient, error) {
	if strings.TrimSpace(baseURL) == "" {
		return nil, errors.New("artifacts: base URL required")
	}
	if _, err := url.ParseRequestURI(baseURL); err != nil {
		return nil, fmt.Errorf("artifacts: invalid base URL: %w", err)
	}
	caBytes, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("artifacts: read CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		return nil, errors.New("artifacts: invalid CA PEM")
	}
	httpClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}},
		Timeout:   30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &DownloadClient{BaseURL: strings.TrimRight(baseURL, "/"), BearerToken: bearerToken, HTTP: httpClient}, nil
}

type tokenResponse struct {
	Token    string `json:"token"`
	Artifact *Entry `json:"artifact,omitempty"`
}

// Fetch requests a one-time token, downloads the artifact, and verifies
// SHA-256/size. Signature verification is done by the caller with VerifyDataWithKey.
func (c *DownloadClient) Fetch(ctx context.Context, id string) ([]byte, *Entry, error) {
	if !idRE.MatchString(id) {
		return nil, nil, ErrInvalidID
	}
	body, _ := json.Marshal(map[string]string{})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/v1/artifacts/"+url.PathEscape(id)+"/download-token", bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.BearerToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, nil, err
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("artifacts: token request status=%d body=%s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var tr tokenResponse
	if err := json.Unmarshal(data, &tr); err != nil || tr.Token == "" || tr.Artifact == nil {
		return nil, nil, errors.New("artifacts: malformed token response")
	}
	dlURL := c.BaseURL + "/api/v1/artifacts/" + url.PathEscape(id) + "/download?token=" + url.QueryEscape(tr.Token)
	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return nil, nil, err
	}
	resp2, err := c.HTTP.Do(req2)
	if err != nil {
		return nil, nil, err
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp2.Body, 4096))
		return nil, nil, fmt.Errorf("artifacts: download status=%d body=%s", resp2.StatusCode, strings.TrimSpace(string(msg)))
	}
	blob, err := io.ReadAll(io.LimitReader(resp2.Body, (128<<20)+1))
	if err != nil {
		return nil, nil, err
	}
	if len(blob) > 128<<20 {
		return nil, nil, errors.New("artifacts: download exceeds 128 MiB")
	}
	e := *tr.Artifact
	if int64(len(blob)) != e.Size {
		return nil, nil, ErrDigest
	}
	sum := sha256.Sum256(blob)
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(e.SHA256)), []byte(hex.EncodeToString(sum[:]))) != 1 {
		return nil, nil, ErrDigest
	}
	return blob, &e, nil
}
