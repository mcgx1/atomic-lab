package stress

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"atomic-lab/internal/propagation"
	"golang.org/x/net/http2"
)

type h2Target struct {
	url         *url.URL
	addr        string
	serverName  string
	headerBlock []byte
}

// resolveH2Mode normalizes the configured HTTP/2 transport mode. An empty
// mode is inferred from the first URL's scheme; all URLs must agree later.
func resolveH2Mode(raw string, urls []string) (string, error) {
	if len(urls) == 0 {
		return "", errors.New("stress: http2 requires URLs")
	}
	mode := strings.ToLower(strings.TrimSpace(raw))
	if mode == "" {
		u, err := url.Parse(strings.TrimSpace(urls[0]))
		if err != nil {
			return "", fmt.Errorf("stress: invalid http2 URL: %w", err)
		}
		switch strings.ToLower(u.Scheme) {
		case "https":
			mode = "tls-alpn"
		case "http":
			mode = "h2c-prior"
		default:
			return "", fmt.Errorf("stress: unsupported http2 URL scheme %q", u.Scheme)
		}
	}
	switch mode {
	case "tls-alpn", "h2c-prior":
		return mode, nil
	default:
		return "", fmt.Errorf("stress: unsupported h2_mode %q", raw)
	}
}

// parseScopedH2URL validates an HTTP/2 URL against the explicit Scope and the
// selected transport mode. Only IP literals are accepted; no DNS resolution is
// performed for target selection.
func parseScopedH2URL(raw string, scope *propagation.Scope, mode string) (*url.URL, error) {
	if scope == nil {
		return nil, ErrScopeRequired
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("stress: invalid http2 URL %q", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("stress: invalid http2 URL %q", raw)
	}
	if u.User != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("stress: invalid http2 URL %q", raw)
	}
	if mode == "tls-alpn" && scheme != "https" {
		return nil, fmt.Errorf("stress: h2_mode tls-alpn requires https URLs")
	}
	if mode == "h2c-prior" && scheme != "http" {
		return nil, fmt.Errorf("stress: h2_mode h2c-prior requires http URLs")
	}
	port, err := scopePortForURL(u)
	if err != nil {
		return nil, fmt.Errorf("stress: invalid http2 URL %q: %w", raw, err)
	}
	if err := scope.Check(propagation.Target{Address: u.Hostname(), Port: port, Protocol: "http"}); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrOutOfScope, raw)
	}
	return u, nil
}

func parseScopedH2URLs(raws []string, scope *propagation.Scope, mode string) ([]*url.URL, error) {
	if len(raws) == 0 {
		return nil, errors.New("stress: http2 requires URLs")
	}
	out := make([]*url.URL, 0, len(raws))
	for _, raw := range raws {
		u, err := parseScopedH2URL(raw, scope, mode)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, nil
}

func buildH2TLSConfig(cfg VectorConfig, mode string) (*tls.Config, error) {
	if mode == "h2c-prior" {
		if strings.TrimSpace(cfg.TLSHandshakeMode) != "" || cfg.TLSCAFile != "" || cfg.TLSServerName != "" || len(cfg.TLSALPN) != 0 {
			return nil, errors.New("stress: TLS options are not valid with h2c-prior")
		}
		return nil, nil
	}
	if hsm := strings.ToLower(strings.TrimSpace(cfg.TLSHandshakeMode)); hsm != "" && hsm != "full" {
		return nil, fmt.Errorf("stress: tls_handshake_mode %q is not valid for http2", cfg.TLSHandshakeMode)
	}
	if err := validateALPN(cfg.TLSALPN); err != nil {
		return nil, err
	}
	if len(cfg.TLSALPN) != 0 && !(len(cfg.TLSALPN) == 1 && cfg.TLSALPN[0] == "h2") {
		return nil, errors.New("stress: http2 tls_alpn must be empty or exactly [\"h2\"]")
	}
	if err := validateTLSServerName(cfg.TLSServerName); err != nil {
		return nil, err
	}
	roots, err := loadTLSRoots(cfg.TLSCAFile)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{
		RootCAs:    roots,
		NextProtos: []string{"h2"},
		MinVersion: tls.VersionTLS12,
	}
	if cfg.TLSServerName != "" {
		tlsCfg.ServerName = cfg.TLSServerName
	}
	return tlsCfg, nil
}

func h2RedirectCheck(scope *propagation.Scope, mode, explicitServerName string) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("stress: too many redirects")
		}
		if req.URL == nil {
			return ErrOutOfScope
		}
		if _, err := parseScopedH2URL(req.URL.String(), scope, mode); err != nil {
			return err
		}
		if explicitServerName != "" && len(via) > 0 && !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
			return ErrOutOfScope
		}
		return nil
	}
}

// runHTTP2 implements the standard HTTP/2 request-flood baseline over either
// TLS ALPN "h2" or h2c prior knowledge. HTTP/2 has no Connection header, so
// KeepAlive is inherently satisfied by multiplexing and the HTTP/1.1
// "Connection: keep-alive" header is intentionally not sent.
func runHTTP2(ctx context.Context, cfg VectorConfig) (VectorStats, error) {
	if cfg.Scope == nil {
		return VectorStats{}, ErrScopeRequired
	}
	mode, err := resolveH2Mode(cfg.H2Mode, cfg.URLs)
	if err != nil {
		return VectorStats{}, err
	}
	parsed, err := parseScopedH2URLs(cfg.URLs, cfg.Scope, mode)
	if err != nil {
		return VectorStats{}, err
	}
	if cfg.H2ContinuationFrames != 0 || cfg.H2FrameBytes != 0 {
		return VectorStats{}, errors.New("stress: h2_continuation_frames/h2_frame_bytes are only valid for h2-continuation")
	}
	tlsCfg, err := buildH2TLSConfig(cfg, mode)
	if err != nil {
		return VectorStats{}, err
	}
	method := strings.ToUpper(strings.TrimSpace(cfg.Method))
	if method == "" {
		method = http.MethodGet
	}
	if !floodMethods[method] {
		return VectorStats{}, errors.New("stress: unsupported HTTP method " + method)
	}
	if cfg.PayloadSize < 0 || cfg.PayloadSize > 1<<20 {
		return VectorStats{}, errors.New("stress: BodySize outside 0..1048576")
	}
	var bodyPayload []byte
	if cfg.PayloadSize > 0 {
		bodyPayload = randomPayload(cfg.PayloadSize)
	}

	var transport *http2.Transport
	if mode == "tls-alpn" {
		transport = &http2.Transport{TLSClientConfig: tlsCfg}
	} else {
		dialer := &net.Dialer{Timeout: cfg.Timeout}
		transport = &http2.Transport{
			AllowHTTP: true,
			DialTLSContext: func(dialCtx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				return dialer.DialContext(dialCtx, network, addr)
			},
		}
	}
	client := &http.Client{
		Transport:     transport,
		Timeout:       cfg.Timeout,
		CheckRedirect: h2RedirectCheck(cfg.Scope, mode, cfg.TLSServerName),
	}
	defer client.CloseIdleConnections()

	runCtx, cancel := context.WithTimeout(ctx, cfg.Duration)
	defer cancel()
	start := time.Now()
	var attempts, sent, responses, errCount, timeouts atomic.Int64
	var statusCounts [6]atomic.Int64
	var next atomic.Uint64
	var wg sync.WaitGroup
	limiter := newRateLimiter(cfg.RateLimit)

	for w := 0; w < cfg.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if runCtx.Err() != nil {
					return
				}
				if !limiter.wait(runCtx) {
					return
				}
				if !reserve(&attempts, cfg.MaxRequests) {
					return
				}
				u := parsed[int(next.Add(1)-1)%len(parsed)]
				var body io.Reader
				if len(bodyPayload) > 0 && method != http.MethodGet && method != http.MethodHead {
					body = bytes.NewReader(bodyPayload)
				}
				req, reqErr := http.NewRequestWithContext(runCtx, method, u.String(), body)
				if reqErr != nil {
					errCount.Add(1)
					continue
				}
				if body != nil {
					req.Header.Set("Content-Type", "application/octet-stream")
				}
				if cfg.Randomize {
					req.Header.Set("User-Agent", floodUserAgents[rand.IntN(len(floodUserAgents))])
					req.Header.Set("Accept", "*/*")
					req.Header.Set("Accept-Language", []string{"en-US,en;q=0.9", "zh-CN,zh;q=0.8", "ru-RU,ru;q=0.9", "de-DE,de;q=0.8"}[rand.IntN(4)])
					req.Header.Set("Cache-Control", []string{"no-cache", "no-store", "max-age=0"}[rand.IntN(3)])
					req.Header.Set("X-Forwarded-For", randomPrivateIP())
					req.Header.Set("X-Real-IP", randomPrivateIP())
				}
				if cfg.NoCache {
					req.Header.Set("Cache-Control", "no-cache")
					req.Header.Set("Pragma", "no-cache")
				}
				var wroteOnce atomic.Bool
				traceCtx := httptrace.WithClientTrace(runCtx, &httptrace.ClientTrace{
					WroteRequest: func(info httptrace.WroteRequestInfo) {
						if info.Err == nil && wroteOnce.CompareAndSwap(false, true) {
							sent.Add(1)
						}
					},
				})
				req = req.WithContext(traceCtx)
				resp, doErr := client.Do(req)
				if doErr != nil {
					if localStop(runCtx, doErr) {
						return
					}
					errCount.Add(1)
					if isTimeoutError(doErr) {
						timeouts.Add(1)
					}
					continue
				}
				responses.Add(1)
				if class := resp.StatusCode / 100; class >= 1 && class <= 5 {
					statusCounts[class].Add(1)
				}
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, keepAliveDrainLimit))
				_ = resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	statusClasses := make(map[string]int64)
	for class := 1; class <= 5; class++ {
		if n := statusCounts[class].Load(); n > 0 {
			statusClasses[fmt.Sprintf("%dxx", class)] = n
		}
	}
	var sc map[string]int64
	if len(statusClasses) > 0 {
		sc = statusClasses
	}
	return VectorStats{
		Vector:        "http2",
		Attempts:      attempts.Load(),
		Sent:          sent.Load(),
		Responses:     responses.Load(),
		StatusClasses: sc,
		Errors:        errCount.Load(),
		DurationMs:    time.Since(start).Milliseconds(),
		Timeouts:      timeouts.Load(),
	}, nil
}

func h2TargetFromURL(u *url.URL, cfg VectorConfig) (h2Target, error) {
	port, err := scopePortForURL(u)
	if err != nil {
		return h2Target{}, err
	}
	name := u.Hostname()
	if cfg.TLSServerName != "" {
		name = cfg.TLSServerName
	}
	return h2Target{
		url:        u,
		addr:       net.JoinHostPort(u.Hostname(), strconv.Itoa(port)),
		serverName: name,
	}, nil
}
