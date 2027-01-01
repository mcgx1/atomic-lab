// Package stress is a lab-only HTTP load generator (DDoS stress module) that
// refuses to run without an explicit propagation.Scope and only targets URLs
// whose host IP literal is inside that scope.
package stress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"atomic-lab/internal/propagation"
)

type Config struct {
	URLs        []string
	Scope       *propagation.Scope
	Concurrency int
	Duration    time.Duration
	MaxRequests int
	Timeout     time.Duration
	// Method is the HTTP verb used by the flood (default GET).
	Method string
	// BodySize adds a random request body of this many bytes (POST/PUT/PATCH).
	BodySize int
	// RandomizeHeaders varies User-Agent / Accept / X-Forwarded-For per request.
	RandomizeHeaders bool
	// RateLimit caps total wire events per second across all workers.
	// 0 selects the safe default (100/s); explicit values are 1..1000000.
	RateLimit int
	// KeepAlive requests keep-alive explicitly, reuses transport connections,
	// and drains response bodies (up to keepAliveDrainLimit bytes) so the
	// connection can be reused. Defaults to false, preserving prior behavior.
	KeepAlive bool
	// NoCache sends "Cache-Control: no-cache" and "Pragma: no-cache" on
	// every request. Defaults to false, preserving prior behavior.
	NoCache bool
	// CacheBust enables a per-request URL cache-buster: "" (off), "query" or
	// "path". CacheBustParam is the query key (default "_cb") and is only valid
	// for query mode. CacheBustBytes is the random-byte count (default 8,
	// range 4..32).
	CacheBust      string
	CacheBustParam string
	CacheBustBytes int
}

var floodUserAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
	"curl/8.5.0",
	"Wget/1.21.4",
	"python-requests/2.31.0",
	"Go-http-client/1.1",
}

var floodMethods = map[string]bool{"GET": true, "POST": true, "HEAD": true, "PUT": true, "DELETE": true, "OPTIONS": true, "PATCH": true}

type Stats struct {
	Requests      int64            `json:"requests"`
	Sent          int64            `json:"sent"`
	Responses     int64            `json:"responses,omitempty"`
	Errors        int64            `json:"errors"`
	DurationMs    int64            `json:"duration_ms"`
	StatusClasses map[string]int64 `json:"status_classes,omitempty"`
}

var (
	ErrScopeRequired = errors.New("stress: lab scope required")
	ErrOutOfScope    = errors.New("stress: URL outside lab scope")
)

// scopePortForURL returns the effective TCP port a URL will connect to:
// the explicit port when present, otherwise 80 for http and 443 for https.
func scopePortForURL(u *url.URL) (int, error) {
	if u == nil {
		return 0, errors.New("stress: nil URL")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return 0, fmt.Errorf("stress: invalid port %q", p)
		}
		return n, nil
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return 80, nil
	case "https":
		return 443, nil
	default:
		return 0, fmt.Errorf("stress: unsupported scheme %q", u.Scheme)
	}
}

func Run(ctx context.Context, cfg Config) (Stats, error) {
	if cfg.Scope == nil {
		return Stats{}, ErrScopeRequired
	}
	rate, err := normalizeRateLimit(cfg.RateLimit)
	if err != nil {
		return Stats{}, err
	}
	cfg.RateLimit = rate
	cacheMode, cacheParam, cacheBytes, err := validateCacheBust(cfg.CacheBust, cfg.CacheBustParam, cfg.CacheBustBytes)
	if err != nil {
		return Stats{}, err
	}
	if len(cfg.URLs) == 0 {
		return Stats{}, errors.New("stress: no URLs")
	}
	parsed := make([]*url.URL, 0, len(cfg.URLs))
	for _, raw := range cfg.URLs {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return Stats{}, errors.New("stress: invalid http(s) URL: " + raw)
		}
		host := u.Hostname()
		port, err := scopePortForURL(u)
		if err != nil {
			return Stats{}, errors.New("stress: invalid http(s) URL: " + raw)
		}
		if err := cfg.Scope.Check(propagation.Target{Address: host, Port: port, Protocol: "http"}); err != nil {
			return Stats{}, ErrOutOfScope
		}
		parsed = append(parsed, u)
	}
	conc := cfg.Concurrency
	if conc <= 0 {
		conc = 10
	}
	if conc > 256 {
		return Stats{}, errors.New("stress: concurrency exceeds lab cap 256")
	}
	duration := cfg.Duration
	if duration <= 0 {
		duration = 10 * time.Second
	}
	if duration > 5*time.Minute {
		return Stats{}, errors.New("stress: duration exceeds lab cap 5m")
	}
	maxReq := cfg.MaxRequests
	if maxReq <= 0 {
		maxReq = 10000
	}
	if maxReq > 10_000_000 {
		return Stats{}, errors.New("stress: max_requests exceeds lab cap 10000000")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	method := strings.ToUpper(strings.TrimSpace(cfg.Method))
	if method == "" {
		method = http.MethodGet
	}
	if !floodMethods[method] {
		return Stats{}, errors.New("stress: unsupported HTTP method " + method)
	}
	if cfg.BodySize < 0 || cfg.BodySize > 1<<20 {
		return Stats{}, errors.New("stress: BodySize outside 0..1048576")
	}
	var bodyPayload []byte
	if cfg.BodySize > 0 {
		bodyPayload = make([]byte, cfg.BodySize)
		for i := range bodyPayload {
			bodyPayload[i] = byte(rand.IntN(256))
		}
	}
	transport := &http.Transport{
		MaxIdleConns:        conc * 2,
		MaxIdleConnsPerHost: conc,
		MaxConnsPerHost:     0,
		IdleConnTimeout:     30 * time.Second,
		DisableCompression:  true,
		ForceAttemptHTTP2:   false,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("stress: too many redirects")
			}
			u := req.URL
			if u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
				return ErrOutOfScope
			}
			port, err := scopePortForURL(u)
			if err != nil {
				return ErrOutOfScope
			}
			if err := cfg.Scope.Check(propagation.Target{Address: u.Hostname(), Port: port, Protocol: "http"}); err != nil {
				return ErrOutOfScope
			}
			return nil
		},
	}
	runCtx, cancel := context.WithTimeout(ctx, duration)
	defer cancel()
	var reqCount int64
	var errCount int64
	var sentCount atomic.Int64
	var respCount atomic.Int64
	var statusCounts [6]atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	var next uint64
	var cacheSeq atomic.Uint64
	limiter := newRateLimiter(cfg.RateLimit)
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if runCtx.Err() != nil {
					return
				}
				if atomic.LoadInt64(&reqCount) >= int64(maxReq) {
					return
				}
				// Global rate limit applies to every request attempt,
				// including requests that later fail.
				if !limiter.wait(runCtx) {
					return
				}
				for {
					cur := atomic.LoadInt64(&reqCount)
					if cur >= int64(maxReq) {
						return
					}
					if atomic.CompareAndSwapInt64(&reqCount, cur, cur+1) {
						break
					}
				}
				n := atomic.AddUint64(&next, 1) - 1
				u := parsed[int(n%uint64(len(parsed)))]
				var body io.Reader
				if len(bodyPayload) > 0 && method != http.MethodGet && method != http.MethodHead {
					body = bytes.NewReader(bodyPayload)
				}
				reqURL := u.String()
				if cacheMode != "" {
					var cacheErr error
					reqURL, cacheErr = cacheBustedURL(u, cacheMode, cacheParam, cacheBytes, cacheSeq.Add(1))
					if cacheErr != nil {
						atomic.AddInt64(&errCount, 1)
						continue
					}
				}
				req, err := http.NewRequestWithContext(runCtx, method, reqURL, body)
				if err != nil {
					atomic.AddInt64(&errCount, 1)
					continue
				}
				if body != nil {
					req.Header.Set("Content-Type", "application/octet-stream")
				}
				if cfg.RandomizeHeaders {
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
				if cfg.KeepAlive {
					req.Header.Set("Connection", "keep-alive")
				}
				var wroteOnce atomic.Bool
				traceCtx := httptrace.WithClientTrace(runCtx, &httptrace.ClientTrace{
					WroteRequest: func(info httptrace.WroteRequestInfo) {
						if info.Err == nil && wroteOnce.CompareAndSwap(false, true) {
							sentCount.Add(1)
						}
					},
				})
				req = req.WithContext(traceCtx)
				resp, err := client.Do(req)
				if err != nil {
					if runCtx.Err() != nil {
						return
					}
					atomic.AddInt64(&errCount, 1)
					continue
				}
				respCount.Add(1)
				if class := resp.StatusCode / 100; class >= 1 && class <= 5 {
					statusCounts[class].Add(1)
				}
				if cfg.KeepAlive {
					// Drain the whole body (bounded) so net/http can put the
					// connection back into the idle pool for reuse.
					_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, keepAliveDrainLimit))
				} else {
					_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				}
				_ = resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	transport.CloseIdleConnections()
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
	return Stats{
		Requests:      atomic.LoadInt64(&reqCount),
		Sent:          sentCount.Load(),
		Responses:     respCount.Load(),
		Errors:        atomic.LoadInt64(&errCount),
		DurationMs:    time.Since(start).Milliseconds(),
		StatusClasses: sc,
	}, nil
}

// keepAliveDrainLimit bounds how much of a response body KeepAlive mode reads
// to allow connection reuse (1 MiB). Larger bodies are closed early and the
// connection is not reused.
const keepAliveDrainLimit = 1 << 20

func randomPrivateIP() string {
	return "10." + strconv.Itoa(rand.IntN(256)) + "." + strconv.Itoa(rand.IntN(256)) + "." + strconv.Itoa(1+rand.IntN(254))
}
