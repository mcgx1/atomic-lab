package stress

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"atomic-lab/internal/propagation"
)

func TestScopePortForURL(t *testing.T) {
	cases := []struct {
		raw     string
		want    int
		wantErr bool
	}{
		{"http://127.0.0.1/", 80, false},
		{"https://127.0.0.1/", 443, false},
		{"https://127.0.0.1:8443/path", 8443, false},
		{"http://127.0.0.1:8080/", 8080, false},
		{"https://[::1]:9443/", 9443, false},
		{"https://127.0.0.1:0/", 0, true},
		{"https://127.0.0.1:70000/", 0, true},
	}
	for _, tc := range cases {
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", tc.raw, err)
		}
		got, err := scopePortForURL(u)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("scopePortForURL(%q) = %d, want error", tc.raw, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("scopePortForURL(%q): %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("scopePortForURL(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}

	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), Config{URLs: []string{"https://127.0.0.1:70000/"}, Scope: scope, MaxRequests: 1}); err == nil || errors.Is(err, ErrOutOfScope) {
		t.Fatalf("invalid https port should be rejected as an invalid URL, got %v", err)
	}
}

func TestHTTPKeepAliveNoCache(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var newConns, hits, bad atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Cache-Control") != "no-cache" ||
			r.Header.Get("Pragma") != "no-cache" ||
			r.Header.Get("Connection") != "keep-alive" {
			bad.Add(1)
		}
		// Larger than the default 4096-byte drain limit so connection reuse
		// only works if keep-alive mode drains the whole body.
		_, _ = w.Write(bytes.Repeat([]byte("a"), 8192))
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "http", URLs: []string{srv.URL}, Scope: scope, Concurrency: 2,
		Duration: 3 * time.Second, MaxRequests: 8, KeepAlive: true, NoCache: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Sent != 8 || hits.Load() != 8 || bad.Load() != 0 {
		t.Fatalf("stats=%+v hits=%d badHeaders=%d", stats, hits.Load(), bad.Load())
	}
	if conns := newConns.Load(); conns >= 8 {
		t.Fatalf("keep-alive mode opened %d connections for 8 requests; want reuse", conns)
	}
}

func TestHTTPDefaultsDoNotAddKeepAliveOrNoCache(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var hits, bad atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Pragma") == "no-cache" || r.Header.Get("Connection") == "keep-alive" {
			bad.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "http", URLs: []string{srv.URL}, Scope: scope, Concurrency: 2,
		Duration: 2 * time.Second, MaxRequests: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Sent != 4 || hits.Load() != 4 || bad.Load() != 0 {
		t.Fatalf("defaults changed: stats=%+v hits=%d bad=%d", stats, hits.Load(), bad.Load())
	}
}

type slowPostSample struct {
	head   string
	body   []byte
	bodyAt []time.Time
}

// listenSlowPost accepts connections and records the complete request head
// plus each dribbled body byte with its arrival time.
func listenSlowPost(t *testing.T) (net.Listener, <-chan slowPostSample) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan slowPostSample, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
				br := bufio.NewReader(c)
				var head strings.Builder
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					head.WriteString(line)
					if line == "\r\n" {
						break
					}
				}
				s := slowPostSample{head: head.String()}
				for {
					b, err := br.ReadByte()
					if err != nil {
						break
					}
					s.body = append(s.body, b)
					s.bodyAt = append(s.bodyAt, time.Now())
				}
				out <- s
			}(c)
		}
	}()
	return ln, out
}

func TestSlowPostRunVectorRequestShapeAndCancellation(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, samples := listenSlowPost(t)
	defer ln.Close()

	start := time.Now()
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "slowpost", Targets: []string{ln.Addr().String()}, Scope: scope,
		Concurrency: 1, Duration: 250 * time.Millisecond, MaxRequests: 1,
		Timeout: time.Second, PayloadSize: 1,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Vector != "slowpost" || stats.Attempts != 1 || stats.Sent != 1 || stats.Errors != 0 {
		t.Fatalf("slowpost stats=%+v", stats)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("duration/cancellation not honored: run took %v", elapsed)
	}
	var sample slowPostSample
	select {
	case sample = <-samples:
	case <-time.After(2 * time.Second):
		t.Fatal("listener did not receive slowpost request")
	}
	if !strings.HasPrefix(sample.head, "POST /") || !strings.Contains(sample.head, " HTTP/1.1\r\n") {
		t.Fatalf("bad request line: %q", sample.head)
	}
	lower := strings.ToLower(sample.head)
	for _, want := range []string{
		"host: ", "content-type: application/x-www-form-urlencoded",
		"content-length: ", "connection: keep-alive",
	} {
		if !strings.Contains(lower, want) {
			t.Fatalf("request head missing %q: %q", want, sample.head)
		}
	}
	var contentLength int64
	for _, line := range strings.Split(sample.head, "\r\n") {
		if strings.HasPrefix(strings.ToLower(line), "content-length:") {
			contentLength, _ = strconv.ParseInt(strings.TrimSpace(line[len("content-length:"):]), 10, 64)
		}
	}
	if contentLength < 1<<20 {
		t.Fatalf("Content-Length = %d, want a huge announced body", contentLength)
	}
	if len(sample.body) != 0 {
		t.Fatalf("default 2s dribble should not fire in a 250ms run; got %d body bytes", len(sample.body))
	}
	if stats.Bytes != int64(len(sample.head)) {
		t.Fatalf("stats.Bytes = %d, want header bytes %d", stats.Bytes, len(sample.head))
	}
}

func TestSlowPostPacedSmallWrites(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, samples := listenSlowPost(t)
	defer ln.Close()

	const interval = 25 * time.Millisecond
	stats, err := runSlowPost(context.Background(), VectorConfig{
		Targets: []string{ln.Addr().String()}, Scope: scope,
		Concurrency: 1, Duration: 170 * time.Millisecond, MaxRequests: 1,
		Timeout: time.Second, PayloadSize: 1,
	}, interval)
	if err != nil {
		t.Fatal(err)
	}
	var sample slowPostSample
	select {
	case sample = <-samples:
	case <-time.After(2 * time.Second):
		t.Fatal("listener did not receive paced slowpost request")
	}
	if len(sample.body) < 2 || len(sample.body) > 8 {
		t.Fatalf("got %d dribbled bytes over 170ms at 25ms pacing", len(sample.body))
	}
	paced := 0
	for i := 1; i < len(sample.bodyAt); i++ {
		if gap := sample.bodyAt[i].Sub(sample.bodyAt[i-1]); gap >= 10*time.Millisecond {
			paced++
		}
	}
	if paced < len(sample.body)-2 {
		t.Fatalf("writes do not look paced at %v intervals: %d/%d gaps >= 10ms", interval, paced, len(sample.body)-1)
	}
	if stats.Bytes != int64(len(sample.head)+len(sample.body)) {
		t.Fatalf("stats.Bytes = %d, want %d", stats.Bytes, len(sample.head)+len(sample.body))
	}
}

func TestSlowPostValidationAndCancellation(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, _ := listenSlowPost(t)
	defer ln.Close()

	if _, err := RunVector(context.Background(), VectorConfig{
		Vector: "slowpost", Targets: []string{"8.8.8.8:80"}, Scope: scope,
		Concurrency: 1, Duration: time.Second, MaxRequests: 1,
	}); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("out-of-scope slowpost target: %v", err)
	}
	if _, err := RunVector(context.Background(), VectorConfig{
		Vector: "slowpost", Targets: []string{ln.Addr().String()}, Scope: scope,
		Concurrency: 1, Duration: time.Second, MaxRequests: 1, PayloadSize: slowPostMaxChunk + 1,
	}); err == nil {
		t.Fatal("slowpost chunk cap not enforced")
	}
	if _, err := RunVector(context.Background(), VectorConfig{
		Vector: "slowpost", Targets: []string{ln.Addr().String()}, Scope: scope,
		Concurrency: 1, Duration: time.Second, MaxRequests: 1, PayloadSize: -1,
	}); err == nil {
		t.Fatal("negative slowpost chunk size not rejected")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	start := time.Now()
	stats, err := RunVector(ctx, VectorConfig{
		Vector: "slowpost", Targets: []string{ln.Addr().String()}, Scope: scope,
		Concurrency: 4, Duration: 5 * time.Second, MaxRequests: 100,
		Timeout: time.Second, PayloadSize: 16,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Attempts != 4 || stats.Sent != 4 || stats.Errors != 0 {
		t.Fatalf("cancelled slowpost stats=%+v", stats)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("context cancellation not honored: %v", elapsed)
	}
}
