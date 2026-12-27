package stress

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"atomic-lab/internal/propagation"
)

func TestRunVectorHTTPPostRandomized(t *testing.T) {
	scope, _ := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	var hits, bad int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || len(body) != 64 || r.Header.Get("User-Agent") == "" || r.Header.Get("X-Forwarded-For") == "" {
			atomic.AddInt32(&bad, 1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "http", URLs: []string{srv.URL}, Scope: scope, Concurrency: 2, Duration: 3 * time.Second,
		MaxRequests: 6, PayloadSize: 64, Method: "POST", Randomize: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Sent != 6 || atomic.LoadInt32(&hits) != 6 || atomic.LoadInt32(&bad) != 0 {
		t.Fatalf("stats=%+v hits=%d bad=%d", stats, hits, bad)
	}
}

func TestHTTPVectorRateLimitEnforced(t *testing.T) {
	scope, _ := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	start := time.Now()
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "http", URLs: []string{srv.URL}, Scope: scope, Concurrency: 4, Duration: 3 * time.Second,
		MaxRequests: 5, RateLimit: 50,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Sent != 5 || atomic.LoadInt32(&hits) != 5 {
		t.Fatalf("stats=%+v hits=%d", stats, hits)
	}
	// Five tokens at 50/s: t=0, 20, 40, 60, 80 ms -> elapsed must be >= ~75 ms.
	if elapsed < 70*time.Millisecond {
		t.Fatalf("HTTP RateLimit not enforced: 5 requests at 50/s finished in %v", elapsed)
	}
}

func TestUDPFloodLoopback(t *testing.T) {
	scope, _ := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var got atomic.Int64
	var gotBytes atomic.Int64
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			got.Add(1)
			gotBytes.Add(int64(n))
		}
	}()
	cfg := VectorConfig{Vector: "udp", Targets: []string{pc.LocalAddr().String()}, Scope: scope,
		Concurrency: 3, Duration: 2 * time.Second, MaxRequests: 25, PayloadSize: 64, RateLimit: 20000}
	stats, err := RunVector(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Sent != 25 || stats.Errors != 0 || stats.Bytes != 25*64 {
		t.Fatalf("udp stats=%+v", stats)
	}
	deadline := time.Now().Add(2 * time.Second)
	for got.Load() < 25 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got.Load() != 25 {
		t.Fatalf("listener got %d packets, want 25", got.Load())
	}
}

func TestTCPFloodLoopback(t *testing.T) {
	scope, _ := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int64
	var received atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(time.Second))
				n, _ := io.Copy(io.Discard, c)
				received.Add(n)
			}(c)
		}
	}()
	stats, err := RunVector(context.Background(), VectorConfig{Vector: "tcp", Targets: []string{ln.Addr().String()}, Scope: scope,
		Concurrency: 3, Duration: 2 * time.Second, MaxRequests: 15, PayloadSize: 48, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Sent != 15 || stats.Errors != 0 || stats.Bytes != 15*48 {
		t.Fatalf("tcp stats=%+v", stats)
	}
	deadline := time.Now().Add(2 * time.Second)
	for (accepted.Load() < 15 || received.Load() < 15*48) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if accepted.Load() != 15 || received.Load() != 15*48 {
		t.Fatalf("accepted=%d received=%d", accepted.Load(), received.Load())
	}
	ln.Close()
	wg.Wait()
}

func TestSlowlorisSendsUnfinishedHeaders(t *testing.T) {
	scope, _ := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dataCh := make(chan string, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				_ = c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
				n, _ := c.Read(buf)
				if n > 0 {
					dataCh <- string(buf[:n])
				}
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()
	stats, err := RunVector(context.Background(), VectorConfig{Vector: "slowloris", Targets: []string{ln.Addr().String()}, Scope: scope,
		Concurrency: 3, Duration: 500 * time.Millisecond, MaxRequests: 3, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Sent != 3 || stats.Errors != 0 {
		t.Fatalf("slowloris stats=%+v", stats)
	}
	select {
	case data := <-dataCh:
		if !strings.HasPrefix(data, "GET /") || strings.Contains(data, "\r\n\r\n") {
			t.Fatalf("slowloris header block should be incomplete: %q", data)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("listener did not receive slowloris headers")
	}
}

func TestDNSQueryFloodLoopback(t *testing.T) {
	scope, _ := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var got atomic.Int64
	pktCh := make(chan []byte, 4)
	go func() {
		buf := make([]byte, 1024)
		for {
			n, _, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			got.Add(1)
			select {
			case pktCh <- append([]byte(nil), buf[:n]...):
			default:
			}
		}
	}()
	stats, err := RunVector(context.Background(), VectorConfig{Vector: "dnsq", Targets: []string{pc.LocalAddr().String()}, Scope: scope,
		Concurrency: 2, Duration: 2 * time.Second, MaxRequests: 10, PayloadSize: 12})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Vector != "dnsq" || stats.Sent != 10 || stats.Errors != 0 {
		t.Fatalf("dnsq stats=%+v", stats)
	}
	deadline := time.Now().Add(2 * time.Second)
	for got.Load() < 10 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got.Load() != 10 {
		t.Fatalf("listener got %d packets, want 10", got.Load())
	}
	// Verify the query shape: RD flag, QTYPE=A, QCLASS=IN, random qname.
	pkt := <-pktCh
	if pkt[2] != 0x01 || pkt[3] != 0x00 {
		t.Fatalf("flags wrong: % x", pkt[2:4])
	}
	if pkt[4] != 0 || pkt[5] != 1 {
		t.Fatalf("qdcount wrong: % x", pkt[4:6])
	}
	tail := pkt[len(pkt)-4:]
	if tail[0] != 0 || tail[1] != 1 || tail[2] != 0 || tail[3] != 1 {
		t.Fatalf("QTYPE/QCLASS tail wrong: % x", tail)
	}
	name, err := ParseDNSQuestionName(pkt)
	if err != nil {
		t.Fatalf("parse qname: %v (pkt=% x)", err, pkt)
	}
	if name == "" {
		t.Fatal("qname empty")
	}
	t.Logf("sample query name: %s", name)
}

func TestVectorScopeAndCaps(t *testing.T) {
	scope, _ := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if _, err := RunVector(context.Background(), VectorConfig{Vector: "udp", Targets: []string{"127.0.0.1:9"}}); !errors.Is(err, ErrScopeRequired) {
		t.Fatalf("missing scope: %v", err)
	}
	if _, err := RunVector(context.Background(), VectorConfig{Vector: "udp", Targets: []string{"8.8.8.8:53"}, Scope: scope}); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("out of scope: %v", err)
	}
	if _, err := RunVector(context.Background(), VectorConfig{Vector: "udp", Targets: []string{"example.com:53"}, Scope: scope}); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("hostname target must be rejected: %v", err)
	}
	if _, err := RunVector(context.Background(), VectorConfig{Vector: "udp", Targets: []string{"127.0.0.1:9"}, Scope: scope, Concurrency: 300}); err == nil {
		t.Fatal("concurrency cap not enforced")
	}
	if _, err := RunVector(context.Background(), VectorConfig{Vector: "tcp", Targets: []string{"127.0.0.1:9"}, Scope: scope, Duration: 6 * time.Minute}); err == nil {
		t.Fatal("duration cap not enforced")
	}
	if _, err := RunVector(context.Background(), VectorConfig{Vector: "teardrop", Targets: []string{"127.0.0.1:9"}, Scope: scope}); !errors.Is(err, ErrUnsupportedVector) {
		t.Fatalf("unknown vector: %v", err)
	}
	if runtime.GOOS != "linux" {
		if _, err := RunVector(context.Background(), VectorConfig{Vector: "syn", Targets: []string{"127.0.0.1:9"}, Scope: scope, MaxRequests: 1}); !errors.Is(err, ErrRawSocket) {
			t.Fatalf("syn should be unsupported on %s: %v", runtime.GOOS, err)
		}
	}
}
