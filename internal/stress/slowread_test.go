package stress

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"atomic-lab/internal/propagation"
)

func readSlowReadRequestHead(t *testing.T, c net.Conn) bool {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	br := bufio.NewReader(c)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return false
		}
		if line == "\r\n" {
			return true
		}
	}
}

func TestSlowReadHoldsConnectionWithoutDrainingBody(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	serverDone := make(chan struct{})
	const responseHead = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 8388608\r\nConnection: keep-alive\r\n\r\n"
	go func() {
		defer close(serverDone)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if !readSlowReadRequestHead(t, c) {
			return
		}
		_ = c.SetWriteDeadline(time.Now().Add(1500 * time.Millisecond))
		if _, err := c.Write([]byte(responseHead)); err != nil {
			return
		}
		chunk := bytes.Repeat([]byte("a"), 64<<10)
		for i := 0; i < 512; i++ {
			if _, err := c.Write(chunk); err != nil {
				return
			}
		}
	}()

	start := time.Now()
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "slowread", URLs: []string{"http://" + ln.Addr().String() + "/big"}, Scope: scope,
		Concurrency: 1, Duration: 400 * time.Millisecond, MaxRequests: 1, Timeout: 500 * time.Millisecond,
		RateLimit: 100000, SlowReadBytes: 0,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Vector != "slowread" || stats.Attempts != 1 || stats.Sent != 1 || stats.Errors != 0 {
		t.Fatalf("stats=%+v", stats)
	}
	if stats.ConnectionsOpened != 1 || stats.PeakActive != 1 {
		t.Fatalf("connection stats=%+v", stats)
	}
	if stats.BytesRead <= 0 || stats.BytesRead >= 4096 {
		t.Fatalf("BytesRead=%d, want header-sized read and no body drain", stats.BytesRead)
	}
	if stats.Bytes == 0 {
		t.Fatalf("outbound request bytes not counted: %+v", stats)
	}
	if elapsed < 250*time.Millisecond || elapsed > 1500*time.Millisecond {
		t.Fatalf("slowread elapsed=%v, want about 400ms", elapsed)
	}
	select {
	case <-serverDone:
	case <-time.After(3 * time.Second):
		t.Fatal("slow-read mock server did not finish after client close")
	}
}

func TestSlowReadTinyReadsPaced(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	serverDone := make(chan struct{})
	const responseHead = "HTTP/1.1 200 OK\r\nContent-Length: 8192\r\nConnection: keep-alive\r\n\r\n"
	go func() {
		defer close(serverDone)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if !readSlowReadRequestHead(t, c) {
			return
		}
		if _, err := c.Write([]byte(responseHead)); err != nil {
			return
		}
		// Keep the body separate from the head so the client's first read only
		// sees headers. The client should then pull only tiny paced slices.
		time.Sleep(80 * time.Millisecond)
		if _, err := c.Write(bytes.Repeat([]byte("b"), 8192)); err != nil {
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.Copy(io.Discard, c)
	}()

	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "slowread", URLs: []string{"http://" + ln.Addr().String() + "/tiny"}, Scope: scope,
		Concurrency: 1, Duration: 360 * time.Millisecond, MaxRequests: 1, Timeout: time.Second,
		RateLimit: 100000, SlowReadBytes: 8, SlowReadInterval: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Attempts != 1 || stats.Sent != 1 || stats.Errors != 0 {
		t.Fatalf("stats=%+v", stats)
	}
	bodyRead := stats.BytesRead - int64(len(responseHead))
	// At least one 8-byte tick; at most a handful of ticks over 360ms. The
	// body was 8192 bytes, so reading nearly all of it would fail this check.
	if bodyRead < 8 || bodyRead > 64 {
		t.Fatalf("body bytes read=%d (total=%d), want 8..64 paced reads", bodyRead, stats.BytesRead)
	}
	select {
	case <-serverDone:
	case <-time.After(3 * time.Second):
		t.Fatal("slow-read tiny-read mock did not finish")
	}
}

func TestSlowReadContextCancellation(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if !readSlowReadRequestHead(t, c) {
			return
		}
		// Do not send a response head; the client blocks until cancellation.
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.Copy(io.Discard, c)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	start := time.Now()
	stats, err := RunVector(ctx, VectorConfig{
		Vector: "slowread", URLs: []string{"http://" + ln.Addr().String() + "/wait"}, Scope: scope,
		Concurrency: 2, Duration: 5 * time.Second, MaxRequests: 10, Timeout: 5 * time.Second,
		RateLimit: 100000,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("slowread cancellation took %v", elapsed)
	}
	if stats.Attempts < 1 || stats.Attempts > 2 || stats.Sent < 1 || stats.Errors != 0 {
		t.Fatalf("cancelled slowread stats=%+v", stats)
	}
	select {
	case <-serverDone:
	case <-time.After(3 * time.Second):
		t.Fatal("slow-read cancellation mock did not finish")
	}
}

func TestSlowReadValidationAndScope(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	base := VectorConfig{
		Vector: "slowread", URLs: []string{"http://127.0.0.1:1/"}, Scope: scope,
		Concurrency: 1, Duration: time.Second, MaxRequests: 1, RateLimit: 100000,
	}
	cases := []struct {
		name string
		edit func(*VectorConfig)
	}{
		{name: "missing urls", edit: func(c *VectorConfig) { c.URLs = nil }},
		{name: "https unsupported", edit: func(c *VectorConfig) { c.URLs = []string{"https://127.0.0.1:1/"} }},
		{name: "userinfo rejected", edit: func(c *VectorConfig) { c.URLs = []string{"http://user@127.0.0.1:1/"} }},
		{name: "negative read bytes", edit: func(c *VectorConfig) { c.SlowReadBytes = -1 }},
		{name: "too many read bytes", edit: func(c *VectorConfig) { c.SlowReadBytes = 257 }},
		{name: "interval too short", edit: func(c *VectorConfig) { c.SlowReadBytes = 8; c.SlowReadInterval = 50 * time.Millisecond }},
		{name: "interval too long", edit: func(c *VectorConfig) { c.SlowReadInterval = 2 * time.Minute }},
		{name: "recvbuf too small", edit: func(c *VectorConfig) { c.SlowReadRecvBuf = 1023 }},
		{name: "recvbuf too large", edit: func(c *VectorConfig) { c.SlowReadRecvBuf = (4 << 20) + 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.edit(&cfg)
			if _, err := RunVector(context.Background(), cfg); err == nil {
				t.Fatal("RunVector accepted invalid slowread config")
			}
		})
	}

	cfg := base
	cfg.Scope = nil
	if _, err := RunVector(context.Background(), cfg); !errors.Is(err, ErrScopeRequired) {
		t.Fatalf("missing scope error=%v", err)
	}
	cfg = base
	cfg.URLs = []string{"http://192.0.2.1:80/"}
	if _, err := RunVector(context.Background(), cfg); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("out-of-scope slowread error=%v", err)
	}
}
