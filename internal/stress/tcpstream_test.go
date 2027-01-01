package stress

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"atomic-lab/internal/propagation"
)

func TestTCPStreamHoldsAndSendsChunks(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted, active, totalBytes atomic.Int64
	var wg sync.WaitGroup
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				active.Add(1)
				defer active.Add(-1)
				buf := make([]byte, 32<<10)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						totalBytes.Add(int64(n))
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()

	start := time.Now()
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "tcp", Targets: []string{ln.Addr().String()}, Scope: scope,
		Concurrency: 1, Duration: 360 * time.Millisecond, MaxRequests: 1,
		PayloadSize: 128, TCPStream: true, TCPInterval: 50 * time.Millisecond,
		RateLimit: 100000, Timeout: time.Second,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	<-acceptDone
	wg.Wait()

	if stats.Vector != "tcp" || stats.Attempts != 1 || stats.Sent != 1 || stats.ConnectionsOpened != 1 {
		t.Fatalf("stats=%+v", stats)
	}
	if stats.Errors != 0 || stats.PeakActive != 1 {
		t.Fatalf("active/error stats=%+v", stats)
	}
	if stats.ChunksSent < 6 || stats.ChunksSent > 9 {
		t.Fatalf("ChunksSent=%d, want first chunk plus ~50ms ticks over 360ms", stats.ChunksSent)
	}
	if stats.Bytes != stats.ChunksSent*128 {
		t.Fatalf("stats.Bytes=%d, chunks*128=%d", stats.Bytes, stats.ChunksSent*128)
	}
	if got := totalBytes.Load(); got != stats.Bytes {
		t.Fatalf("sink read %d bytes, stats.Bytes=%d", got, stats.Bytes)
	}
	if accepted.Load() != 1 || active.Load() != 0 {
		t.Fatalf("accepted=%d active=%d", accepted.Load(), active.Load())
	}
	if elapsed < 280*time.Millisecond || elapsed > 1500*time.Millisecond {
		t.Fatalf("stream elapsed=%v, want about 360ms", elapsed)
	}
}

func TestTCPStreamValidation(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	base := VectorConfig{
		Vector: "tcp", Targets: []string{"127.0.0.1:1"}, Scope: scope,
		Concurrency: 1, Duration: time.Second, MaxRequests: 1, RateLimit: 100000,
		TCPStream: true,
	}
	cases := []struct {
		name string
		edit func(*VectorConfig)
	}{
		{name: "chunk too large", edit: func(c *VectorConfig) { c.PayloadSize = tcpStreamMaxChunk + 1 }},
		{name: "chunk negative", edit: func(c *VectorConfig) { c.PayloadSize = -1 }},
		{name: "interval too short", edit: func(c *VectorConfig) { c.TCPInterval = 49 * time.Millisecond }},
		{name: "interval too long", edit: func(c *VectorConfig) { c.TCPInterval = 2 * time.Minute }},
		{name: "interval without stream", edit: func(c *VectorConfig) { c.TCPStream = false; c.TCPInterval = time.Second }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.edit(&cfg)
			if _, err := RunVector(context.Background(), cfg); err == nil {
				t.Fatal("RunVector accepted invalid tcp stream config")
			}
		})
	}
}
