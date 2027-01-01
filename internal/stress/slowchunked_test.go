package stress

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"atomic-lab/internal/propagation"
)

type chunkedSample struct {
	header   string
	sizeLine string
	body     []byte
}

func TestSlowPostChunkedShapeAndCounts(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	samples := make(chan chunkedSample, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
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
		sizeLine, err := br.ReadString('\n')
		if err != nil {
			return
		}
		body, _ := io.ReadAll(br)
		samples <- chunkedSample{header: head.String(), sizeLine: sizeLine, body: body}
	}()

	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "slowpost-chunked", Targets: []string{ln.Addr().String()}, Scope: scope,
		Concurrency: 1, Duration: 520 * time.Millisecond, MaxRequests: 1,
		PayloadSize: 16, SlowPostInterval: 100 * time.Millisecond,
		RateLimit: 100000, Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	var sample chunkedSample
	select {
	case sample = <-samples:
	case <-time.After(3 * time.Second):
		t.Fatal("mock did not receive chunked slow request")
	}
	lowerHead := strings.ToLower(sample.header)
	if !strings.HasPrefix(sample.header, "POST /") {
		t.Fatalf("bad request line: %q", sample.header)
	}
	if !strings.Contains(lowerHead, "transfer-encoding: chunked\r\n") {
		t.Fatalf("missing Transfer-Encoding chunked: %q", sample.header)
	}
	if strings.Contains(lowerHead, "content-length:") {
		t.Fatalf("chunked request must not include Content-Length: %q", sample.header)
	}
	if sample.sizeLine != "40000000\r\n" {
		t.Fatalf("chunk-size line=%q, want 1GiB hex 40000000", sample.sizeLine)
	}
	if len(sample.body) == 0 || len(sample.body)%16 != 0 {
		t.Fatalf("body length=%d, want positive multiple of 16", len(sample.body))
	}
	chunks := len(sample.body) / 16
	if chunks < 2 {
		t.Fatalf("dribbled only %d chunks over 520ms at 100ms interval", chunks)
	}
	wantBytes := int64(len(sample.header) + len(sample.sizeLine) + len(sample.body))
	if stats.Vector != "slowpost-chunked" || stats.Attempts != 1 || stats.Sent != 1 || stats.Errors != 0 {
		t.Fatalf("stats=%+v", stats)
	}
	if stats.ChunksSent != int64(chunks) || stats.Bytes != wantBytes {
		t.Fatalf("stats=%+v, chunks=%d wantBytes=%d", stats, chunks, wantBytes)
	}
}

func TestSlowPostChunkedValidation(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	base := VectorConfig{
		Vector: "slowpost-chunked", Targets: []string{"127.0.0.1:1"}, Scope: scope,
		Concurrency: 1, Duration: time.Second, MaxRequests: 1, RateLimit: 100000,
	}
	cases := []struct {
		name string
		edit func(*VectorConfig)
	}{
		{name: "payload too large", edit: func(c *VectorConfig) { c.PayloadSize = slowPostMaxChunk + 1 }},
		{name: "payload negative", edit: func(c *VectorConfig) { c.PayloadSize = -1 }},
		{name: "interval too short", edit: func(c *VectorConfig) { c.SlowPostInterval = 99 * time.Millisecond }},
		{name: "interval too long", edit: func(c *VectorConfig) { c.SlowPostInterval = 2 * time.Minute }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.edit(&cfg)
			if _, err := RunVector(context.Background(), cfg); err == nil {
				t.Fatal("RunVector accepted invalid slowpost-chunked config")
			}
		})
	}
}
