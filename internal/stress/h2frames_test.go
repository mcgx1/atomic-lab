package stress

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"atomic-lab/internal/propagation"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type h2MockEvent struct {
	ConnID     int
	Type       http2.FrameType
	Flags      http2.Flags
	StreamID   uint32
	Length     uint32
	ErrCode    http2.ErrCode
	HasErrCode bool
}

const (
	// The mock assertions used to poll for only one second. Under a full-repo
	// `go test ./...` run the package is scheduled alongside many CPU-heavy
	// test binaries, so the mock reader goroutine can legitimately need more
	// wall-clock time to drain frames that the client already wrote. These
	// timeouts only bound failure paths; successful runs wake immediately via
	// the notification channel or the first predicate check.
	h2MockWaitTimeout = 15 * time.Second
	h2MockReadTimeout = 60 * time.Second
)

type h2FrameMock struct {
	ln       net.Listener
	mu       sync.Mutex
	events   []h2MockEvent
	notify   chan struct{}
	connSeq  atomic.Int64
	accepted atomic.Int64
	wg       sync.WaitGroup
}

func newH2FrameMock(t *testing.T, tlsConfig *tls.Config) *h2FrameMock {
	t.Helper()
	var ln net.Listener
	var err error
	if tlsConfig != nil {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	m := &h2FrameMock{ln: ln, notify: make(chan struct{}, 1)}
	go m.acceptLoop()
	t.Cleanup(func() {
		_ = m.ln.Close()
		m.wg.Wait()
	})
	return m
}

func (m *h2FrameMock) acceptLoop() {
	for {
		c, err := m.ln.Accept()
		if err != nil {
			return
		}
		m.accepted.Add(1)
		id := int(m.connSeq.Add(1))
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			defer c.Close()
			m.serve(id, c)
		}()
	}
}

func (m *h2FrameMock) serve(connID int, c net.Conn) {
	if tc, ok := c.(*tls.Conn); ok {
		_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
		if err := tc.Handshake(); err != nil {
			return
		}
		if tc.ConnectionState().NegotiatedProtocol != "h2" {
			return
		}
		_ = tc.SetDeadline(time.Time{})
	}
	_ = c.SetReadDeadline(time.Now().Add(h2MockReadTimeout))
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(c, preface); err != nil || string(preface) != http2.ClientPreface {
		return
	}
	fr := http2.NewFramer(c, c)
	if err := fr.WriteSettings(); err != nil {
		return
	}
	for {
		frame, err := fr.ReadFrame()
		if err != nil {
			return
		}
		h := frame.Header()
		ev := h2MockEvent{ConnID: connID, Type: h.Type, Flags: h.Flags, StreamID: h.StreamID, Length: h.Length}
		var reply func() error
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				reply = func() error { return fr.WriteSettingsAck() }
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				data := f.Data
				reply = func() error { return fr.WritePing(true, data) }
			}
		case *http2.RSTStreamFrame:
			ev.ErrCode = f.ErrCode
			ev.HasErrCode = true
		}
		m.mu.Lock()
		m.events = append(m.events, ev)
		m.mu.Unlock()
		select {
		case m.notify <- struct{}{}:
		default:
		}
		if reply != nil {
			if err := reply(); err != nil {
				return
			}
		}
	}
}

func (m *h2FrameMock) snapshot() []h2MockEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]h2MockEvent(nil), m.events...)
}

func (m *h2FrameMock) waitFor(t *testing.T, timeout time.Duration, pred func([]h2MockEvent) bool) []h2MockEvent {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		events := m.snapshot()
		if pred(events) {
			return events
		}
		select {
		case <-m.notify:
		case <-timer.C:
			events = m.snapshot()
			counts := map[http2.FrameType]int{}
			for _, ev := range events {
				counts[ev.Type]++
			}
			t.Fatalf("timed out waiting for h2 mock events; got %d events by type=%v", len(events), counts)
		}
	}
}

func countH2Events(events []h2MockEvent, typ http2.FrameType, ack bool) int {
	n := 0
	for _, ev := range events {
		if ev.Type != typ {
			continue
		}
		isAck := ev.Flags.Has(0x1) // ACK bit is 0x1 for SETTINGS and PING.
		if (typ == http2.FrameSettings || typ == http2.FramePing) && isAck != ack {
			continue
		}
		n++
	}
	return n
}

func filterH2ConnEvents(events []h2MockEvent, connID int, types ...http2.FrameType) []h2MockEvent {
	allowed := make(map[http2.FrameType]bool, len(types))
	for _, typ := range types {
		allowed[typ] = true
	}
	var out []h2MockEvent
	for _, ev := range events {
		if ev.ConnID == connID && allowed[ev.Type] {
			out = append(out, ev)
		}
	}
	return out
}

func newH2TestTLSMaterial(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.StartTLS()
	cert := srv.TLS.Certificates[0]
	leaf := srv.Certificate()
	if leaf == nil {
		srv.Close()
		t.Fatal("test TLS server has no certificate")
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	srv.Close()
	return cert, pemBytes
}

func writeTempPEM(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "h2-test-ca.pem")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestH2ContinuationHeaderBlockIsValidHPACK(t *testing.T) {
	u, err := url.Parse("https://127.0.0.1:8443/path?q=1")
	if err != nil {
		t.Fatal(err)
	}
	need := h2ContinuationFirstFragment + 4*64
	block, err := encodeH2RequestHeaders(u, need)
	if err != nil {
		t.Fatal(err)
	}
	if len(block) != need {
		t.Fatalf("block length=%d, want %d", len(block), need)
	}
	dec := hpack.NewDecoder(h2MaxHeaderBlockBytes, nil)
	fields, err := dec.DecodeFull(block)
	if err != nil {
		t.Fatalf("padded header block is not valid HPACK: %v", err)
	}
	seen := map[string]bool{}
	for _, f := range fields {
		seen[f.Name] = true
	}
	for _, name := range []string{":method", ":scheme", ":authority", ":path", "user-agent", "x-pad"} {
		if !seen[name] {
			t.Fatalf("decoded HPACK fields missing %q: %+v", name, fields)
		}
	}
}

func TestH2RapidResetFrames(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mock := newH2FrameMock(t, nil)
	const attempts = 6
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "h2-rapid-reset", URLs: []string{"http://" + mock.ln.Addr().String() + "/rapid?x=1"},
		Scope: scope, H2Mode: "h2c-prior", Concurrency: 2, Duration: 3 * time.Second,
		MaxRequests: attempts, RateLimit: 100000, Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	events := mock.waitFor(t, h2MockWaitTimeout, func(evs []h2MockEvent) bool {
		return countH2Events(evs, http2.FrameHeaders, false) >= attempts &&
			countH2Events(evs, http2.FrameRSTStream, false) >= attempts
	})
	if stats.Attempts != attempts || stats.Sent != attempts || stats.Errors != 0 ||
		stats.StreamsOpened != attempts || stats.StreamsReset != attempts {
		t.Fatalf("stats=%+v", stats)
	}
	if stats.FramesSent["HEADERS"] != attempts || stats.FramesSent["RST_STREAM"] != attempts ||
		stats.ConnectionsOpened < 1 || stats.PeakActive < 1 || stats.Bytes == 0 {
		t.Fatalf("frame/connection stats=%+v", stats)
	}
	byConn := map[int][]h2MockEvent{}
	for _, ev := range events {
		if ev.Type == http2.FrameHeaders || ev.Type == http2.FrameRSTStream {
			byConn[ev.ConnID] = append(byConn[ev.ConnID], ev)
		}
	}
	pairs := 0
	for id, frames := range byConn {
		if len(frames)%2 != 0 {
			t.Fatalf("conn %d has unpaired HEADERS/RST frames: %d", id, len(frames))
		}
		var wantID uint32 = 1
		for i := 0; i < len(frames); i += 2 {
			h, rst := frames[i], frames[i+1]
			if h.Type != http2.FrameHeaders || rst.Type != http2.FrameRSTStream {
				t.Fatalf("conn %d expected HEADERS then RST_STREAM, got %v then %v", id, h.Type, rst.Type)
			}
			if h.StreamID != wantID || rst.StreamID != wantID {
				t.Fatalf("conn %d stream IDs h=%d rst=%d, want %d", id, h.StreamID, rst.StreamID, wantID)
			}
			if !h.Flags.Has(http2.FlagHeadersEndHeaders) || !h.Flags.Has(http2.FlagHeadersEndStream) {
				t.Fatalf("conn %d HEADERS flags=%v, want END_HEADERS|END_STREAM", id, h.Flags)
			}
			if !rst.HasErrCode || rst.ErrCode != http2.ErrCodeCancel {
				t.Fatalf("conn %d RST errcode=%v present=%v, want CANCEL", id, rst.ErrCode, rst.HasErrCode)
			}
			wantID += 2
			pairs++
		}
	}
	if pairs != attempts {
		t.Fatalf("observed %d HEADERS/RST pairs, want %d", pairs, attempts)
	}
}

func TestH2ContinuationFramesBound(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mock := newH2FrameMock(t, nil)
	const (
		attempts   = 8
		framesEach = 4
		frameBytes = 64
	)
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "h2-continuation", URLs: []string{"http://" + mock.ln.Addr().String() + "/cont"},
		Scope: scope, H2Mode: "h2c-prior", Concurrency: 1, Duration: 10 * time.Second,
		MaxRequests: attempts, RateLimit: 100000, Timeout: 3 * time.Second,
		H2ContinuationFrames: framesEach, H2FrameBytes: frameBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Assert client-side stats first so a real shortfall is reported directly
	// rather than as a mock-observation timeout.
	if stats.Attempts != attempts || stats.Sent != attempts || stats.Errors != 0 {
		t.Fatalf("stats=%+v", stats)
	}
	if stats.ConnectionsOpened != 2 || stats.StreamsOpened != 2 {
		t.Fatalf("connections/streams stats=%+v, want 2 connections and 2 opened streams", stats)
	}
	if stats.FramesSent["HEADERS"] != 2 || stats.FramesSent["CONTINUATION"] != attempts {
		t.Fatalf("frames sent=%v", stats.FramesSent)
	}
	if want := int64(attempts * (9 + frameBytes)); stats.Bytes != want {
		t.Fatalf("stats.Bytes=%d, want %d", stats.Bytes, want)
	}
	events := mock.waitFor(t, h2MockWaitTimeout, func(evs []h2MockEvent) bool {
		return countH2Events(evs, http2.FrameContinuation, false) >= attempts
	})
	byConn := map[int][]h2MockEvent{}
	for _, ev := range events {
		if ev.Type == http2.FrameHeaders || ev.Type == http2.FrameContinuation {
			byConn[ev.ConnID] = append(byConn[ev.ConnID], ev)
		}
	}
	if len(byConn) != 2 {
		t.Fatalf("observed %d connections with HEADERS/CONTINUATION, want 2", len(byConn))
	}
	for id, frames := range byConn {
		if len(frames) != framesEach+1 {
			t.Fatalf("conn %d has %d frames, want %d", id, len(frames), framesEach+1)
		}
		h := frames[0]
		if h.Type != http2.FrameHeaders || h.StreamID != 1 || h.Flags.Has(http2.FlagHeadersEndHeaders) || h.Flags.Has(http2.FlagHeadersEndStream) {
			t.Fatalf("conn %d first frame=%+v, want HEADERS stream 1 without END_HEADERS/END_STREAM", id, h)
		}
		for i, cont := range frames[1:] {
			if cont.Type != http2.FrameContinuation || cont.StreamID != 1 || cont.Length != frameBytes || cont.Flags.Has(http2.FlagContinuationEndHeaders) {
				t.Fatalf("conn %d continuation %d=%+v, want stream 1 len %d without END_HEADERS", id, i, cont, frameBytes)
			}
		}
	}
}

func TestH2SettingsFlood(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mock := newH2FrameMock(t, nil)
	const attempts = 10
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "h2-settings", URLs: []string{"http://" + mock.ln.Addr().String() + "/settings"},
		Scope: scope, H2Mode: "h2c-prior", Concurrency: 1, Duration: 3 * time.Second,
		MaxRequests: attempts, RateLimit: 100000, Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	events := mock.waitFor(t, h2MockWaitTimeout, func(evs []h2MockEvent) bool {
		return countH2Events(evs, http2.FrameSettings, false) >= attempts+1
	})
	if stats.Attempts != attempts || stats.Sent != attempts || stats.Errors != 0 || stats.ConnectionsOpened != 1 {
		t.Fatalf("stats=%+v", stats)
	}
	if stats.Bytes != attempts*9 || stats.FramesSent["SETTINGS"] != attempts+1 {
		t.Fatalf("bytes=%d frames=%v, want %d bytes and %d SETTINGS", stats.Bytes, stats.FramesSent, attempts*9, attempts+1)
	}
	seen := 0
	for _, ev := range events {
		if ev.Type != http2.FrameSettings || ev.Flags.Has(http2.FlagSettingsAck) {
			continue
		}
		seen++
		if ev.StreamID != 0 || ev.Length != 0 {
			t.Fatalf("SETTINGS frame unexpected stream/length: %+v", ev)
		}
	}
	if seen != attempts+1 {
		t.Fatalf("observed %d non-ACK SETTINGS frames, want %d (initial + flood)", seen, attempts+1)
	}
}

func TestH2PingFlood(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mock := newH2FrameMock(t, nil)
	const attempts = 10
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "h2-ping", URLs: []string{"http://" + mock.ln.Addr().String() + "/ping"},
		Scope: scope, H2Mode: "h2c-prior", Concurrency: 1, Duration: 3 * time.Second,
		MaxRequests: attempts, RateLimit: 100000, Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	events := mock.waitFor(t, h2MockWaitTimeout, func(evs []h2MockEvent) bool {
		return countH2Events(evs, http2.FramePing, false) >= attempts
	})
	if stats.Attempts != attempts || stats.Sent != attempts || stats.Errors != 0 || stats.ConnectionsOpened != 1 {
		t.Fatalf("stats=%+v", stats)
	}
	if stats.Bytes != attempts*17 || stats.FramesSent["PING"] != attempts {
		t.Fatalf("bytes=%d frames=%v", stats.Bytes, stats.FramesSent)
	}
	seen := 0
	for _, ev := range events {
		if ev.Type != http2.FramePing || ev.Flags.Has(http2.FlagPingAck) {
			continue
		}
		seen++
		if ev.StreamID != 0 || ev.Length != 8 {
			t.Fatalf("PING frame unexpected stream/length: %+v", ev)
		}
	}
	if seen != attempts {
		t.Fatalf("observed %d PING frames, want %d", seen, attempts)
	}
}

func TestH2EmptyDataFrames(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mock := newH2FrameMock(t, nil)
	const attempts = 6
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "h2-empty-data", URLs: []string{"http://" + mock.ln.Addr().String() + "/empty"},
		Scope: scope, H2Mode: "h2c-prior", Concurrency: 1, Duration: 3 * time.Second,
		MaxRequests: attempts, RateLimit: 100000, Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	events := mock.waitFor(t, h2MockWaitTimeout, func(evs []h2MockEvent) bool {
		return countH2Events(evs, http2.FrameData, false) >= attempts
	})
	if stats.Attempts != attempts || stats.Sent != attempts || stats.Errors != 0 || stats.StreamsOpened != 1 {
		t.Fatalf("stats=%+v", stats)
	}
	if stats.Bytes != attempts*9 || stats.FramesSent["DATA"] != attempts || stats.FramesSent["HEADERS"] != 1 {
		t.Fatalf("bytes=%d frames=%v", stats.Bytes, stats.FramesSent)
	}
	var dataCount int
	var sawHeaders bool
	for _, ev := range events {
		switch ev.Type {
		case http2.FrameHeaders:
			sawHeaders = true
			if ev.StreamID != 1 || !ev.Flags.Has(http2.FlagHeadersEndHeaders) || ev.Flags.Has(http2.FlagHeadersEndStream) {
				t.Fatalf("HEADERS=%+v, want stream 1 END_HEADERS without END_STREAM", ev)
			}
		case http2.FrameData:
			dataCount++
			if ev.StreamID != 1 || ev.Length != 0 || ev.Flags.Has(http2.FlagDataEndStream) {
				t.Fatalf("DATA=%+v, want stream 1 length 0 without END_STREAM", ev)
			}
		}
	}
	if !sawHeaders || dataCount != attempts {
		t.Fatalf("sawHeaders=%v dataCount=%d, want true/%d", sawHeaders, dataCount, attempts)
	}
}

func TestH2FramePingOverTLSALPN(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cert, pemBytes := newH2TestTLSMaterial(t)
	mock := newH2FrameMock(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
		MinVersion:   tls.VersionTLS12,
	})
	ca := writeTempPEM(t, pemBytes)
	const attempts = 4
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "h2-ping", URLs: []string{"https://" + mock.ln.Addr().String() + "/tls"}, Scope: scope,
		H2Mode: "tls-alpn", TLSCAFile: ca, Concurrency: 1, Duration: 3 * time.Second,
		MaxRequests: attempts, RateLimit: 100000, Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	mock.waitFor(t, h2MockWaitTimeout, func(evs []h2MockEvent) bool {
		return countH2Events(evs, http2.FramePing, false) >= attempts
	})
	if stats.Attempts != attempts || stats.Sent != attempts || stats.Errors != 0 ||
		stats.ConnectionsOpened != 1 || stats.FramesSent["PING"] != attempts {
		t.Fatalf("TLS h2 stats=%+v", stats)
	}
}

func TestH2FrameTLSRejectsNonH2ALPN(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cert, pemBytes := newH2TestTLSMaterial(t)
	mock := newH2FrameMock(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	})
	ca := writeTempPEM(t, pemBytes)
	start := time.Now()
	stats, err := RunVector(context.Background(), VectorConfig{
		Vector: "h2-ping", URLs: []string{"https://" + mock.ln.Addr().String() + "/tls"}, Scope: scope,
		H2Mode: "tls-alpn", TLSCAFile: ca, Concurrency: 1, Duration: 300 * time.Millisecond,
		MaxRequests: 1, RateLimit: 100000, Timeout: 300 * time.Millisecond,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("non-h2 ALPN run took %v", elapsed)
	}
	if stats.Sent != 0 || stats.Attempts != 0 || stats.Errors == 0 || len(mock.snapshot()) != 0 {
		t.Fatalf("non-h2 ALPN stats=%+v events=%d", stats, len(mock.snapshot()))
	}
}

func TestH2FrameContextCancellation(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mock := newH2FrameMock(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	start := time.Now()
	stats, err := RunVector(ctx, VectorConfig{
		Vector: "h2-ping", URLs: []string{"http://" + mock.ln.Addr().String() + "/cancel"}, Scope: scope,
		H2Mode: "h2c-prior", Concurrency: 2, Duration: 5 * time.Second,
		MaxRequests: 1_000_000, RateLimit: 100000, Timeout: time.Second,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("cancelled h2-ping took %v", elapsed)
	}
	if stats.Attempts < 1 || stats.Attempts >= 1_000_000 || stats.Errors != 0 {
		t.Fatalf("cancelled h2-ping stats=%+v", stats)
	}
}

func TestH2FrameInvalidOptionsBeforeDial(t *testing.T) {
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mock := newH2FrameMock(t, nil)
	httpURL := "http://" + mock.ln.Addr().String() + "/"
	httpsURL := "https://" + mock.ln.Addr().String() + "/"
	base := VectorConfig{
		Vector: "h2-ping", URLs: []string{httpURL}, Scope: scope, H2Mode: "h2c-prior",
		Concurrency: 1, Duration: 200 * time.Millisecond, MaxRequests: 1, RateLimit: 100000,
	}
	cases := []struct {
		name  string
		edit  func(*VectorConfig)
		scope bool
	}{
		{name: "bad h2 mode", edit: func(c *VectorConfig) { c.H2Mode = "prior" }},
		{name: "empty urls", edit: func(c *VectorConfig) { c.URLs = nil }},
		{name: "hostname rejected", edit: func(c *VectorConfig) { c.URLs = []string{"http://localhost:80/"} }, scope: true},
		{name: "out of scope", edit: func(c *VectorConfig) { c.URLs = []string{"http://192.0.2.1:80/"} }, scope: true},
		{name: "scheme mismatch", edit: func(c *VectorConfig) { c.URLs = []string{httpsURL} }},
		{name: "h2c with tls ca", edit: func(c *VectorConfig) { c.TLSCAFile = "unused.pem" }},
		{name: "tls alpn not h2", edit: func(c *VectorConfig) {
			c.H2Mode = "tls-alpn"
			c.URLs = []string{httpsURL}
			c.TLSALPN = []string{"http/1.1"}
		}},
		{name: "too many continuation frames", edit: func(c *VectorConfig) {
			c.Vector = "h2-continuation"
			c.H2ContinuationFrames = 129
		}},
		{name: "continuation frame bytes too large", edit: func(c *VectorConfig) {
			c.Vector = "h2-continuation"
			c.H2FrameBytes = h2MaxFrameBytes + 1
		}},
		{name: "continuation header budget exceeded", edit: func(c *VectorConfig) {
			c.Vector = "h2-continuation"
			c.H2ContinuationFrames = 128
			c.H2FrameBytes = 1024
		}},
		{name: "continuation knobs on ping", edit: func(c *VectorConfig) { c.H2FrameBytes = 16 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.edit(&cfg)
			_, err := RunVector(context.Background(), cfg)
			if err == nil {
				t.Fatal("RunVector accepted invalid h2 frame config")
			}
			if tc.scope && !errors.Is(err, ErrOutOfScope) {
				t.Fatalf("error=%v, want ErrOutOfScope", err)
			}
		})
	}
	if mock.accepted.Load() != 0 {
		t.Fatalf("invalid h2 frame configs opened %d connections", mock.accepted.Load())
	}
}
