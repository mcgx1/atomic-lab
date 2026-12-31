package toxnet

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"atomic-lab/internal/store"
)

func TestRunProcessesTransportEventsAndToleratesExtras(t *testing.T) {
	st := newFakeStore(onlineAgent("linux-1", "linux", "ping"))
	clk := newTestClock()
	cfg := Config{Store: st, Admins: []string{testAdmin}, Now: clk.Now, Logger: discardLogger(), Workers: 2}
	lines := []string{
		`{"type":"ready","version":"0.1","extra":true}`,
		`{"type":"status","connected":true,"extra":{"x":1}}`,
		`{"type":"friend_request","from":"` + testStranger + `","message":"hi","extra":1}`,
		`{"type":"error","error":"transient transport error","extra":2}`,
		`{"type":"unknown_event","payload":{"secret":"ignored"},"extra":3}`,
		`not-json`,
		`{"type":"message","from":"` + testAdmin + `","message":"stats","extra":"ignored","another":123}`,
		`{"type":"message","from":"` + testStranger + `","message":"stats","extra":true}`,
		`{"type":"message","from":"bad-key","message":"stats"}`,
		`{"type":"message","from":"` + testAdmin + `","message":""}`,
		`{"type":"status"}`,
		`{"type":"unknown_event"}`,
	}
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := Run(ctx, cfg, strings.NewReader(strings.Join(lines, "\n")+"\n"), &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	sends := decodeSendLines(t, out.Bytes())
	if len(sends) != 3 {
		t.Fatalf("sends=%d, want 3: %+v", len(sends), sends)
	}
	var seenStats, seenDenied, seenEmpty bool
	for _, s := range sends {
		if s.To == testStranger {
			if !strings.Contains(s.Message, "not an authorized admin") {
				t.Errorf("stranger send=%q", s.Message)
			}
			seenDenied = true
			continue
		}
		if s.To != testAdmin {
			t.Errorf("unexpected recipient %q", s.To)
			continue
		}
		if strings.Contains(s.Message, "online: 1") {
			seenStats = true
		}
		if strings.Contains(s.Message, "empty command") {
			seenEmpty = true
		}
	}
	if !seenStats || !seenDenied || !seenEmpty {
		t.Fatalf("missing expected replies: stats=%v denied=%v empty=%v sends=%+v", seenStats, seenDenied, seenEmpty, sends)
	}
}

func TestRelayChunkingAndTotalReplyBound(t *testing.T) {
	agents := make([]store.Agent, 0, 80)
	for i := 0; i < 80; i++ {
		agents = append(agents, onlineAgent(fmt.Sprintf("linux-%02d", i), "linux", "ping"))
	}
	st := newFakeStore(agents...)
	clk := newTestClock()
	msgLine := `{"type":"message","from":"` + testAdmin + `","message":"list"}` + "\n"

	cfg := Config{Store: st, Admins: []string{testAdmin}, Now: clk.Now, Logger: discardLogger(), Workers: 1}
	var out bytes.Buffer
	if err := Run(context.Background(), cfg, strings.NewReader(msgLine), &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	sends := decodeSendLines(t, out.Bytes())
	if len(sends) < 2 {
		t.Fatalf("expected a multi-chunk list reply, got %d send(s)", len(sends))
	}
	for i, s := range sends {
		if len(s.Message) > MaxChunkBytes {
			t.Errorf("chunk %d len=%d exceeds %d", i, len(s.Message), MaxChunkBytes)
		}
		if len(s.Message) == 0 {
			t.Errorf("chunk %d is empty", i)
		}
		if !utf8.ValidString(s.Message) {
			t.Errorf("chunk %d is not valid UTF-8", i)
		}
		if s.To != testAdmin {
			t.Errorf("chunk %d to=%q, want admin", i, s.To)
		}
	}
	full := joinSendMessages(sends)
	if len(full) > DefaultMaxReplyBytes {
		t.Errorf("full reply len=%d exceeds default budget", len(full))
	}
	if !strings.Contains(full, "agents: 80 shown / 80 known") || !strings.Contains(full, "linux-79 | linux/amd64 | ver=test-1 | online") {
		t.Errorf("chunked reply lost content: %q", full)
	}

	cfg.MaxReplyBytes = 1300
	var bounded bytes.Buffer
	if err := Run(context.Background(), cfg, strings.NewReader(msgLine), &bounded); err != nil {
		t.Fatalf("Run bounded: %v", err)
	}
	boundedSends := decodeSendLines(t, bounded.Bytes())
	if len(boundedSends) < 2 {
		t.Fatalf("expected multiple small chunks, got %d", len(boundedSends))
	}
	total := 0
	for i, s := range boundedSends {
		total += len(s.Message)
		if len(s.Message) > MaxChunkBytes {
			t.Errorf("bounded chunk %d len=%d > %d", i, len(s.Message), MaxChunkBytes)
		}
		if !utf8.ValidString(s.Message) {
			t.Errorf("bounded chunk %d invalid UTF-8", i)
		}
	}
	full = joinSendMessages(boundedSends)
	if total > 1300 || len(full) > 1300 {
		t.Fatalf("bounded reply total=%d len=%d exceeds 1300", total, len(full))
	}
	if !strings.Contains(full, truncationMarker) {
		t.Fatalf("bounded reply lacks truncation marker: %q", full)
	}
}

func TestRelayDropsOverlongLineAndContinues(t *testing.T) {
	st := newFakeStore(onlineAgent("linux-1", "linux", "ping"))
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	cfg := Config{
		Store: st, Admins: []string{testAdmin}, Logger: logger, Workers: 2, Now: newTestClock().Now,
		MaxLineBytes: 512,
	}
	longMsg := `{"type":"message","from":"` + testAdmin + `","message":"exec linux-1 ping ` + strings.Repeat("a", 700) + `"}`
	statsLine := `{"type":"message","from":"` + testAdmin + `","message":"stats"}`
	if len(longMsg) <= 512 {
		t.Fatalf("test setup: overlong line is only %d bytes", len(longMsg))
	}
	if len(statsLine) > 512 {
		t.Fatalf("test setup: stats line is %d bytes > line limit", len(statsLine))
	}
	var out bytes.Buffer
	if err := Run(context.Background(), cfg, strings.NewReader(longMsg+"\n"+statsLine+"\n"), &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if n := len(st.snapshotTasks()); n != 0 {
		t.Fatalf("overlong exec line created %d tasks", n)
	}
	sends := decodeSendLines(t, out.Bytes())
	if len(sends) != 1 || !strings.Contains(sends[0].Message, "online: 1") {
		t.Fatalf("short line after overlong line was not processed: %+v", sends)
	}
	if !strings.Contains(logs.String(), "line limit") {
		t.Fatalf("dropping an overlong line was not logged: %s", logs.String())
	}
}

func TestRelayConcurrentWorkers(t *testing.T) {
	st := newFakeStore(onlineAgent("linux-1", "linux", "ping"))
	// Burst is raised above the 32-command workload because the fake clock does
	// not advance between messages and all messages come from one admin.
	cfg := Config{Store: st, Admins: []string{testAdmin}, Now: newTestClock().Now, Logger: discardLogger(), Workers: 4, RateBurst: 64}
	var input strings.Builder
	const n = 32
	for i := 0; i < n; i++ {
		fmt.Fprintf(&input, "{\"type\":\"message\",\"from\":\"%s\",\"message\":\"exec linux-1 ping {\\\"n\\\":%d}\"}\n", testAdmin, i)
	}
	var out bytes.Buffer
	if err := Run(context.Background(), cfg, strings.NewReader(input.String()), &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	sends := decodeSendLines(t, out.Bytes())
	if len(sends) != n {
		t.Fatalf("sends=%d, want %d", len(sends), n)
	}
	for i, s := range sends {
		if s.To != testAdmin || !strings.Contains(s.Message, "queued task tox-") {
			t.Errorf("send %d unexpected: %+v", i, s)
		}
	}
	tasks := st.snapshotTasks()
	if len(tasks) != n {
		t.Fatalf("tasks=%d, want %d", len(tasks), n)
	}
	seenPayloads := make(map[string]bool, n)
	for _, task := range tasks {
		seenPayloads[string(task.Payload)] = true
	}
	for i := 0; i < n; i++ {
		want := fmt.Sprintf(`{"n":%d}`, i)
		if !seenPayloads[want] {
			t.Errorf("payload %s was not stored", want)
		}
	}
}

type overlapDetectingWriter struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	active  int32
	overlap atomic.Bool
}

func (w *overlapDetectingWriter) Write(p []byte) (int, error) {
	if atomic.AddInt32(&w.active, 1) > 1 {
		w.overlap.Store(true)
	}
	defer atomic.AddInt32(&w.active, -1)
	time.Sleep(time.Millisecond)
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func TestSendWriterSerializesRepliesAndChunks(t *testing.T) {
	ow := &overlapDetectingWriter{}
	sw := &sendWriter{w: ow}
	const goroutines = 8
	const calls = 5
	errCh := make(chan error, goroutines*calls)
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < calls; i++ {
				// A unique recipient per reply lets us prove the two chunks of
				// that reply are adjacent even when different calls interleave
				// at whole-reply granularity.
				to := fmt.Sprintf("agent-%d-%d", g, i)
				chunks := []string{fmt.Sprintf("g%d-a", g), fmt.Sprintf("g%d-b", g)}
				if err := sw.SendChunks(to, chunks); err != nil {
					errCh <- err
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("SendChunks: %v", err)
	}
	if ow.overlap.Load() {
		t.Fatal("concurrent Write calls overlapped; reply mutex is ineffective")
	}
	sends := decodeSendLines(t, ow.buf.Bytes())
	if len(sends) != goroutines*calls*2 {
		t.Fatalf("send lines=%d, want %d", len(sends), goroutines*calls*2)
	}
	// Chunks of one reply, and of each goroutine's successive replies, must be
	// contiguous: once another recipient appears, a sender must never reappear.
	closed := make(map[string]bool)
	last := ""
	for i, s := range sends {
		if s.To != last {
			if closed[s.To] {
				t.Fatalf("send line %d interleaved recipient %q", i, s.To)
			}
			if last != "" {
				closed[last] = true
			}
			last = s.To
		}
		if i%2 == 0 && !strings.HasSuffix(s.Message, "-a") {
			t.Errorf("send line %d expected first chunk, got %q", i, s.Message)
		}
		if i%2 == 1 && !strings.HasSuffix(s.Message, "-b") {
			t.Errorf("send line %d expected second chunk, got %q", i, s.Message)
		}
	}
}

type blockingCloserWriter struct {
	started   chan struct{}
	closed    chan struct{}
	startOnce sync.Once
	closeOnce sync.Once
}

func newBlockingCloserWriter() *blockingCloserWriter {
	return &blockingCloserWriter{started: make(chan struct{}), closed: make(chan struct{})}
}

func (w *blockingCloserWriter) Write(p []byte) (int, error) {
	w.startOnce.Do(func() { close(w.started) })
	<-w.closed
	return 0, errors.New("writer closed")
}

func (w *blockingCloserWriter) Close() error {
	w.closeOnce.Do(func() { close(w.closed) })
	return nil
}

func TestRelayShutdownUnblocksBlockedOutput(t *testing.T) {
	st := newFakeStore(onlineAgent("linux-1", "linux", "ping"))
	cfg := Config{Store: st, Admins: []string{testAdmin}, Now: newTestClock().Now, Logger: discardLogger(), Workers: 1}
	inR, inW := io.Pipe()
	defer inW.Close()
	blocked := newBlockingCloserWriter()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, cfg, inR, blocked)
	}()
	go func() {
		_, _ = io.WriteString(inW, `{"type":"message","from":"`+testAdmin+`","message":"stats"}`+"\n")
	}()
	select {
	case <-blocked.started:
	case <-time.After(3 * time.Second):
		t.Fatal("worker never attempted to write the reply")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error on cancellation while write was blocked: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return after cancellation; worker is stuck writing")
	}
	select {
	case <-blocked.closed:
	default:
		t.Fatal("blocked output was not closed during shutdown")
	}
}

type notifyBuffer struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	notify chan struct{}
}

func newNotifyBuffer() *notifyBuffer {
	return &notifyBuffer{notify: make(chan struct{}, 1)}
}

func (b *notifyBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	n, err := b.buf.Write(p)
	b.mu.Unlock()
	select {
	case b.notify <- struct{}{}:
	default:
	}
	return n, err
}

func (b *notifyBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestRelayShutdownUnblocksBlockedInput(t *testing.T) {
	st := newFakeStore(onlineAgent("linux-1", "linux", "ping"))
	cfg := Config{Store: st, Admins: []string{testAdmin}, Now: newTestClock().Now, Logger: discardLogger(), Workers: 2}
	inR, inW := io.Pipe()
	out := newNotifyBuffer()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, cfg, inR, out)
	}()
	go func() {
		_, _ = io.WriteString(inW, `{"type":"message","from":"`+testAdmin+`","message":"stats"}`+"\n")
	}()
	select {
	case <-out.notify:
	case <-time.After(3 * time.Second):
		t.Fatal("no reply was written before cancellation")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error on cancellation while input was open: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return after cancellation; reader is stuck on input")
	}
	_ = inW.Close()
	if !strings.Contains(out.String(), "online: 1") {
		t.Fatalf("reply before shutdown missing: %q", out.String())
	}
}

func TestReadBoundedLine(t *testing.T) {
	input := "abc\n12345678\n" + strings.Repeat("9", 40) + "\nxyz\n"
	br := bufio.NewReaderSize(strings.NewReader(input), 16)
	line, tooLong, err := readBoundedLine(br, 8)
	if err != nil || tooLong || string(line) != "abc" {
		t.Fatalf("first read: line=%q tooLong=%v err=%v", line, tooLong, err)
	}
	line, tooLong, err = readBoundedLine(br, 8)
	if err != nil || tooLong || string(line) != "12345678" {
		t.Fatalf("exact-limit read: line=%q tooLong=%v err=%v", line, tooLong, err)
	}
	line, tooLong, err = readBoundedLine(br, 8)
	if err != nil || !tooLong || line != nil {
		t.Fatalf("overlong read: line=%q tooLong=%v err=%v", line, tooLong, err)
	}
	line, tooLong, err = readBoundedLine(br, 8)
	if err != nil || tooLong || string(line) != "xyz" {
		t.Fatalf("read after overlong: line=%q tooLong=%v err=%v", line, tooLong, err)
	}
	if _, _, err := readBoundedLine(br, 8); !errors.Is(err, io.EOF) {
		t.Fatalf("final read err=%v, want EOF", err)
	}
}

func TestRelayInvalidJSONDoesNotWriteToStdout(t *testing.T) {
	st := newFakeStore()
	cfg := Config{Store: st, Admins: []string{testAdmin}, Logger: discardLogger(), Workers: 2}
	var out bytes.Buffer
	if err := Run(context.Background(), cfg, strings.NewReader("not json\n[]\n{\"type\":\"message\"}\n"), &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("unexpected stdout bytes for invalid events: %q", out.String())
	}
}

func TestSendChunksProducesOneLinePerChunk(t *testing.T) {
	var out bytes.Buffer
	sw := &sendWriter{w: &out}
	if err := sw.SendChunks(testAdmin, []string{"one", "two", "three"}); err != nil {
		t.Fatalf("SendChunks: %v", err)
	}
	rawLines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(rawLines) != 3 {
		t.Fatalf("raw lines=%d, want 3: %q", len(rawLines), out.String())
	}
	for i, raw := range rawLines {
		var m map[string]any
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatalf("line %d invalid JSON: %v", i, err)
		}
		if m["type"] != "send" || m["to"] != testAdmin {
			t.Errorf("line %d unexpected envelope: %v", i, m)
		}
	}
	sends := decodeSendLines(t, out.Bytes())
	if len(sends) != 3 || sends[0].Message != "one" || sends[1].Message != "two" || sends[2].Message != "three" {
		t.Fatalf("unexpected decoded chunks: %+v", sends)
	}
}
