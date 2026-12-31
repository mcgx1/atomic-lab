package gateway

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"atomic-lab/internal/hub"
	"atomic-lab/internal/protocol"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// recordingConn is a net.Conn that records writes and can close an associated
// session once the expected number of frame bytes has been written.
type recordingConn struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	writes   int
	target   int64
	onTarget func()
}

func (c *recordingConn) Read([]byte) (int, error) { return 0, io.EOF }

func (c *recordingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.buf.Write(p)
	c.writes++
	reached := c.target > 0 && int64(c.buf.Len()) >= c.target
	cb := c.onTarget
	c.mu.Unlock()
	if reached && cb != nil {
		cb()
	}
	return len(p), nil
}

func (c *recordingConn) Close() error { return nil }

func (c *recordingConn) LocalAddr() net.Addr              { return testAddr("local") }
func (c *recordingConn) RemoteAddr() net.Addr             { return testAddr("remote") }
func (c *recordingConn) SetDeadline(time.Time) error      { return nil }
func (c *recordingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *recordingConn) SetWriteDeadline(time.Time) error { return nil }

func (c *recordingConn) written() ([]byte, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf.Bytes()...), c.writes
}

type testAddr string

func (a testAddr) Network() string { return "test" }
func (a testAddr) String() string  { return string(a) }

func makeBurstFrames(n int) []*protocol.Frame {
	frames := make([]*protocol.Frame, n)
	for i := range frames {
		frames[i] = protocol.NewFrame(protocol.TypeHeartbeatAck, uint64(i+1), protocol.FlagResponse, []byte("benchmark-write-pump-payload"))
	}
	return frames
}

func burstBytes(frames []*protocol.Frame) int64 {
	var total int64
	for _, f := range frames {
		total += int64(protocol.HeaderSize + len(f.Payload))
	}
	return total
}

// setupBurst queues frames before starting writePump so the pump observes a
// backlog, like a burst of broadcasts or leased task assignments.
func setupBurst(frames []*protocol.Frame, total int64) (*Server, *hub.Session, *recordingConn) {
	h := hub.New(testLogger(), len(frames), 1)
	conn := &recordingConn{target: total}
	sess := h.NewSession("s", "a", conn)
	conn.onTarget = func() { sess.Close("test done") }
	for _, f := range frames {
		sess.Send <- f
	}
	return NewServer(nil, h, testLogger(), nil), sess, conn
}

func BenchmarkWritePumpBurst(b *testing.B) {
	frames := makeBurstFrames(32)
	total := burstBytes(frames)
	b.ReportAllocs()
	totalWrites := 0
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		srv, sess, conn := setupBurst(frames, total)
		b.StartTimer()
		srv.writePump(context.Background(), sess)
		b.StopTimer()
		_, writes := conn.written()
		totalWrites += writes
	}
	if b.N > 0 {
		b.ReportMetric(float64(totalWrites)/float64(b.N), "conn-writes/op")
	}
}

func TestWritePumpDeliversBurstInOrder(t *testing.T) {
	frames := makeBurstFrames(32)
	srv, sess, conn := setupBurst(frames, burstBytes(frames))
	srv.writePump(context.Background(), sess)

	raw, writes := conn.written()
	rd := bytes.NewReader(raw)
	for i, want := range frames {
		got, err := protocol.ReadFrame(rd, protocol.DefaultMaxPayload)
		if err != nil {
			t.Fatalf("frame %d: read: %v", i, err)
		}
		if got.Type != want.Type || got.Seq != want.Seq || !bytes.Equal(got.Payload, want.Payload) {
			t.Fatalf("frame %d: got %+v want %+v", i, got, want)
		}
	}
	if rd.Len() != 0 {
		t.Fatalf("unexpected trailing bytes: %d", rd.Len())
	}
	if writes >= len(frames) {
		t.Fatalf("burst used %d connection writes for %d frames; want batching", writes, len(frames))
	}
}

func TestWritePumpFlushesBufferedFramesBeforeEncodeError(t *testing.T) {
	h := hub.New(testLogger(), 2, 1)
	conn := &recordingConn{}
	sess := h.NewSession("s", "a", conn)
	valid := protocol.NewFrame(protocol.TypeHeartbeatAck, 7, protocol.FlagResponse, []byte("valid"))
	sess.Send <- valid
	sess.Send <- nil
	srv := NewServer(nil, h, testLogger(), nil)

	done := make(chan struct{})
	go func() {
		srv.writePump(context.Background(), sess)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("writePump did not stop after encode error")
	}

	raw, _ := conn.written()
	rd := bytes.NewReader(raw)
	got, err := protocol.ReadFrame(rd, protocol.DefaultMaxPayload)
	if err != nil {
		t.Fatalf("valid frame was not flushed before encode error: %v", err)
	}
	if got.Seq != valid.Seq || !bytes.Equal(got.Payload, valid.Payload) {
		t.Fatalf("flushed frame = %+v, want %+v", got, valid)
	}
	if rd.Len() != 0 {
		t.Fatalf("unexpected trailing bytes: %d", rd.Len())
	}
	if reason := sess.CloseReason(); !strings.Contains(reason, "nil frame") {
		t.Fatalf("close reason = %q, want encode error", reason)
	}
}
