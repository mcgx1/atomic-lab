package hub

import (
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"atomic-lab/internal/protocol"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestRegisterSendReplaceAndRemove(t *testing.T) {
	h := New(testLogger(), 1, 2)
	s1 := h.NewSession("s1", "agent-1", nil)
	if err := h.Register(s1); err != nil {
		t.Fatal(err)
	}
	if h.Count() != 1 {
		t.Fatalf("count=%d", h.Count())
	}
	f := protocol.NewFrame(protocol.TypeTaskAssign, 1, 0, []byte("x"))
	if err := h.SendToAgent("agent-1", f); err != nil {
		t.Fatal(err)
	}
	if got := <-s1.Send; got.Type != protocol.TypeTaskAssign {
		t.Fatalf("unexpected frame %+v", got)
	}
	if err := h.SendToAgent("agent-1", f); err != nil {
		t.Fatal(err)
	}
	if err := h.SendToAgent("agent-1", f); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("expected ErrQueueFull, got %v", err)
	}
	if err := h.SendToAgent("missing", f); !errors.Is(err, ErrAgentOffline) {
		t.Fatalf("expected ErrAgentOffline, got %v", err)
	}
	// Replacing the same agent closes the old session.
	s2 := h.NewSession("s2", "agent-1", nil)
	if err := h.Register(s2); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s1.Done:
	default:
		t.Fatal("old session should be closed on replace")
	}
	if s1.CloseReason() != "replaced" || h.Get("agent-1") != s2 {
		t.Fatalf("replace state wrong: %q %v", s1.CloseReason(), h.Get("agent-1"))
	}
	// Removing old session must not remove replacement.
	h.Remove(s1)
	if h.Get("agent-1") != s2 {
		t.Fatal("removing stale session removed replacement")
	}
	h.Remove(s2)
	if h.Count() != 0 {
		t.Fatalf("count=%d", h.Count())
	}
}

func TestMaxAgentsAndBroadcast(t *testing.T) {
	h := New(testLogger(), 1, 1)
	a := h.NewSession("a", "agent-a", nil)
	if err := h.Register(a); err != nil {
		t.Fatal(err)
	}
	b := h.NewSession("b", "agent-b", nil)
	if err := h.Register(b); !errors.Is(err, ErrTooManyAgents) {
		t.Fatalf("expected ErrTooManyAgents, got %v", err)
	}
	f := protocol.NewFrame(protocol.TypeHeartbeatAck, 2, 0, nil)
	queued, dropped := h.Broadcast(f)
	if queued != 1 || dropped != 0 {
		t.Fatalf("broadcast queued=%d dropped=%d", queued, dropped)
	}
	queued, dropped = h.Broadcast(f)
	if queued != 0 || dropped != 1 {
		t.Fatalf("full broadcast queued=%d dropped=%d", queued, dropped)
	}
}

func TestBroadcastCountsQueuedAndDroppedAcrossSessions(t *testing.T) {
	h := New(testLogger(), 1, 4)
	open := h.NewSession("open", "agent-open", nil)
	full := h.NewSession("full", "agent-full", nil)
	closed := h.NewSession("closed", "agent-closed", nil)
	for _, s := range []*Session{open, full, closed} {
		if err := h.Register(s); err != nil {
			t.Fatal(err)
		}
	}
	prefill := protocol.NewFrame(protocol.TypeHeartbeat, 1, 0, nil)
	if err := h.SendToAgent("agent-full", prefill); err != nil {
		t.Fatal(err)
	}
	closed.Close("test close")

	f := protocol.NewFrame(protocol.TypeHeartbeatAck, 2, 0, nil)
	queued, dropped := h.Broadcast(f)
	if queued != 1 || dropped != 2 {
		t.Fatalf("broadcast queued=%d dropped=%d, want 1/2", queued, dropped)
	}
	if got := <-open.Send; got != f {
		t.Fatalf("open session got %p, want %p", got, f)
	}
	if got := <-full.Send; got != prefill {
		t.Fatalf("full session got %p, want prefill %p", got, prefill)
	}
	if len(closed.Send) != 0 {
		t.Fatalf("closed session accepted %d frame(s)", len(closed.Send))
	}

	h.Remove(closed)
	queued, dropped = h.Broadcast(f)
	if queued != 2 || dropped != 0 {
		t.Fatalf("second broadcast queued=%d dropped=%d, want 2/0", queued, dropped)
	}
	if got := <-open.Send; got != f {
		t.Fatalf("open session got %p on second broadcast, want %p", got, f)
	}
	if got := <-full.Send; got != f {
		t.Fatalf("full session got %p on second broadcast, want %p", got, f)
	}
}

func TestSweepAndTouch(t *testing.T) {
	h := New(testLogger(), 4, 4)
	s := h.NewSession("s", "agent", nil)
	if err := h.Register(s); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(10000, 0)
	s.Touch(now.Add(-2 * time.Minute))
	removed := h.Sweep(now, time.Minute)
	if len(removed) != 1 || h.Count() != 0 {
		t.Fatalf("sweep removed=%d count=%d", len(removed), h.Count())
	}
	if s.CloseReason() != "idle timeout" {
		t.Fatalf("reason=%q", s.CloseReason())
	}
}

func TestConcurrentAccessRace(t *testing.T) {
	h := New(testLogger(), 8, 100)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				s := h.NewSession("s-"+string(rune('a'+i))+"-"+string(rune('a'+j%26)), "agent-"+string(rune('a'+i)), nil)
				_ = h.Register(s)
				_ = h.SendToAgent("agent-"+string(rune('a'+i)), protocol.NewFrame(protocol.TypeHeartbeat, uint64(j), 0, nil))
				_, _ = h.Broadcast(protocol.NewFrame(protocol.TypeHeartbeatAck, uint64(j), 0, nil))
				_ = h.Snapshot()
				_ = h.Count()
				h.Remove(s)
			}
		}(i)
	}
	wg.Wait()
}
