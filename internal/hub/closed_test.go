package hub

import (
	"errors"
	"testing"

	"atomic-lab/internal/protocol"
)

func TestClosedSessionDoesNotAcceptQueuedFrames(t *testing.T) {
	h := New(testLogger(), 4, 4)
	s := h.NewSession("s-closed", "agent-closed", nil)
	if err := h.Register(s); err != nil {
		t.Fatal(err)
	}
	s.Close("test close")
	f := protocol.NewFrame(protocol.TypeHeartbeat, 1, 0, nil)
	if err := h.SendToAgent("agent-closed", f); !errors.Is(err, ErrSessionRemoved) {
		t.Fatalf("SendToAgent on closed session = %v, want ErrSessionRemoved", err)
	}
	if queued, dropped := h.Broadcast(f); queued != 0 || dropped != 1 {
		t.Fatalf("Broadcast on closed session queued=%d dropped=%d, want 0/1", queued, dropped)
	}
	if len(s.Send) != 0 {
		t.Fatalf("closed session accepted %d frame(s) into queue", len(s.Send))
	}
}
