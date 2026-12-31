package hub

import (
	"fmt"
	"sync"
	"testing"

	"atomic-lab/internal/protocol"
)

func newBenchHub(b *testing.B, sessions, queueSize int) (*Hub, []*Session) {
	b.Helper()
	h := New(testLogger(), queueSize, sessions+1)
	out := make([]*Session, 0, sessions)
	for i := 0; i < sessions; i++ {
		s := h.NewSession(fmt.Sprintf("s-%d", i), fmt.Sprintf("agent-%d", i), nil)
		if err := h.Register(s); err != nil {
			b.Fatal(err)
		}
		out = append(out, s)
	}
	return h, out
}

// BenchmarkBroadcast measures a fan-out where every session has a consumer, so
// the reported allocation count reflects Broadcast itself rather than queue
// backpressure. Queue depth is large enough to absorb short consumer lag.
func BenchmarkBroadcast(b *testing.B) {
	for _, sessions := range []int{8, 64, 512} {
		b.Run(fmt.Sprintf("sessions-%d", sessions), func(b *testing.B) {
			h, list := newBenchHub(b, sessions, 512)
			stop := make(chan struct{})
			var wg sync.WaitGroup
			for _, s := range list {
				wg.Add(1)
				go func(ch <-chan *protocol.Frame) {
					defer wg.Done()
					for {
						select {
						case <-ch:
						case <-stop:
							return
						}
					}
				}(s.Send)
			}
			f := protocol.NewFrame(protocol.TypeHeartbeatAck, 1, 0, []byte("benchmark-broadcast"))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				h.Broadcast(f)
			}
			b.StopTimer()
			close(stop)
			wg.Wait()
		})
	}
}

func BenchmarkSnapshot(b *testing.B) {
	for _, sessions := range []int{8, 64, 512} {
		b.Run(fmt.Sprintf("sessions-%d", sessions), func(b *testing.B) {
			h, _ := newBenchHub(b, sessions, 512)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if got := len(h.Snapshot()); got != sessions {
					b.Fatalf("Snapshot len = %d, want %d", got, sessions)
				}
			}
		})
	}
}
