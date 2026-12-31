package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type pipeBot struct {
	bot  *Bot
	peer net.Conn
}

func newPipeBot(t *testing.T, source string, writeTimeout time.Duration) pipeBot {
	t.Helper()
	server, peer := net.Pipe()
	b, err := NewBot(server, 2, source, writeTimeout)
	if err != nil {
		t.Fatalf("NewBot: %v", err)
	}
	return pipeBot{bot: b, peer: peer}
}

// runDispatch starts a reader on every peer, dispatches atk, and reports which
// peers received a frame. Non-targeted peers hit their read deadline.
func runDispatch(t *testing.T, list *ClientList, atk *AttackSend, pairs []pipeBot, readTimeout time.Duration) []bool {
	t.Helper()
	type result struct {
		idx  int
		data []byte
		err  error
	}
	results := make(chan result, len(pairs))
	for i, p := range pairs {
		go func(i int, conn net.Conn) {
			_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
			buf := make([]byte, 256)
			n, err := conn.Read(buf)
			if err != nil {
				results <- result{idx: i, err: err}
				return
			}
			results <- result{idx: i, data: append([]byte(nil), buf[:n]...)}
		}(i, p.peer)
	}
	list.dispatch(atk)
	received := make([]bool, len(pairs))
	for i := 0; i < len(pairs); i++ {
		res := <-results
		if res.err == nil {
			if string(res.data) != string(atk.buf) {
				t.Errorf("bot %d received %q, want %q", res.idx, res.data, atk.buf)
			}
			received[res.idx] = true
		}
	}
	return received
}

func TestClientListAddDeleteDistributeAndCap(t *testing.T) {
	list := NewClientList(2)
	defer list.Close()

	a := newPipeBot(t, "x86_64", time.Second)
	b := newPipeBot(t, "arm", time.Second)
	c := newPipeBot(t, "mips", time.Second)
	defer func() { a.peer.Close(); b.peer.Close(); c.peer.Close() }()

	if !list.AddClient(a.bot) || !list.AddClient(b.bot) {
		t.Fatal("AddClient failed below the limit")
	}
	if list.AddClient(c.bot) {
		t.Fatal("AddClient succeeded above the configured limit")
	}
	if got := list.Count(); got != 2 {
		t.Errorf("Count = %d, want 2", got)
	}
	dist := list.Distribution()
	if dist["x86_64"] != 1 || dist["arm"] != 1 {
		t.Errorf("Distribution = %v", dist)
	}
	// Mutating the returned map must not affect the list.
	dist["x86_64"] = 99
	if list.Distribution()["x86_64"] != 1 {
		t.Error("Distribution returned an internal map")
	}

	list.DelClient(a.bot)
	if got := list.Count(); got != 1 {
		t.Errorf("Count after delete = %d, want 1", got)
	}
	// Deleting the same bot twice, or a bot that was never added, is a no-op.
	list.DelClient(a.bot)
	list.DelClient(c.bot)
	if got := list.Count(); got != 1 {
		t.Errorf("Count after duplicate delete = %d, want 1", got)
	}
	if !list.AddClient(c.bot) {
		t.Error("AddClient failed after a slot was freed")
	}
	list.DelClient(b.bot)
}

func TestClientListDispatchHonoursCountAndCategory(t *testing.T) {
	list := NewClientList(10)
	defer list.Close()

	pairs := []pipeBot{
		newPipeBot(t, "linux", time.Second),
		newPipeBot(t, "linux", time.Second),
		newPipeBot(t, "arm", time.Second),
	}
	defer func() {
		for _, p := range pairs {
			p.bot.Close()
			p.peer.Close()
		}
	}()
	for _, p := range pairs {
		if !list.AddClient(p.bot) {
			t.Fatal("AddClient failed")
		}
	}

	// count=2 must reach exactly two bots (the original loop sent count+1).
	got := runDispatch(t, list, &AttackSend{buf: []byte("FRAME-2"), count: 2}, pairs, 300*time.Millisecond)
	if n := countTrue(got); n != 2 {
		t.Errorf("count=2 reached %d bots, want 2 (%v)", n, got)
	}

	// Category filter with count=1 reaches only the arm bot.
	got = runDispatch(t, list, &AttackSend{buf: []byte("FRAME-ARM"), count: 1, botCata: "arm"}, pairs, 300*time.Millisecond)
	if countTrue(got) != 1 || !got[2] {
		t.Errorf("category arm reached %v, want only index 2", got)
	}

	// count=-1 broadcasts to every bot.
	got = runDispatch(t, list, &AttackSend{buf: []byte("FRAME-ALL"), count: -1}, pairs, 300*time.Millisecond)
	if countTrue(got) != 3 {
		t.Errorf("broadcast reached %v, want all 3", got)
	}
}

func countTrue(v []bool) int {
	n := 0
	for _, b := range v {
		if b {
			n++
		}
	}
	return n
}

func TestClientListQueueBufValidationAndClose(t *testing.T) {
	list := NewClientList(4)
	if err := list.QueueBuf(nil, 1, ""); err == nil {
		t.Error("QueueBuf(nil) succeeded")
	}
	if err := list.QueueBuf([]byte("x"), 0, ""); !errors.Is(err, errInvalidBotCount) {
		t.Errorf("QueueBuf count=0 error = %v, want errInvalidBotCount", err)
	}
	if err := list.QueueBuf([]byte("x"), -2, ""); !errors.Is(err, errInvalidBotCount) {
		t.Errorf("QueueBuf count=-2 error = %v, want errInvalidBotCount", err)
	}
	if err := list.QueueBuf([]byte("frame"), 1, ""); err != nil {
		t.Errorf("QueueBuf valid frame: %v", err)
	}
	list.Close()
	list.Close() // idempotent
	if err := list.QueueBuf([]byte("frame"), 1, ""); !errors.Is(err, errClientListClosed) {
		t.Errorf("QueueBuf after Close error = %v, want errClientListClosed", err)
	}
	if got := list.Count(); got != 0 {
		t.Errorf("Count after Close = %d, want 0", got)
	}
}

func TestClientListConcurrentAddDeleteCountQueue(t *testing.T) {
	list := NewClientList(64)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				server, peer := net.Pipe()
				bot, err := NewBot(server, 2, fmt.Sprintf("src-%d", i%3), time.Second)
				if err != nil {
					t.Errorf("NewBot: %v", err)
					server.Close()
					peer.Close()
					continue
				}
				drained := make(chan struct{})
				go func() {
					defer close(drained)
					_, _ = io.Copy(io.Discard, peer)
				}()
				if list.AddClient(bot) {
					_ = list.QueueBuf([]byte("frame"), 3, "")
					_ = list.Count()
					_ = list.Distribution()
					list.DelClient(bot)
				}
				bot.Close()
				peer.Close()
				<-drained
			}
		}(g)
	}
	wg.Wait()
	list.Close()
	if got := list.Count(); got != 0 {
		t.Errorf("Count after concurrent churn and Close = %d, want 0", got)
	}
}

func TestAttackGateLimitsAndExpiresSlots(t *testing.T) {
	gate := NewAttackGate(2)
	now := time.Unix(1000, 0)
	gate.now = func() time.Time { return now }

	releaseA, ok := gate.Acquire(10 * time.Second)
	if !ok {
		t.Fatal("first Acquire failed")
	}
	if _, ok := gate.Acquire(10 * time.Second); !ok {
		t.Fatal("second Acquire failed")
	}
	if _, ok := gate.Acquire(10 * time.Second); ok {
		t.Fatal("third Acquire succeeded above the limit")
	}
	if got := gate.Active(); got != 2 {
		t.Errorf("Active = %d, want 2", got)
	}
	releaseA()
	releaseA() // release is idempotent
	if got := gate.Active(); got != 1 {
		t.Errorf("Active after release = %d, want 1", got)
	}
	if _, ok := gate.Acquire(10 * time.Second); !ok {
		t.Fatal("Acquire after release failed")
	}
	now = now.Add(10 * time.Second)
	if got := gate.Active(); got != 0 {
		t.Errorf("Active after expiry = %d, want 0", got)
	}
	release, ok := gate.Acquire(5 * time.Second)
	if !ok {
		t.Fatal("Acquire after expiry failed")
	}
	release()
}
