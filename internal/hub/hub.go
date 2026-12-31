// Package hub implements the in-memory agent session registry.
package hub

import (
	"errors"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"atomic-lab/internal/protocol"
)

var (
	ErrAgentOffline   = errors.New("hub: agent offline")
	ErrQueueFull      = errors.New("hub: send queue full")
	ErrTooManyAgents  = errors.New("hub: max agents reached")
	ErrSessionRemoved = errors.New("hub: session removed")
)

// Session is one authenticated (or authenticating) connection.
type Session struct {
	ID         string
	AgentID    string
	Conn       net.Conn
	Send       chan *protocol.Frame
	Done       chan struct{}
	lastSeen   atomic.Int64
	once       sync.Once
	hub        *Hub
	reason     atomic.Value
	sendMu     sync.RWMutex
	sendClosed bool
}

func newSession(h *Hub, id, agentID string, conn net.Conn) *Session {
	s := &Session{
		ID:      id,
		AgentID: agentID,
		Conn:    conn,
		Send:    make(chan *protocol.Frame, h.queueSize),
		Done:    make(chan struct{}),
		hub:     h,
	}
	s.Touch(time.Now())
	return s
}

// Touch updates the last-seen timestamp.
func (s *Session) Touch(now time.Time) { s.lastSeen.Store(now.UnixNano()) }

// LastSeen returns the last activity timestamp.
func (s *Session) LastSeen() time.Time { return time.Unix(0, s.lastSeen.Load()) }

// Close closes the session exactly once and wakes all pumps.
func (s *Session) Close(reason string) {
	s.once.Do(func() {
		s.sendMu.Lock()
		s.sendClosed = true
		s.reason.Store(reason)
		if s.Conn != nil {
			_ = s.Conn.Close()
		}
		close(s.Done)
		s.sendMu.Unlock()
	})
}

// enqueue sends f only if the session is still open. The read lock is held
// across the closed check and channel send, while Close takes the write lock
// before closing Done, eliminating the check-then-send TOCTOU window.
func (s *Session) enqueue(f *protocol.Frame) error {
	s.sendMu.RLock()
	defer s.sendMu.RUnlock()
	if s.sendClosed {
		return ErrSessionRemoved
	}
	select {
	case <-s.Done:
		return ErrSessionRemoved
	default:
	}
	select {
	case s.Send <- f:
		return nil
	default:
		return ErrQueueFull
	}
}

// TryEnqueue is the locked enqueue path for gateway/server callers.
func (s *Session) TryEnqueue(f *protocol.Frame) error { return s.enqueue(f) }

// CloseReason returns the reason passed to Close (empty if still open).
func (s *Session) CloseReason() string {
	if v := s.reason.Load(); v != nil {
		if str, ok := v.(string); ok {
			return str
		}
	}
	return ""
}

// Hub owns the agent session table.
type Hub struct {
	mu        sync.RWMutex
	byAgent   map[string]*Session
	bySession map[string]*Session
	queueSize int
	maxAgents int
	logger    *slog.Logger
}

// New creates a Hub.
func New(logger *slog.Logger, queueSize, maxAgents int) *Hub {
	if queueSize <= 0 {
		queueSize = 256
	}
	if maxAgents <= 0 {
		maxAgents = 1000
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Hub{
		byAgent:   make(map[string]*Session),
		bySession: make(map[string]*Session),
		queueSize: queueSize,
		maxAgents: maxAgents,
		logger:    logger,
	}
}

// NewSession allocates a session bound to this hub. Call Register to insert it.
func (h *Hub) NewSession(id, agentID string, conn net.Conn) *Session {
	return newSession(h, id, agentID, conn)
}

// Register inserts s. If an old session exists for the same AgentID it is
// closed and replaced atomically.
func (h *Hub) Register(s *Session) error {
	if s == nil || s.AgentID == "" {
		return errors.New("hub: invalid session")
	}
	if s.hub == nil {
		s.hub = h
	}
	if s.Send == nil {
		s.Send = make(chan *protocol.Frame, h.queueSize)
	}
	if s.Done == nil {
		s.Done = make(chan struct{})
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	old, exists := h.byAgent[s.AgentID]
	if exists {
		delete(h.bySession, old.ID)
		old.Close("replaced")
	}
	if !exists && len(h.byAgent) >= h.maxAgents {
		return ErrTooManyAgents
	}
	if oldByID, ok := h.bySession[s.ID]; ok && oldByID != old {
		return errors.New("hub: duplicate session id")
	}
	h.byAgent[s.AgentID] = s
	h.bySession[s.ID] = s
	return nil
}

// Remove removes s if it is still the active session for its agent.
func (h *Hub) Remove(s *Session) {
	if s == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if cur, ok := h.byAgent[s.AgentID]; ok && cur == s {
		delete(h.byAgent, s.AgentID)
	}
	if cur, ok := h.bySession[s.ID]; ok && cur == s {
		delete(h.bySession, s.ID)
	}
}

// Get returns the active session for agentID, or nil.
func (h *Hub) Get(agentID string) *Session {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.byAgent[agentID]
}

// GetBySession returns the active session for session ID, or nil.
func (h *Hub) GetBySession(id string) *Session {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.bySession[id]
}

// Snapshot returns a point-in-time copy of all active sessions.
func (h *Hub) Snapshot() []*Session {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]*Session, 0, len(h.bySession))
	for _, s := range h.bySession {
		out = append(out, s)
	}
	return out
}

// Count returns the number of active agents.
func (h *Hub) Count() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.byAgent)
}

// SendToAgent queues a frame without blocking the caller.
func (h *Hub) SendToAgent(agentID string, f *protocol.Frame) error {
	s := h.Get(agentID)
	if s == nil {
		return ErrAgentOffline
	}
	return s.enqueue(f)
}

// Broadcast queues f for every active session, returning queued and dropped.
// It iterates the session table under the hub read lock instead of copying a
// Snapshot first: enqueue is a non-blocking channel offer, so no allocation or
// callback happens while the lock is held.
func (h *Hub) Broadcast(f *protocol.Frame) (queued, dropped int) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, s := range h.bySession {
		if err := s.enqueue(f); err == nil {
			queued++
		} else {
			dropped++
		}
	}
	return queued, dropped
}

// Sweep removes and closes sessions idle for at least idle.
func (h *Hub) Sweep(now time.Time, idle time.Duration) []*Session {
	h.mu.Lock()
	var expired []*Session
	for _, s := range h.bySession {
		if now.Sub(s.LastSeen()) >= idle {
			expired = append(expired, s)
			delete(h.bySession, s.ID)
			if cur, ok := h.byAgent[s.AgentID]; ok && cur == s {
				delete(h.byAgent, s.AgentID)
			}
		}
	}
	h.mu.Unlock()
	for _, s := range expired {
		s.Close("idle timeout")
	}
	return expired
}
