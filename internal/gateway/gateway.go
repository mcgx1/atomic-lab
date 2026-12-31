// Package gateway implements the TLS agent ingress for Atomic-Lab.
package gateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"atomic-lab/internal/auth"
	"atomic-lab/internal/hub"
	"atomic-lab/internal/protocol"
	"atomic-lab/internal/store"
)

// Server handles agent TLS connections and the ATM2 registration handshake.
type Server struct {
	Store             *store.Store
	Hub               *hub.Hub
	Logger            *slog.Logger
	TLSConfig         *tls.Config
	MaxFrameBytes     int
	HandshakeTimeout  time.Duration
	IdleTimeout       time.Duration
	WriteTimeout      time.Duration
	HeartbeatInterval int
	MaxConns          int
	// TaskLeaseDuration is the lease TTL for per-agent task assignments
	// (default 60s). Tests can shorten it.
	TaskLeaseDuration time.Duration
}

// NewServer creates a gateway with safe defaults.
func NewServer(st *store.Store, h *hub.Hub, logger *slog.Logger, tlsConfig *tls.Config) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		Store: st, Hub: h, Logger: logger, TLSConfig: tlsConfig,
		MaxFrameBytes: protocol.DefaultMaxPayload, HandshakeTimeout: 10 * time.Second,
		IdleTimeout: 90 * time.Second, WriteTimeout: 10 * time.Second, HeartbeatInterval: 30,
	}
}

// ListenAndServe listens on addr and serves until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("gateway: listen %s: %w", addr, err)
	}
	return s.Serve(ctx, ln)
}

// Serve accepts connections from ln, wrapping each with TLS.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if s.TLSConfig == nil {
		return errors.New("gateway: TLSConfig is required")
	}
	if s.Store == nil || s.Hub == nil {
		return errors.New("gateway: store and hub are required")
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	maxConns := s.MaxConns
	if maxConns <= 0 {
		maxConns = 2048
	}
	sem := make(chan struct{}, maxConns)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return fmt.Errorf("gateway: accept: %w", err)
		}
		select {
		case sem <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-sem }()
				s.handleConn(ctx, c)
			}(conn)
		default:
			// Bound concurrent handshakes/connections so slow or unauthenticated
			// clients cannot create unbounded goroutines/sockets.
			s.Logger.Warn("gateway: connection limit reached, rejecting", "limit", maxConns)
			_ = conn.Close()
		}
	}
}

func (s *Server) maxFrame() int {
	if s.MaxFrameBytes <= 0 {
		return protocol.DefaultMaxPayload
	}
	return s.MaxFrameBytes
}

func (s *Server) sendAuthErr(conn net.Conn, seq uint64, code, msg string) {
	f, err := protocol.NewJSONFrame(protocol.TypeAuthErr, seq, protocol.FlagResponse, protocol.AuthErr{Code: code, Message: msg})
	if err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(s.WriteTimeout))
	_ = protocol.WriteFrame(conn, f)
}

func containsVersion(versions []uint8, want uint8) bool {
	for _, v := range versions {
		if v == want {
			return true
		}
	}
	return false
}

func validHex(s string, bytesLen int) bool {
	if len(s) != bytesLen*2 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (s *Server) handleConn(ctx context.Context, raw net.Conn) {
	logger := s.Logger.With("remote", raw.RemoteAddr().String())
	defer raw.Close()
	tlsConn := tls.Server(raw, s.TLSConfig)
	hsCtx, cancel := context.WithTimeout(ctx, s.HandshakeTimeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		logger.Warn("gateway: tls handshake failed", "err", err)
		return
	}
	defer tlsConn.Close()
	_ = tlsConn.SetDeadline(time.Now().Add(s.HandshakeTimeout))

	// 1. HELLO
	helloFrame, err := protocol.ReadFrame(tlsConn, s.maxFrame())
	if err != nil {
		logger.Debug("gateway: read hello failed", "err", err)
		return
	}
	if helloFrame.Type != protocol.TypeHello {
		s.sendAuthErr(tlsConn, helloFrame.Seq, "ERR_EXPECTED_HELLO", "")
		return
	}
	var hello protocol.Hello
	if err := protocol.UnmarshalPayload(helloFrame.Payload, &hello); err != nil {
		s.sendAuthErr(tlsConn, helloFrame.Seq, "ERR_BAD_HELLO", "")
		return
	}
	if !containsVersion(hello.Versions, protocol.Version) {
		s.sendAuthErr(tlsConn, helloFrame.Seq, "ERR_UNSUPPORTED_VERSION", "")
		return
	}
	if hello.AgentID == "" || len(hello.AgentID) > 128 || hello.Arch == "" || hello.AgentVersion == "" || !validHex(hello.NonceA, 32) || hello.EnrollID == "" {
		s.sendAuthErr(tlsConn, helloFrame.Seq, "ERR_BAD_HELLO", "")
		return
	}
	enrollment, err := s.Store.GetEnrollmentByID(ctx, hello.EnrollID)
	if err != nil {
		s.sendAuthErr(tlsConn, helloFrame.Seq, "ERR_AUTH_FAILED", "")
		return
	}
	if enrollment.RevokedAt != 0 || enrollment.ExpiresAt <= time.Now().Unix() || enrollment.Uses >= enrollment.MaxUses {
		s.sendAuthErr(tlsConn, helloFrame.Seq, "ERR_AUTH_FAILED", "")
		return
	}

	// 2. CHALLENGE
	sessionID, err := auth.NewNonce(16)
	if err != nil {
		return
	}
	nonceS, err := auth.NewNonce(32)
	if err != nil {
		return
	}
	challenge := protocol.Challenge{
		SessionID: sessionID, NonceS: nonceS, TS: time.Now().Unix(), EnrollID: enrollment.EnrollmentID,
	}
	challengeFrame, err := protocol.NewJSONFrame(protocol.TypeChallenge, helloFrame.Seq+1, protocol.FlagResponse, challenge)
	if err != nil {
		return
	}
	if err := protocol.WriteFrame(tlsConn, challengeFrame); err != nil {
		return
	}

	// 3. AUTH
	authFrame, err := protocol.ReadFrame(tlsConn, s.maxFrame())
	if err != nil {
		return
	}
	if authFrame.Type != protocol.TypeAuth {
		s.sendAuthErr(tlsConn, authFrame.Seq, "ERR_EXPECTED_AUTH", "")
		return
	}
	var authMsg protocol.AuthMessage
	if err := protocol.UnmarshalPayload(authFrame.Payload, &authMsg); err != nil {
		s.sendAuthErr(tlsConn, authFrame.Seq, "ERR_BAD_AUTH", "")
		return
	}
	if authMsg.SessionID != sessionID || authMsg.AgentID != hello.AgentID {
		s.sendAuthErr(tlsConn, authFrame.Seq, "ERR_AUTH_FAILED", "")
		return
	}
	// The stored token hash is used as the HMAC key; the plaintext enrollment
	// token is never stored by the C2. Agents derive the same key with SHA-256.
	if !auth.VerifyBotHMAC(enrollment.TokenHash, hello.NonceA, nonceS, sessionID, hello.AgentID, authMsg.HMAC) {
		logger.Warn("gateway: bad agent HMAC", "agent_id", hello.AgentID)
		s.sendAuthErr(tlsConn, authFrame.Seq, "ERR_AUTH_FAILED", "")
		return
	}
	now := time.Now().Unix()
	if _, err := s.Store.ConsumeEnrollment(ctx, enrollment.EnrollmentID, now); err != nil {
		s.sendAuthErr(tlsConn, authFrame.Seq, "ERR_AUTH_FAILED", "")
		return
	}
	sourceIP := ""
	if host, _, splitErr := net.SplitHostPort(raw.RemoteAddr().String()); splitErr == nil {
		sourceIP = host
	}
	if err := s.Store.UpsertAgent(ctx, store.Agent{
		AgentID: hello.AgentID, EnrollID: enrollment.EnrollmentID, Arch: hello.Arch,
		OS: hello.OS, Kernel: hello.Kernel, AgentVersion: hello.AgentVersion,
		SourceIP: sourceIP, State: "online", FirstSeen: now, LastSeen: now, Caps: hello.Caps,
	}); err != nil {
		logger.Error("gateway: upsert agent", "err", err)
		s.sendAuthErr(tlsConn, authFrame.Seq, "ERR_INTERNAL", "")
		return
	}
	if n, merr := s.Store.MarkAssetsOnlineByIP(ctx, sourceIP, hello.AgentID, now); merr == nil && n > 0 {
		logger.Info("gateway: assets confirmed online by agent registration", "agent_id", hello.AgentID, "source_ip", sourceIP, "assets", n)
	}
	okFrame, err := protocol.NewJSONFrame(protocol.TypeAuthOK, authFrame.Seq, protocol.FlagResponse, protocol.AuthOK{
		SessionID: sessionID, HeartbeatIntervalSec: s.HeartbeatInterval,
		IdleTimeoutSec: int(s.IdleTimeout / time.Second), ServerTime: now,
	})
	if err != nil {
		return
	}
	if err := protocol.WriteFrame(tlsConn, okFrame); err != nil {
		return
	}

	sess := s.Hub.NewSession(sessionID, hello.AgentID, tlsConn)
	if err := s.Hub.Register(sess); err != nil {
		logger.Warn("gateway: register session failed", "err", err, "agent_id", hello.AgentID)
		_ = s.Store.MarkAgentOffline(context.Background(), hello.AgentID, time.Now().Unix())
		return
	}
	defer func() {
		s.Hub.Remove(sess)
		sess.Close("disconnected")
		// Only mark offline if no replacement session is active for this agent.
		// A reconnect replaces the old session before its read loop exits; the
		// old connection must not overwrite the new session's online state.
		if s.Hub.Get(hello.AgentID) == nil {
			_ = s.Store.MarkAgentOffline(context.Background(), hello.AgentID, time.Now().Unix())
		}
		logger.Info("gateway: agent disconnected", "agent_id", hello.AgentID)
	}()
	logger.Info("gateway: agent registered", "agent_id", hello.AgentID, "arch", hello.Arch, "version", hello.AgentVersion)

	supportsTaskLease := hasCap(hello.Caps, TaskLeaseCap)
	// Dedicated writer: all frames to the agent flow through sess.Send.
	go s.writePump(ctx, sess)
	if supportsTaskLease {
		// Deliver assignments that were queued while this agent was offline.
		s.leaseAndSendTaskAssignments(ctx, sess, hello.AgentID, 32)
	}

	// Read loop.
	for {
		readAt := time.Now()
		_ = tlsConn.SetReadDeadline(readAt.Add(s.IdleTimeout))
		frame, err := protocol.ReadFrame(tlsConn, s.maxFrame())
		if err != nil {
			return
		}
		sess.Touch(readAt)
		switch frame.Type {
		case protocol.TypeHeartbeat:
			var hb protocol.Heartbeat
			if err := protocol.UnmarshalPayload(frame.Payload, &hb); err != nil {
				continue
			}
			ack, err := protocol.NewJSONFrame(protocol.TypeHeartbeatAck, frame.Seq, protocol.FlagResponse, protocol.HeartbeatAck{SeqHB: hb.SeqHB, ServerTime: time.Now().Unix()})
			if err == nil {
				enqueue(sess, ack)
			}
		case protocol.TypeTelemetry:
			// Accepted and ignored for the minimal gateway; stored metrics come later.
		case protocol.TypeTaskAccept:
			// Lease-fenced acceptance from task_lease_v1 agents.
			var acc protocol.TaskAccept
			if supportsTaskLease && protocol.UnmarshalPayload(frame.Payload, &acc) == nil && acc.LeaseID != "" && acc.Accepted {
				if _, aerr := s.Store.MarkTaskAssignmentAccepted(ctx, acc.TaskID, hello.AgentID, acc.LeaseID, acc.Attempt, time.Now().Unix()); aerr != nil {
					logger.Warn("gateway: task accept failed", "err", aerr, "task_id", acc.TaskID)
				}
			}
		case protocol.TypeTaskPoll:
			if supportsTaskLease {
				var poll protocol.TaskPoll
				_ = protocol.UnmarshalPayload(frame.Payload, &poll)
				s.leaseAndSendTaskAssignments(ctx, sess, hello.AgentID, poll.Limit)
			}
		case protocol.TypeTaskResult:
			var result protocol.TaskResult
			if err := protocol.UnmarshalPayload(frame.Payload, &result); err != nil {
				continue
			}
			now := time.Now().Unix()
			assignments, _ := s.Store.ListTaskAssignments(ctx, result.TaskID)
			if len(assignments) == 0 {
				// Legacy direct task without assignment rows: historical path.
				state := "failed"
				if result.Status == "ok" || result.Status == "success" {
					state = "succeeded"
				}
				_ = s.Store.UpdateTaskState(ctx, result.TaskID, state, string(result.Output), result.ErrorCode)
				continue
			}
			if result.LeaseID != "" {
				outcome, cerr := s.Store.CompleteTaskAssignment(ctx, result.TaskID, hello.AgentID, result.LeaseID, result.Attempt, result.Status, string(result.Output), result.ErrorCode, now)
				if cerr != nil {
					logger.Warn("gateway: task result store failed", "err", cerr, "task_id", result.TaskID)
				} else if outcome != "applied" {
					logger.Warn("gateway: task result not applied", "outcome", outcome, "task_id", result.TaskID, "agent_id", hello.AgentID, "lease_id", result.LeaseID)
				}
			} else if ok, lerr := s.Store.CompleteTaskAssignmentLegacy(ctx, result.TaskID, hello.AgentID, result.Status, string(result.Output), result.ErrorCode, now); lerr != nil || !ok {
				// Legacy agent (no lease echo): bind to active assignment only;
				// if none is active do not overwrite terminal/aggregate state.
				if lerr != nil {
					logger.Warn("gateway: legacy task result failed", "err", lerr, "task_id", result.TaskID)
				}
			}
		default:
			errFrame, err := protocol.NewJSONFrame(protocol.TypeError, frame.Seq, protocol.FlagResponse, protocol.ErrorMessage{Code: "ERR_UNKNOWN_TYPE", Message: frame.Type.String()})
			if err == nil {
				enqueue(sess, errFrame)
			}
		}
	}
}

func enqueue(sess *hub.Session, f *protocol.Frame) {
	if err := sess.TryEnqueue(f); err != nil && errors.Is(err, hub.ErrQueueFull) {
		sess.Close("send queue full")
	}
}

func (s *Server) writePump(ctx context.Context, sess *hub.Session) {
	conn := sess.Conn
	w := bufio.NewWriterSize(conn, writeBufferSize)
	for {
		select {
		case <-ctx.Done():
			sess.Close("server shutdown")
			return
		case <-sess.Done:
			return
		case f := <-sess.Send:
			if err := s.writeBatch(conn, w, f, sess.Send); err != nil {
				sess.Close("write: " + err.Error())
				return
			}
		}
	}
}

const (
	// writeBatchFrames bounds how many already-queued frames the writer may
	// coalesce into one connection write. It never waits for more frames.
	writeBatchFrames = 32
	// writeBufferSize is per connection (at most MaxConns connections).
	writeBufferSize = 4 << 10
)

// writeBatch writes first plus up to writeBatchFrames-1 immediately available
// frames, then flushes them in one buffered connection write with one write
// deadline. Ordering and per-queue backpressure are unchanged: the batch only
// drains frames that were already pending when the writer was ready.
func (s *Server) writeBatch(conn net.Conn, w *bufio.Writer, first *protocol.Frame, queue <-chan *protocol.Frame) error {
	_ = conn.SetWriteDeadline(time.Now().Add(s.WriteTimeout))
	if err := protocol.WriteFrame(w, first); err != nil {
		// Best-effort delivery of any frames buffered before an encoding error.
		_ = w.Flush()
		return err
	}
	for i := 1; i < writeBatchFrames; i++ {
		select {
		case f := <-queue:
			if err := protocol.WriteFrame(w, f); err != nil {
				_ = w.Flush()
				return err
			}
		default:
			return w.Flush()
		}
	}
	return w.Flush()
}

// NormalizeScopes is a small helper for future RBAC code.
func NormalizeScopes(raw string) string {
	parts := strings.Fields(strings.ReplaceAll(raw, ",", " "))
	seen := map[string]bool{}
	var out []string
	for _, p := range parts {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return strings.Join(out, " ")
}
