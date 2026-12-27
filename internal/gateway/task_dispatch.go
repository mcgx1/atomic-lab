package gateway

import (
	"context"
	"encoding/json"
	"time"

	"atomic-lab/internal/hub"
	"atomic-lab/internal/protocol"
)

// TaskLeaseCap is advertised by agents that understand per-assignment leases,
// TaskAccept/TaskPoll and lease-fenced TaskResult frames.
const TaskLeaseCap = "task_lease_v1"

func (s *Server) taskLeaseDuration() time.Duration {
	if s.TaskLeaseDuration > 0 {
		return s.TaskLeaseDuration
	}
	return 60 * time.Second
}

func hasCap(caps []string, want string) bool {
	for _, c := range caps {
		if c == want {
			return true
		}
	}
	return false
}

// leaseAndSendTaskAssignments leases pending assignments for agentID and
// pushes them to the session as TaskAssign frames carrying lease_id/attempt.
func (s *Server) leaseAndSendTaskAssignments(ctx context.Context, sess *hub.Session, agentID string, limit int) {
	if s == nil || s.Store == nil || sess == nil {
		return
	}
	now := time.Now().Unix()
	leased, err := s.Store.LeaseTaskAssignments(ctx, agentID, now, s.taskLeaseDuration(), limit)
	if err != nil {
		s.Logger.Warn("gateway: lease task assignments failed", "err", err, "agent_id", agentID)
		return
	}
	for _, le := range leased {
		assign := protocol.TaskAssign{
			TaskID: le.Assignment.TaskID, Type: le.Type, Payload: json.RawMessage(le.Payload),
			TTLSeconds: le.TTLSeconds, IdempotencyKey: le.IdempotencyKey,
			LeaseID: le.Assignment.LeaseID, Attempt: le.Assignment.Attempt,
			ExecutionDeadline: le.Assignment.ExecutionDeadline,
		}
		frame, ferr := protocol.NewJSONFrame(protocol.TypeTaskAssign, 0, protocol.FlagRequestACK, assign)
		if ferr != nil {
			s.Logger.Warn("gateway: encode task assignment", "err", ferr, "task_id", le.Assignment.TaskID)
			continue
		}
		enqueue(sess, frame)
	}
}
