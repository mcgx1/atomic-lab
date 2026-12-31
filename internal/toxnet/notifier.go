package toxnet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"atomic-lab/internal/hub"
	"atomic-lab/internal/protocol"
	"atomic-lab/internal/store"
)

// HubNotifier is the in-process Notifier implementation. It leases pending
// assignments for agents that currently have a live hub session and pushes
// TaskAssign frames, mirroring cmd/c2's best-effort immediate dispatch.
//
// It can only work in the process that owns the hub. A standalone toxrelayd
// must leave Config.Notifier and Config.Hub nil and rely on the store + the
// gateway's TaskPoll/registration lease path.
type HubNotifier struct {
	Store      *store.Store
	Hub        *hub.Hub
	Logger     *slog.Logger
	LeaseTTL   time.Duration
	LeaseLimit int
	Now        func() time.Time
}

var _ Notifier = (*HubNotifier)(nil)

// NewHubNotifier builds a notifier with the API's default 60s lease and limit.
func NewHubNotifier(st *store.Store, h *hub.Hub, logger *slog.Logger) *HubNotifier {
	if logger == nil {
		logger = slog.Default()
	}
	return &HubNotifier{Store: st, Hub: h, Logger: logger, LeaseTTL: 60 * time.Second, LeaseLimit: 16}
}

// NotifyTask leases pending assignments and pushes each as a TaskAssign frame
// to the live session. Errors are per-agent best-effort; assignments remain in
// the store and will be retried when a lease expires or the agent polls.
func (n *HubNotifier) NotifyTask(ctx context.Context, task *store.Task, agentIDs []string) error {
	if n == nil || n.Store == nil || n.Hub == nil {
		return errors.New("toxnet: hub notifier is not configured")
	}
	if task == nil {
		return errors.New("toxnet: nil task")
	}
	ttl := n.LeaseTTL
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	limit := n.LeaseLimit
	if limit <= 0 || limit > 100 {
		limit = 16
	}
	nowFn := n.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().Unix()

	seen := make(map[string]struct{}, len(agentIDs))
	var errs []error
	for _, agentID := range agentIDs {
		agentID = strings.TrimSpace(agentID)
		if agentID == "" {
			continue
		}
		if _, dup := seen[agentID]; dup {
			continue
		}
		seen[agentID] = struct{}{}
		if n.Hub.Get(agentID) == nil {
			continue
		}
		leased, err := n.Store.LeaseTaskAssignments(ctx, agentID, now, ttl, limit)
		if err != nil {
			errs = append(errs, fmt.Errorf("lease assignments for agent %s: %w", agentID, err))
			continue
		}
		for _, le := range leased {
			assign := protocol.TaskAssign{
				TaskID:            le.Assignment.TaskID,
				Type:              le.Type,
				Payload:           json.RawMessage(le.Payload),
				TTLSeconds:        le.TTLSeconds,
				IdempotencyKey:    le.IdempotencyKey,
				LeaseID:           le.Assignment.LeaseID,
				Attempt:           le.Assignment.Attempt,
				ExecutionDeadline: le.Assignment.ExecutionDeadline,
			}
			frame, ferr := protocol.NewJSONFrame(protocol.TypeTaskAssign, 0, protocol.FlagRequestACK, assign)
			if ferr != nil {
				errs = append(errs, fmt.Errorf("encode task %s for agent %s: %w", le.Assignment.TaskID, agentID, ferr))
				continue
			}
			if serr := n.Hub.SendToAgent(agentID, frame); serr != nil {
				errs = append(errs, fmt.Errorf("push task %s to agent %s: %w", le.Assignment.TaskID, agentID, serr))
			}
		}
	}
	return errors.Join(errs...)
}

// NotifyCancel pushes TaskCancel like cmd/c2's API: broadcast for selector
// "all", otherwise send to the single target agent. Offline targets are a
// no-op because the store cancellation is authoritative.
func (n *HubNotifier) NotifyCancel(ctx context.Context, task *store.Task) error {
	if n == nil || n.Hub == nil {
		return errors.New("toxnet: hub notifier is not configured")
	}
	if task == nil {
		return errors.New("toxnet: nil task")
	}
	frame, err := protocol.NewJSONFrame(protocol.TypeTaskCancel, 0, 0, map[string]string{"task_id": task.ID})
	if err != nil {
		return fmt.Errorf("encode task cancel %s: %w", task.ID, err)
	}
	if task.TargetSelector == "all" {
		n.Hub.Broadcast(frame)
		return nil
	}
	if task.TargetSelector != "" && n.Hub.Get(task.TargetSelector) != nil {
		if err := n.Hub.SendToAgent(task.TargetSelector, frame); err != nil && !errors.Is(err, hub.ErrAgentOffline) {
			return fmt.Errorf("push task cancel %s: %w", task.ID, err)
		}
	}
	return nil
}
