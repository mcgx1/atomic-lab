// Package campaign contains the planning, C2 API and status aggregation logic
// for batch DDoS lab campaigns. It never opens attack sockets itself; launch
// only creates attack tasks through the C2 REST API.
package campaign

import (
	"encoding/json"
	"time"
)

// Agent is the subset of GET /api/v1/agents used for selection. Labels and
// Tags are optional compatibility fields: the current API DTO does not emit
// them, but if a deployment exposes either as an object/string/array they can
// be used by tag filters.
type Agent struct {
	AgentID      string          `json:"agent_id"`
	EnrollID     string          `json:"enroll_id,omitempty"`
	Arch         string          `json:"arch"`
	OS           string          `json:"os,omitempty"`
	Kernel       string          `json:"kernel,omitempty"`
	AgentVersion string          `json:"agent_version,omitempty"`
	SourceIP     string          `json:"source_ip,omitempty"`
	State        string          `json:"state,omitempty"`
	Online       bool            `json:"online"`
	Labels       json.RawMessage `json:"labels,omitempty"`
	Tags         json.RawMessage `json:"tags,omitempty"`
}

// Task is the taskDTO returned by GET/POST /api/v1/tasks.
type Task struct {
	ID             string          `json:"id"`
	Type           string          `json:"type"`
	State          string          `json:"state"`
	Priority       int             `json:"priority,omitempty"`
	TargetSelector string          `json:"target_selector,omitempty"`
	CreatedBy      string          `json:"created_by,omitempty"`
	CreatedAt      int64           `json:"created_at,omitempty"`
	UpdatedAt      int64           `json:"updated_at,omitempty"`
	ExpiresAt      int64           `json:"expires_at,omitempty"`
	Attempts       int             `json:"attempts,omitempty"`
	Result         json.RawMessage `json:"result,omitempty"`
	Error          string          `json:"error,omitempty"`
}

// TaskRequest matches the fields accepted by POST /api/v1/tasks. The current
// API/agent schema has no start_at field; scheduling is handled by the local
// launcher before it POSTs tasks.
type TaskRequest struct {
	ID             string          `json:"id,omitempty"`
	Type           string          `json:"type"`
	Payload        json.RawMessage `json:"payload,omitempty"`
	Priority       int             `json:"priority,omitempty"`
	TargetSelector string          `json:"target_selector,omitempty"`
	TTLSeconds     int             `json:"ttl_seconds,omitempty"`
	IdempotencyKey string          `json:"idempotency_key,omitempty"`
}

// TaskStats is the aggregate vector statistics returned by an attack task.
type TaskStats struct {
	Attempts int64 `json:"attempts"`
	Sent     int64 `json:"sent"`
	Bytes    int64 `json:"bytes"`
	Errors   int64 `json:"errors"`
}

// AggregateStats sums TaskStats across all campaign nodes that reported them.
type AggregateStats struct {
	Attempts      int64 `json:"attempts"`
	Sent          int64 `json:"sent"`
	Bytes         int64 `json:"bytes"`
	Errors        int64 `json:"errors"`
	NodesWithStat int   `json:"nodes_with_stats"`
}

// NodeStatus is one node in a status report.
type NodeStatus struct {
	Index     int        `json:"index"`
	AgentID   string     `json:"agent_id"`
	TaskID    string     `json:"task_id"`
	State     string     `json:"state"`
	Error     string     `json:"error,omitempty"`
	ErrorCode string     `json:"error_code,omitempty"`
	Stats     *TaskStats `json:"stats,omitempty"`
}

// StatusSummary is the campaign-level rollup.
type StatusSummary struct {
	Total          int            `json:"total"`
	Succeeded      int            `json:"succeeded"`
	Failed         int            `json:"failed"`
	InProgress     int            `json:"in_progress"`
	Cancelled      int            `json:"cancelled"`
	Expired        int            `json:"expired"`
	NeedsReconcile int            `json:"needs_reconcile"`
	QueryErrors    int            `json:"query_errors"`
	Unknown        int            `json:"unknown"`
	Stats          AggregateStats `json:"stats"`
}

// StatusReport is the output of the status command.
type StatusReport struct {
	CampaignID string        `json:"campaign_id"`
	Name       string        `json:"name"`
	CheckedAt  time.Time     `json:"checked_at"`
	Summary    StatusSummary `json:"summary"`
	Nodes      []NodeStatus  `json:"nodes"`
	Failed     []NodeStatus  `json:"failed_nodes,omitempty"`
}

// Terminal reports whether a task state cannot make further progress without
// operator action. needs_reconcile is treated as terminal for watching.
func Terminal(state string) bool {
	switch state {
	case "succeeded", "failed", "cancelled", "canceled", "expired", "needs_reconcile":
		return true
	default:
		return false
	}
}

// Terminal reports whether every node in the status report is terminal.
func (r StatusReport) Terminal() bool {
	for _, n := range r.Nodes {
		if !Terminal(n.State) {
			return false
		}
	}
	return true
}
