package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TaskAssignment is the per-agent execution lease for a task. A task can be
// addressed to several agents (selector "all"); each agent gets its own row.
type TaskAssignment struct {
	ID                int64
	TaskID            string
	AgentID           string
	State             string
	Attempt           int
	Retryable         bool
	LeaseID           string
	LeaseUntil        int64
	ExecutionDeadline int64
	Result            string
	ErrorCode         string
	Error             string
	CreatedAt         int64
	UpdatedAt         int64
	AcceptedAt        int64
	FinishedAt        int64
}

// LeasedAssignment is returned by LeaseTaskAssignments with the task fields the
// agent needs to execute it.
type LeasedAssignment struct {
	Assignment     TaskAssignment
	Type           string
	Payload        []byte
	TTLSeconds     int
	Priority       int
	IdempotencyKey string
}

const maxTaskAssignmentAttempts = 3
const defaultTaskExecutionSec = 300

const assignmentCols = `id,task_id,agent_id,state,attempt,retryable,lease_id,lease_until,execution_deadline,COALESCE(result,''),COALESCE(error_code,''),COALESCE(error,''),created_at,updated_at,accepted_at,finished_at`

func scanAssignment(sc interface{ Scan(dest ...any) error }) (*TaskAssignment, error) {
	var a TaskAssignment
	var retryable int
	if err := sc.Scan(&a.ID, &a.TaskID, &a.AgentID, &a.State, &a.Attempt, &retryable, &a.LeaseID, &a.LeaseUntil, &a.ExecutionDeadline, &a.Result, &a.ErrorCode, &a.Error, &a.CreatedAt, &a.UpdatedAt, &a.AcceptedAt, &a.FinishedAt); err != nil {
		return nil, err
	}
	a.Retryable = retryable != 0
	return &a, nil
}

// IsSafeRetryTaskType reports whether a task is safe to retry after its lease
// expired post-acceptance. Tasks with side effects (attack/ransom/stress/...)
// are not retried automatically and move to needs_reconcile instead.
func IsSafeRetryTaskType(taskType string) bool {
	switch taskType {
	case "noop", "ping", "telemetry", "local_privesc_check", "update",
		"evasion_check", "persist_status", "keylog_dump":
		return true
	default:
		return false
	}
}

// CreateTaskWithAssignments inserts a task and one pending assignment per
// unique agent id in a single transaction.
func (s *Store) CreateTaskWithAssignments(ctx context.Context, t Task, agentIDs []string) (*Task, error) {
	if t.ID == "" || t.Type == "" || t.CreatedBy == "" {
		return nil, fmt.Errorf("%w: task id/type/created_by required", ErrInvalid)
	}
	now := time.Now().Unix()
	if t.State == "" {
		t.State = "pending"
	}
	if t.Priority == 0 {
		t.Priority = 5
	}
	if t.Payload == nil {
		t.Payload = []byte("{}")
	}
	if t.CreatedAt == 0 {
		t.CreatedAt = now
	}
	t.UpdatedAt = t.CreatedAt
	var expires any
	if t.ExpiresAt > 0 {
		expires = t.ExpiresAt
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `INSERT INTO tasks(id,type,payload,state,priority,target_selector,created_by,created_at,updated_at,expires_at,attempts,result,error,idempotency_key)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, t.ID, t.Type, t.Payload, t.State, t.Priority, t.TargetSelector, t.CreatedBy, t.CreatedAt, t.UpdatedAt, expires, t.Attempts, nilIfEmpty(t.Result), nilIfEmpty(t.Error), t.IdempotencyKey)
	if err != nil {
		if isUniqueErr(err) {
			return nil, fmt.Errorf("%w: task id exists", ErrConflict)
		}
		return nil, fmt.Errorf("store: create task: %w", err)
	}
	_ = res
	seen := map[string]bool{}
	retryable := 0
	if IsSafeRetryTaskType(t.Type) {
		retryable = 1
	}
	for _, agentID := range agentIDs {
		agentID = strings.TrimSpace(agentID)
		if agentID == "" || seen[agentID] {
			continue
		}
		seen[agentID] = true
		if _, err := tx.ExecContext(ctx, `INSERT INTO task_assignments(task_id,agent_id,state,attempt,retryable,created_at,updated_at) VALUES(?,?,?,?,?,?,?)`,
			t.ID, agentID, "pending", 0, retryable, now, now); err != nil {
			return nil, fmt.Errorf("store: create task assignment: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetTask(ctx, t.ID)
}

// ListTaskAssignments returns all assignments for a task.
func (s *Store) ListTaskAssignments(ctx context.Context, taskID string) ([]TaskAssignment, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+assignmentCols+` FROM task_assignments WHERE task_id=? ORDER BY id`, taskID)
	if err != nil {
		return nil, fmt.Errorf("store: list task assignments: %w", err)
	}
	defer rows.Close()
	var out []TaskAssignment
	for rows.Next() {
		a, err := scanAssignment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// GetTaskAssignment returns the assignment for (task, agent).
func (s *Store) GetTaskAssignment(ctx context.Context, taskID, agentID string) (*TaskAssignment, error) {
	a, err := scanAssignment(s.db.QueryRowContext(ctx, `SELECT `+assignmentCols+` FROM task_assignments WHERE task_id=? AND agent_id=?`, taskID, agentID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return a, nil
}

func randomLeaseID() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("lease-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// expireAndRequeueTx updates assignment states whose lease/task expired and
// returns the task ids whose aggregate may have changed.
func expireAndRequeueTx(ctx context.Context, tx *sql.Tx, now int64) (map[string]bool, error) {
	affected := map[string]bool{}
	// 1. Accepted non-retryable assignments that lost their lease -> needs_reconcile.
	if rows, err := tx.QueryContext(ctx, `SELECT DISTINCT task_id FROM task_assignments WHERE state='accepted' AND lease_until>0 AND lease_until<=? AND retryable=0`, now); err == nil {
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				affected[id] = true
			}
		}
		rows.Close()
	}
	if _, err := tx.ExecContext(ctx, `UPDATE task_assignments SET state='needs_reconcile', lease_id='', lease_until=0, updated_at=? WHERE state='accepted' AND lease_until>0 AND lease_until<=? AND retryable=0`, now, now); err != nil {
		return nil, err
	}
	// 2. Expired leased assignments (not yet accepted) and expired accepted safe tasks -> pending if attempts remain.
	if rows, err := tx.QueryContext(ctx, `SELECT DISTINCT task_id FROM task_assignments WHERE ((state='leased') OR (state='accepted' AND retryable=1)) AND lease_until>0 AND lease_until<=? AND attempt<?`, now, maxTaskAssignmentAttempts); err == nil {
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				affected[id] = true
			}
		}
		rows.Close()
	}
	if _, err := tx.ExecContext(ctx, `UPDATE task_assignments SET state='pending', lease_id='', lease_until=0, updated_at=? WHERE ((state='leased') OR (state='accepted' AND retryable=1)) AND lease_until>0 AND lease_until<=? AND attempt<?`, now, now, maxTaskAssignmentAttempts); err != nil {
		return nil, err
	}
	// 3. Attempts exhausted -> failed.
	if rows, err := tx.QueryContext(ctx, `SELECT DISTINCT task_id FROM task_assignments WHERE ((state='leased') OR (state='accepted' AND retryable=1)) AND lease_until>0 AND lease_until<=? AND attempt>=?`, now, maxTaskAssignmentAttempts); err == nil {
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				affected[id] = true
			}
		}
		rows.Close()
	}
	if _, err := tx.ExecContext(ctx, `UPDATE task_assignments SET state='failed', error_code='ERR_LEASE_EXPIRED', error='lease expired after max attempts', lease_id='', lease_until=0, finished_at=?, updated_at=? WHERE ((state='leased') OR (state='accepted' AND retryable=1)) AND lease_until>0 AND lease_until<=? AND attempt>=?`, now, now, now, maxTaskAssignmentAttempts); err != nil {
		return nil, err
	}
	// 4. Task TTL expiry for assignments that have not finished yet.
	if rows, err := tx.QueryContext(ctx, `SELECT DISTINCT a.task_id FROM task_assignments a JOIN tasks t ON t.id=a.task_id WHERE a.state IN ('pending','leased') AND t.expires_at IS NOT NULL AND t.expires_at>0 AND t.expires_at<=?`, now); err == nil {
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				affected[id] = true
			}
		}
		rows.Close()
	}
	if _, err := tx.ExecContext(ctx, `UPDATE task_assignments SET state='expired', lease_id='', lease_until=0, finished_at=?, updated_at=? WHERE state IN ('pending','leased') AND task_id IN (SELECT id FROM tasks WHERE expires_at IS NOT NULL AND expires_at>0 AND expires_at<=?)`, now, now, now); err != nil {
		return nil, err
	}
	return affected, nil
}

// refreshTaskAggregateTx recomputes tasks.state/result/attempts from its
// assignments. Tasks without assignments (legacy direct tasks) are untouched.
func refreshTaskAggregateTx(ctx context.Context, tx *sql.Tx, taskID string, now int64) error {
	rows, err := tx.QueryContext(ctx, `SELECT state,attempt,COALESCE(result,''),COALESCE(error_code,''),COALESCE(error,'') FROM task_assignments WHERE task_id=?`, taskID)
	if err != nil {
		return err
	}
	type row struct {
		state, result, code, err string
		attempt                  int
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.state, &r.attempt, &r.result, &r.code, &r.err); err != nil {
			rows.Close()
			return err
		}
		all = append(all, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(all) == 0 {
		return nil
	}
	counts := map[string]int{}
	maxAttempt := 0
	for _, r := range all {
		counts[r.state]++
		if r.attempt > maxAttempt {
			maxAttempt = r.attempt
		}
	}
	active := counts["pending"] + counts["leased"] + counts["accepted"]
	state := "pending"
	result := ""
	errMsg := ""
	switch {
	case active > 0:
		if counts["leased"]+counts["accepted"] > 0 {
			state = "assigned"
		}
	case counts["needs_reconcile"] > 0:
		state = "needs_reconcile"
		errMsg = "ERR_NEEDS_RECONCILE"
	case counts["failed"] == len(all):
		state = "failed"
	case counts["succeeded"] == len(all):
		state = "succeeded"
	case counts["cancelled"] == len(all):
		state = "cancelled"
	case counts["expired"] == len(all):
		state = "expired"
	default:
		state = "failed"
	}
	if len(all) == 1 {
		result = all[0].result
		if all[0].code != "" {
			errMsg = all[0].code
			if all[0].err != "" {
				errMsg += ": " + all[0].err
			}
		}
	} else if state == "succeeded" {
		result = fmt.Sprintf(`{"assignments":%d,"succeeded":%d}`, len(all), counts["succeeded"])
	}
	_, err = tx.ExecContext(ctx, `UPDATE tasks SET state=?, result=?, error=?, attempts=?, updated_at=? WHERE id=?`,
		state, nilIfEmpty(result), nilIfEmpty(errMsg), maxAttempt, now, taskID)
	return err
}

// RefreshTaskAggregate recomputes a task's aggregate state outside a caller tx.
func (s *Store) RefreshTaskAggregate(ctx context.Context, taskID string, now int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := refreshTaskAggregateTx(ctx, tx, taskID, now); err != nil {
		return err
	}
	return tx.Commit()
}

// RequeueExpiredTaskAssignments transitions expired assignments and refreshes
// the affected tasks. Safe to call frequently (gateway poll/registration).
func (s *Store) RequeueExpiredTaskAssignments(ctx context.Context, now int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	affected, err := expireAndRequeueTx(ctx, tx, now)
	if err != nil {
		return err
	}
	for id := range affected {
		if err := refreshTaskAggregateTx(ctx, tx, id, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// LeaseTaskAssignments leases up to limit pending assignments for agentID.
// Each leased assignment gets a fresh lease_id and incremented attempt.
func (s *Store) LeaseTaskAssignments(ctx context.Context, agentID string, now int64, leaseTTL time.Duration, limit int) ([]LeasedAssignment, error) {
	if strings.TrimSpace(agentID) == "" {
		return nil, fmt.Errorf("%w: agent_id required", ErrInvalid)
	}
	if limit <= 0 || limit > 100 {
		limit = 16
	}
	if leaseTTL <= 0 {
		leaseTTL = 60 * time.Second
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	affected, err := expireAndRequeueTx(ctx, tx, now)
	if err != nil {
		return nil, err
	}
	for id := range affected {
		if err := refreshTaskAggregateTx(ctx, tx, id, now); err != nil {
			return nil, err
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT a.id,a.task_id,t.type,t.payload,t.expires_at,t.priority,a.attempt,COALESCE(t.idempotency_key,'')
		FROM task_assignments a JOIN tasks t ON t.id=a.task_id
		WHERE a.agent_id=? AND a.state='pending' AND t.state NOT IN ('cancelled','succeeded','failed','expired','needs_reconcile')
		ORDER BY t.priority DESC, a.created_at ASC LIMIT ?`, agentID, limit)
	if err != nil {
		return nil, fmt.Errorf("store: select pending assignments: %w", err)
	}
	type cand struct {
		aid       int64
		taskID    string
		typ       string
		payload   []byte
		expiresAt sql.NullInt64
		priority  int
		attempt   int
		idemKey   string
	}
	var cands []cand
	for rows.Next() {
		var c cand
		if err := rows.Scan(&c.aid, &c.taskID, &c.typ, &c.payload, &c.expiresAt, &c.priority, &c.attempt, &c.idemKey); err != nil {
			rows.Close()
			return nil, err
		}
		cands = append(cands, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []LeasedAssignment
	leaseUntil := now + int64(leaseTTL.Seconds())
	if leaseUntil <= now {
		leaseUntil = now + 1
	}
	for _, c := range cands {
		leaseID := randomLeaseID()
		attempt := c.attempt + 1
		deadline := now + defaultTaskExecutionSec
		ttlSec := defaultTaskExecutionSec
		if c.expiresAt.Valid && c.expiresAt.Int64 > 0 {
			deadline = c.expiresAt.Int64
			ttlSec = int(deadline - now)
			if ttlSec <= 0 {
				continue
			}
		}
		res, err := tx.ExecContext(ctx, `UPDATE task_assignments SET state='leased', lease_id=?, attempt=?, lease_until=?, execution_deadline=?, updated_at=? WHERE id=? AND state='pending'`,
			leaseID, attempt, leaseUntil, deadline, now, c.aid)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		le := LeasedAssignment{
			Assignment: TaskAssignment{TaskID: c.taskID, AgentID: agentID, State: "leased", Attempt: attempt, LeaseID: leaseID, LeaseUntil: leaseUntil, ExecutionDeadline: deadline, UpdatedAt: now},
			Type:       c.typ, Payload: c.payload, TTLSeconds: ttlSec, Priority: c.priority, IdempotencyKey: c.idemKey,
		}
		out = append(out, le)
		if err := refreshTaskAggregateTx(ctx, tx, c.taskID, now); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// MarkTaskAssignmentAccepted applies the agent's accept acknowledgement under
// lease fencing. It extends lease_until to execution_deadline.
func (s *Store) MarkTaskAssignmentAccepted(ctx context.Context, taskID, agentID, leaseID string, attempt int, now int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE task_assignments
		SET state='accepted', accepted_at=?, updated_at=?,
		    lease_until=CASE WHEN execution_deadline>lease_until THEN execution_deadline ELSE lease_until END
		WHERE task_id=? AND agent_id=? AND lease_id=? AND attempt=? AND state='leased'`,
		now, now, taskID, agentID, leaseID, attempt)
	if err != nil {
		return false, fmt.Errorf("store: accept task assignment: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return false, nil
	}
	return true, s.RefreshTaskAggregate(ctx, taskID, now)
}

// CompleteTaskAssignment records an agent result under lease fencing. The
// outcome is "applied", "duplicate" (same terminal result already stored) or
// "stale" (wrong lease/attempt/agent or terminal state with different result).
func (s *Store) CompleteTaskAssignment(ctx context.Context, taskID, agentID, leaseID string, attempt int, status, result, errCode string, now int64) (string, error) {
	state := "failed"
	if status == "ok" || status == "success" || status == "succeeded" {
		state = "succeeded"
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE task_assignments SET state=?, result=?, error_code=?, error=?, finished_at=?, updated_at=?, lease_id='', lease_until=0
		WHERE task_id=? AND agent_id=? AND lease_id=? AND attempt=? AND state IN ('leased','accepted')`,
		state, nilIfEmpty(result), nilIfEmpty(errCode), nilIfEmpty(errCode), now, now, taskID, agentID, leaseID, attempt)
	if err != nil {
		return "", fmt.Errorf("store: complete task assignment: %w", err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		if err := refreshTaskAggregateTx(ctx, tx, taskID, now); err != nil {
			return "", err
		}
		if err := tx.Commit(); err != nil {
			return "", err
		}
		return "applied", nil
	}
	// Not applied: inspect current state for idempotent duplicate vs stale.
	var curState, curResult, curCode string
	var curAttempt int
	var curLease string
	err = tx.QueryRowContext(ctx, `SELECT state,attempt,lease_id,COALESCE(result,''),COALESCE(error_code,'') FROM task_assignments WHERE task_id=? AND agent_id=?`, taskID, agentID).Scan(&curState, &curAttempt, &curLease, &curResult, &curCode)
	if errors.Is(err, sql.ErrNoRows) {
		return "stale", nil
	}
	if err != nil {
		return "", err
	}
	if curState == state && curResult == result && curCode == errCode && curAttempt == attempt {
		return "duplicate", nil
	}
	return "stale", nil
}

// CompleteTaskAssignmentLegacy handles TaskResult frames from legacy agents
// that do not echo lease_id: it binds to the current active assignment (if any).
func (s *Store) CompleteTaskAssignmentLegacy(ctx context.Context, taskID, agentID, status, result, errCode string, now int64) (bool, error) {
	a, err := scanAssignment(s.db.QueryRowContext(ctx, `SELECT `+assignmentCols+` FROM task_assignments WHERE task_id=? AND agent_id=? AND state IN ('leased','accepted') ORDER BY attempt DESC LIMIT 1`, taskID, agentID))
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	outcome, err := s.CompleteTaskAssignment(ctx, taskID, agentID, a.LeaseID, a.Attempt, status, result, errCode, now)
	if err != nil {
		return false, err
	}
	return outcome == "applied" || outcome == "duplicate", nil
}

// CancelTaskAssignments cancels the task and every non-terminal assignment.
func (s *Store) CancelTaskAssignments(ctx context.Context, taskID string, now int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE task_assignments SET state='cancelled', lease_id='', lease_until=0, finished_at=?, updated_at=? WHERE task_id=? AND state IN ('pending','leased','accepted')`, now, now, taskID); err != nil {
		return err
	}
	hasAssignments := false
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM task_assignments WHERE task_id=?`, taskID).Scan(&n); err == nil && n > 0 {
		hasAssignments = true
	}
	if hasAssignments {
		if err := refreshTaskAggregateTx(ctx, tx, taskID, now); err != nil {
			return err
		}
		// Cancellation is authoritative even if individual assignments had
		// already succeeded; mark task cancelled when explicitly cancelled.
		if _, err := tx.ExecContext(ctx, `UPDATE tasks SET state='cancelled', updated_at=? WHERE id=? AND state NOT IN ('succeeded','failed','expired','needs_reconcile')`, now, taskID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tasks SET state='cancelled', updated_at=? WHERE id=?`, now, taskID); err != nil {
			return err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `UPDATE tasks SET state='cancelled', updated_at=? WHERE id=?`, now, taskID); err != nil {
			return err
		}
	}
	return tx.Commit()
}
