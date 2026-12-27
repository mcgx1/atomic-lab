package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// PropagationJob is a persistent C2 propagation job.
type PropagationJob struct {
	ID                 string
	Name               string
	Mode               string
	CIDRs              string // JSON array
	Ports              string // JSON array
	PluginIDs          string // JSON array
	CheckOnly          bool
	MaxExploitAttempts int
	CredentialProfile  string
	Concurrency        int
	State              string
	Stats              string // JSON object
	CreatedBy          string
	CreatedAt          int64
	FinishedAt         int64
	WorkerID           string
	LeaseID            string
	LeaseUntil         int64
	SpecJSON           string
	UpdatedAt          int64
}

// CreatePropagationJob inserts a pending job.
func (s *Store) CreatePropagationJob(ctx context.Context, j PropagationJob) (*PropagationJob, error) {
	if j.ID == "" || j.Name == "" || j.CreatedBy == "" {
		return nil, fmt.Errorf("%w: job id/name/created_by required", ErrInvalid)
	}
	if j.State == "" {
		j.State = "pending"
	}
	if j.Mode == "" {
		j.Mode = "credential"
	}
	if j.Mode != "credential" && j.Mode != "exploit" && j.Mode != "auto" {
		return nil, fmt.Errorf("%w: mode must be credential, exploit or auto", ErrInvalid)
	}
	if j.CIDRs == "" {
		j.CIDRs = "[]"
	}
	if j.Ports == "" {
		j.Ports = "[]"
	}
	if j.PluginIDs == "" {
		j.PluginIDs = "[]"
	}
	if j.Stats == "" {
		j.Stats = "{}"
	}
	if j.SpecJSON == "" {
		j.SpecJSON = "{}"
	}
	if j.Concurrency <= 0 {
		j.Concurrency = 4
	}
	if j.MaxExploitAttempts <= 0 {
		j.MaxExploitAttempts = 1
	}
	now := time.Now().Unix()
	if j.CreatedAt == 0 {
		j.CreatedAt = now
	}
	j.UpdatedAt = now
	_, err := s.db.ExecContext(ctx, `INSERT INTO propagation_jobs
		(id,name,mode,cidrs,ports,plugin_ids,check_only,max_exploit_attempts,credential_profile,concurrency,state,stats,created_by,created_at,finished_at,worker_id,lease_until,spec_json,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		j.ID, j.Name, j.Mode, j.CIDRs, j.Ports, j.PluginIDs, boolInt(j.CheckOnly), j.MaxExploitAttempts, j.CredentialProfile, j.Concurrency, j.State, j.Stats, j.CreatedBy, j.CreatedAt, nullInt(j.FinishedAt), j.WorkerID, j.LeaseUntil, j.SpecJSON, j.UpdatedAt)
	if err != nil {
		if isUniqueErr(err) {
			return nil, fmt.Errorf("%w: job id exists", ErrConflict)
		}
		return nil, fmt.Errorf("store: create propagation job: %w", err)
	}
	return s.GetPropagationJob(ctx, j.ID)
}

func nullInt(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}

const propagationJobCols = `id,name,mode,cidrs,ports,plugin_ids,check_only,max_exploit_attempts,COALESCE(credential_profile,''),concurrency,state,stats,created_by,created_at,COALESCE(finished_at,0),worker_id,COALESCE(lease_id,''),lease_until,spec_json,updated_at`

func scanPropagationJob(sc interface{ Scan(dest ...any) error }) (*PropagationJob, error) {
	var j PropagationJob
	var checkOnly int
	var finished int64
	if err := sc.Scan(&j.ID, &j.Name, &j.Mode, &j.CIDRs, &j.Ports, &j.PluginIDs, &checkOnly, &j.MaxExploitAttempts, &j.CredentialProfile, &j.Concurrency, &j.State, &j.Stats, &j.CreatedBy, &j.CreatedAt, &finished, &j.WorkerID, &j.LeaseID, &j.LeaseUntil, &j.SpecJSON, &j.UpdatedAt); err != nil {
		return nil, err
	}
	j.CheckOnly = checkOnly != 0
	j.FinishedAt = finished
	return &j, nil
}

func (s *Store) GetPropagationJob(ctx context.Context, id string) (*PropagationJob, error) {
	j, err := scanPropagationJob(s.db.QueryRowContext(ctx, `SELECT `+propagationJobCols+` FROM propagation_jobs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get propagation job: %w", err)
	}
	return j, nil
}

func (s *Store) ListPropagationJobs(ctx context.Context, limit int) ([]PropagationJob, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+propagationJobCols+` FROM propagation_jobs ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list propagation jobs: %w", err)
	}
	defer rows.Close()
	var out []PropagationJob
	for rows.Next() {
		j, err := scanPropagationJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *j)
	}
	return out, rows.Err()
}

// HasActivePropagationJob reports whether a pending/running job exists for
// mode (optionally restricted to a name prefix). Used by the lab autopilot
// scheduler to avoid queueing duplicate pipeline jobs.
func (s *Store) HasActivePropagationJob(ctx context.Context, mode, namePrefix string) (bool, error) {
	query := `SELECT 1 FROM propagation_jobs WHERE state IN ('pending','running') AND mode=?`
	args := []any{mode}
	if namePrefix != "" {
		query += ` AND name LIKE ?`
		args = append(args, namePrefix+"%")
	}
	query += ` LIMIT 1`
	var one int
	err := s.db.QueryRowContext(ctx, query, args...).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: active propagation job: %w", err)
	}
	return true, nil
}

// ExpireStalePropagationJobs marks stuck pending/running jobs as expired so a
// crashed worker or bad job cannot block the autopilot pipeline forever.
func (s *Store) ExpireStalePropagationJobs(ctx context.Context, now, pendingBefore, runningLeaseBefore int64) (int64, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE propagation_jobs
		SET state='expired', finished_at=?, updated_at=?, lease_until=0, lease_id=''
		WHERE (state='pending' AND created_at < ?)
		   OR (state='running' AND lease_until > 0 AND lease_until < ?)`, now, now, pendingBefore, runningLeaseBefore)
	if err != nil {
		return 0, fmt.Errorf("store: expire stale propagation jobs: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// ExpireStaleAutopilotJobs is the scoped variant used by the autopilot
// scheduler: only jobs created by that pipeline (created_by + mode + name
// prefix) are expired, so operator-created pending jobs are never touched.
// Running autopilot jobs whose lease already expired are reclaimed immediately
// (no extra stale window); pending jobs expire only after pendingBefore.
func (s *Store) ExpireStaleAutopilotJobs(ctx context.Context, createdBy, mode, namePrefix string, now, pendingBefore int64) (int64, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE propagation_jobs
		SET state='expired', finished_at=?, updated_at=?, lease_until=0, lease_id=''
		WHERE created_by=? AND mode=? AND name LIKE ?
		  AND ((state='pending' AND created_at < ?)
		    OR (state='running' AND lease_until > 0 AND lease_until < ?))`,
		now, now, createdBy, mode, namePrefix+"-%", pendingBefore, now)
	if err != nil {
		return 0, fmt.Errorf("store: expire stale autopilot jobs: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// LeasePropagationJob atomically leases the oldest pending or expired-running
// job to workerID until now+leaseDuration. Returns ErrNotFound if none.
func (s *Store) LeasePropagationJob(ctx context.Context, workerID string, now int64, leaseDuration time.Duration) (*PropagationJob, error) {
	if workerID == "" {
		return nil, fmt.Errorf("%w: worker id required", ErrInvalid)
	}
	if now == 0 {
		now = time.Now().Unix()
	}
	if leaseDuration <= 0 {
		leaseDuration = 2 * time.Minute
	}
	leaseUntil := now + int64(leaseDuration.Seconds())
	lb := make([]byte, 12)
	if _, err := rand.Read(lb); err != nil {
		return nil, fmt.Errorf("store: generate lease id: %w", err)
	}
	leaseID := hex.EncodeToString(lb)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var id string
	err = tx.QueryRowContext(ctx, `SELECT id FROM propagation_jobs WHERE state='pending' OR (state='running' AND lease_until < ? AND lease_until > 0) ORDER BY created_at ASC LIMIT 1`, now).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: select propagation job: %w", err)
	}
	res, err := tx.ExecContext(ctx, `UPDATE propagation_jobs SET state='running', worker_id=?, lease_id=?, lease_until=?, updated_at=? WHERE id=? AND (state='pending' OR (state='running' AND lease_until < ?))`, workerID, leaseID, leaseUntil, now, id, now)
	if err != nil {
		return nil, fmt.Errorf("store: lease propagation job: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrConflict
	}
	j, err := scanPropagationJob(tx.QueryRowContext(ctx, `SELECT `+propagationJobCols+` FROM propagation_jobs WHERE id=?`, id))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return j, nil
}

// HeartbeatPropagationJob extends a running job's lease for its owning worker.
func (s *Store) HeartbeatPropagationJob(ctx context.Context, id, workerID string, leaseUntil, now int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE propagation_jobs SET lease_until=?, updated_at=? WHERE id=? AND worker_id=? AND state='running'`, leaseUntil, now, id, workerID)
	if err != nil {
		return fmt.Errorf("store: heartbeat propagation job: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrConflict
	}
	return nil
}

// HeartbeatPropagationJobLease is the fenced heartbeat: the caller must still
// own the exact lease_id issued at claim time.
func (s *Store) HeartbeatPropagationJobLease(ctx context.Context, id, workerID, leaseID string, leaseUntil, now int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE propagation_jobs SET lease_until=?, updated_at=? WHERE id=? AND worker_id=? AND lease_id=? AND state='running'`, leaseUntil, now, id, workerID, leaseID)
	if err != nil {
		return fmt.Errorf("store: heartbeat propagation job: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrConflict
	}
	return nil
}

// UpdatePropagationJobProgress stores worker stats and optionally completes the job.
func (s *Store) UpdatePropagationJobProgress(ctx context.Context, id, workerID, statsJSON string, final bool, now int64) error {
	if now == 0 {
		now = time.Now().Unix()
	}
	if statsJSON == "" {
		statsJSON = "{}"
	}
	if final {
		res, err := s.db.ExecContext(ctx, `UPDATE propagation_jobs SET stats=?, state='completed', finished_at=?, updated_at=?, lease_until=0 WHERE id=? AND worker_id=? AND state='running'`, statsJSON, now, now, id, workerID)
		if err != nil {
			return fmt.Errorf("store: complete propagation job: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrConflict
		}
		return nil
	}
	res, err := s.db.ExecContext(ctx, `UPDATE propagation_jobs SET stats=?, updated_at=? WHERE id=? AND worker_id=? AND state='running'`, statsJSON, now, id, workerID)
	if err != nil {
		return fmt.Errorf("store: update propagation job: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrConflict
	}
	return nil
}

// UpdatePropagationJobProgressLease is the fenced progress/final update.
func (s *Store) UpdatePropagationJobProgressLease(ctx context.Context, id, workerID, leaseID, statsJSON string, final bool, now int64) error {
	if now == 0 {
		now = time.Now().Unix()
	}
	if statsJSON == "" {
		statsJSON = "{}"
	}
	if final {
		res, err := s.db.ExecContext(ctx, `UPDATE propagation_jobs SET stats=?, state='completed', finished_at=?, updated_at=?, lease_until=0, lease_id='' WHERE id=? AND worker_id=? AND lease_id=? AND state='running'`, statsJSON, now, now, id, workerID, leaseID)
		if err != nil {
			return fmt.Errorf("store: complete propagation job: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrConflict
		}
		return nil
	}
	res, err := s.db.ExecContext(ctx, `UPDATE propagation_jobs SET stats=?, updated_at=? WHERE id=? AND worker_id=? AND lease_id=? AND state='running'`, statsJSON, now, id, workerID, leaseID)
	if err != nil {
		return fmt.Errorf("store: update propagation job: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrConflict
	}
	return nil
}

// ---------- assets ----------

type Asset struct {
	ID          int64
	Address     string
	Port        int
	Protocol    string
	Fingerprint string
	Status      string
	FirstSeen   int64
	LastSeen    int64
	JobID       string
	AgentID     string
}

func (s *Store) UpsertAsset(ctx context.Context, a Asset) (*Asset, error) {
	if a.Address == "" || a.Port < 1 || a.Port > 65535 || a.Status == "" {
		return nil, fmt.Errorf("%w: asset address/port/status required", ErrInvalid)
	}
	if a.Protocol == "" {
		a.Protocol = "tcp"
	}
	if a.Fingerprint == "" {
		a.Fingerprint = "{}"
	}
	now := time.Now().Unix()
	if a.FirstSeen == 0 {
		a.FirstSeen = now
	}
	if a.LastSeen == 0 {
		a.LastSeen = now
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO assets(address,port,protocol,fingerprint,status,first_seen,last_seen,job_id,agent_id)
		VALUES(?,?,?,?,?,?,?,?,?)
		ON CONFLICT(address,port) DO UPDATE SET
		  protocol=excluded.protocol, fingerprint=excluded.fingerprint,
		  status=CASE WHEN assets.status='online' AND excluded.status NOT IN ('online','offline') THEN assets.status ELSE excluded.status END,
		  last_seen=excluded.last_seen,
		  job_id=CASE WHEN excluded.job_id<>'' THEN excluded.job_id ELSE assets.job_id END,
		  agent_id=CASE WHEN excluded.agent_id<>'' THEN excluded.agent_id ELSE assets.agent_id END`,
		a.Address, a.Port, a.Protocol, a.Fingerprint, a.Status, a.FirstSeen, a.LastSeen, nilIfEmpty(a.JobID), nilIfEmpty(a.AgentID))
	if err != nil {
		return nil, fmt.Errorf("store: upsert asset: %w", err)
	}
	return s.GetAsset(ctx, a.Address, a.Port)
}

const assetCols = `id,address,port,protocol,fingerprint,status,first_seen,last_seen,COALESCE(job_id,''),COALESCE(agent_id,'')`

func scanAsset(sc interface{ Scan(dest ...any) error }) (*Asset, error) {
	var a Asset
	if err := sc.Scan(&a.ID, &a.Address, &a.Port, &a.Protocol, &a.Fingerprint, &a.Status, &a.FirstSeen, &a.LastSeen, &a.JobID, &a.AgentID); err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) GetAsset(ctx context.Context, address string, port int) (*Asset, error) {
	a, err := scanAsset(s.db.QueryRowContext(ctx, `SELECT `+assetCols+` FROM assets WHERE address=? AND port=?`, address, port))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get asset: %w", err)
	}
	return a, nil
}

func (s *Store) ListAssets(ctx context.Context, limit int) ([]Asset, error) {
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+assetCols+` FROM assets ORDER BY last_seen DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list assets: %w", err)
	}
	defer rows.Close()
	var out []Asset
	for rows.Next() {
		a, err := scanAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// MarkAssetsOnlineByIP marks delivered assets at address as online for agentID.
func (s *Store) MarkAssetsOnlineByIP(ctx context.Context, address, agentID string, now int64) (int64, error) {
	if address == "" || agentID == "" {
		return 0, fmt.Errorf("%w: address and agent id required", ErrInvalid)
	}
	if now == 0 {
		now = time.Now().Unix()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE assets SET status='online', agent_id=?, last_seen=? WHERE address=? AND status IN ('delivered','delivered_no_callback')`, agentID, now, address)
	if err != nil {
		return 0, fmt.Errorf("store: mark assets online: %w", err)
	}
	return res.RowsAffected()
}

// ---------- exploit findings ----------

type ExploitFinding struct {
	ID            int64
	AssetID       int64
	JobID         string
	PluginID      string
	CVE           string
	CheckStatus   string
	ExploitStatus string
	Evidence      string
	ErrorClass    string
	CreatedAt     int64
	UpdatedAt     int64
}

func (s *Store) UpsertExploitFinding(ctx context.Context, f ExploitFinding) error {
	if f.AssetID == 0 || f.PluginID == "" || f.CheckStatus == "" {
		return fmt.Errorf("%w: asset_id/plugin_id/check_status required", ErrInvalid)
	}
	if f.ExploitStatus == "" {
		f.ExploitStatus = "not_attempted"
	}
	now := time.Now().Unix()
	_, err := s.db.ExecContext(ctx, `INSERT INTO exploit_findings(asset_id,job_id,plugin_id,cve,check_status,exploit_status,evidence,error_class,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(asset_id,plugin_id,job_id) DO UPDATE SET cve=excluded.cve, check_status=excluded.check_status, exploit_status=excluded.exploit_status, evidence=excluded.evidence, error_class=excluded.error_class, updated_at=excluded.updated_at`,
		f.AssetID, nilIfEmpty(f.JobID), f.PluginID, nilIfEmpty(f.CVE), f.CheckStatus, f.ExploitStatus, nilIfEmpty(f.Evidence), nilIfEmpty(f.ErrorClass), now, now)
	if err != nil {
		return fmt.Errorf("store: upsert exploit finding: %w", err)
	}
	return nil
}

func (s *Store) ListExploitFindings(ctx context.Context, jobID string, limit int) ([]ExploitFinding, error) {
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	query := `SELECT id,asset_id,COALESCE(job_id,''),plugin_id,COALESCE(cve,''),check_status,exploit_status,COALESCE(evidence,''),COALESCE(error_class,''),created_at,updated_at FROM exploit_findings`
	args := []any{}
	if jobID != "" {
		query += ` WHERE job_id=?`
		args = append(args, jobID)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list exploit findings: %w", err)
	}
	defer rows.Close()
	var out []ExploitFinding
	for rows.Next() {
		var f ExploitFinding
		if err := rows.Scan(&f.ID, &f.AssetID, &f.JobID, &f.PluginID, &f.CVE, &f.CheckStatus, &f.ExploitStatus, &f.Evidence, &f.ErrorClass, &f.CreatedAt, &f.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}
