// Package store implements persistence for Atomic-Lab C2 using pure-Go SQLite.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound            = errors.New("store: not found")
	ErrConflict            = errors.New("store: conflict")
	ErrInvalid             = errors.New("store: invalid argument")
	ErrEnrollmentExhausted = errors.New("store: enrollment exhausted or expired")
)

// Store wraps a single SQLite database connection pool.
type Store struct {
	db   *sql.DB
	path string
}

// Open opens (and creates parent directories for) a SQLite database.
func Open(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: empty database path", ErrInvalid)
	}
	if path != ":memory:" {
		dir := filepath.Dir(path)
		if dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("store: mkdir: %w", err)
			}
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	// SQLite performs best with a single writer; serialising here also avoids
	// SQLITE_BUSY storms from the C2's concurrent goroutines.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA synchronous=NORMAL;",
	} {
		if _, err := db.Exec(pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("store: %s: %w", pragma, err)
		}
	}
	return &Store{db: db, path: path}, nil
}

// Close closes the database.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	// On a clean shutdown, checkpoint and truncate the WAL so the main database
	// file is self-contained and the -wal sidecar does not keep growing across
	// restarts. Errors are ignored (memory DBs/read-only handles may not support it).
	_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return s.db.Close()
}

// DB exposes the underlying handle for tests/diagnostics. Callers should
// prefer the typed methods.
func (s *Store) DB() *sql.DB { return s.db }

// Migrate applies pending schema migrations transactionally.
func (s *Store) Migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		return fmt.Errorf("store: create migrations table: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT version FROM schema_migrations ORDER BY version`)
	if err != nil {
		return fmt.Errorf("store: read migrations: %w", err)
	}
	current := map[int]bool{}
	maxSeen := 0
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return err
		}
		current[v] = true
		if v > maxSeen {
			maxSeen = v
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if maxSeen > len(migrations) {
		return fmt.Errorf("store: database schema version %d is newer than this binary supports (%d); refusing to open", maxSeen, len(migrations))
	}
	for i, mig := range migrations {
		version := i + 1
		if current[version] {
			continue
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("store: begin migration %d: %w", version, err)
		}
		if _, err := tx.ExecContext(ctx, mig); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("store: migration %d: %w", version, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, version, time.Now().Unix()); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("store: record migration %d: %w", version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: commit migration %d: %w", version, err)
		}
	}
	return nil
}

// ---------- users ----------

type User struct {
	ID             int64
	Username       string
	PasswordHash   string
	Role           string
	TOTPSecretEnc  []byte
	Disabled       bool
	FailedAttempts int
	LockedUntil    int64
	CreatedAt      int64
	UpdatedAt      int64
}

type CreateUserParams struct {
	Username      string
	PasswordHash  string
	Role          string
	TOTPSecretEnc []byte
	Disabled      bool
	LockedUntil   int64
	CreatedAt     int64
	UpdatedAt     int64
}

func validRole(role string) bool {
	return role == "admin" || role == "operator" || role == "viewer"
}

func isUniqueErr(err error) bool {
	return err != nil && strings.Contains(strings.ToUpper(err.Error()), "UNIQUE")
}

// CreateUser inserts a hashed user. PasswordHash is never a plaintext password.
func (s *Store) CreateUser(ctx context.Context, p CreateUserParams) (*User, error) {
	if strings.TrimSpace(p.Username) == "" || p.PasswordHash == "" {
		return nil, fmt.Errorf("%w: username/password hash required", ErrInvalid)
	}
	if !validRole(p.Role) {
		return nil, fmt.Errorf("%w: invalid role %q", ErrInvalid, p.Role)
	}
	now := time.Now().Unix()
	if p.CreatedAt == 0 {
		p.CreatedAt = now
	}
	if p.UpdatedAt == 0 {
		p.UpdatedAt = now
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO users(username,password_hash,role,totp_secret_enc,disabled,failed_attempts,locked_until,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?)`, p.Username, p.PasswordHash, p.Role, p.TOTPSecretEnc, boolInt(p.Disabled), 0, p.LockedUntil, p.CreatedAt, p.UpdatedAt)
	if err != nil {
		if isUniqueErr(err) {
			return nil, fmt.Errorf("%w: username already exists", ErrConflict)
		}
		return nil, fmt.Errorf("store: create user: %w", err)
	}
	return s.GetUserByUsername(ctx, p.Username)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

const userCols = `id, username, password_hash, role, totp_secret_enc, disabled, failed_attempts, locked_until, created_at, updated_at`

func scanUser(sc interface {
	Scan(dest ...any) error
}) (*User, error) {
	var u User
	var disabled int
	var totp []byte
	err := sc.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &totp, &disabled, &u.FailedAttempts, &u.LockedUntil, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	u.Disabled = disabled != 0
	u.TOTPSecretEnc = totp
	return &u, nil
}

func (s *Store) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE username = ?`, username))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get user: %w", err)
	}
	return u, nil
}

func (s *Store) GetUserByID(ctx context.Context, id int64) (*User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get user: %w", err)
	}
	return u, nil
}

func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("store: list users: %w", err)
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

// UpdateUserLoginState persists failure counters and lockout expiry.
func (s *Store) UpdateUserLoginState(ctx context.Context, username string, failedAttempts int, lockedUntil int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET failed_attempts=?, locked_until=?, updated_at=? WHERE username=?`, failedAttempts, lockedUntil, time.Now().Unix(), username)
	if err != nil {
		return fmt.Errorf("store: update login state: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ResetUserLoginFailures clears failed attempts and lockout.
func (s *Store) ResetUserLoginFailures(ctx context.Context, username string) error {
	return s.UpdateUserLoginState(ctx, username, 0, 0)
}

// UpdateUserPasswordHash replaces a user's Argon2id hash and clears failures.
func (s *Store) UpdateUserPasswordHash(ctx context.Context, username, passwordHash string) error {
	if passwordHash == "" {
		return fmt.Errorf("%w: password hash required", ErrInvalid)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE users SET password_hash=?, failed_attempts=0, locked_until=0, updated_at=? WHERE username=?`, passwordHash, time.Now().Unix(), username)
	if err != nil {
		return fmt.Errorf("store: update password hash: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetUserDisabled enables or disables a user.
func (s *Store) SetUserDisabled(ctx context.Context, username string, disabled bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var role string
	var currentlyDisabled int
	err = tx.QueryRowContext(ctx, `SELECT role, disabled FROM users WHERE username=?`, username).Scan(&role, &currentlyDisabled)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if disabled && role == "admin" && currentlyDisabled == 0 {
		var admins int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0`).Scan(&admins); err != nil {
			return err
		}
		if admins <= 1 {
			return fmt.Errorf("%w: cannot disable the last enabled admin", ErrConflict)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET disabled=?, updated_at=? WHERE username=?`, boolInt(disabled), time.Now().Unix(), username); err != nil {
		return fmt.Errorf("store: set user disabled: %w", err)
	}
	return tx.Commit()
}

// SetUserRole changes a user's role while refusing to remove the last enabled admin.
func (s *Store) SetUserRole(ctx context.Context, username, role string) error {
	if !validRole(role) {
		return fmt.Errorf("%w: invalid role %q", ErrInvalid, role)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var targetRole string
	var disabled int
	err = tx.QueryRowContext(ctx, `SELECT role, disabled FROM users WHERE username=?`, username).Scan(&targetRole, &disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if targetRole == "admin" && role != "admin" && disabled == 0 {
		var admins int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0`).Scan(&admins); err != nil {
			return err
		}
		if admins <= 1 {
			return fmt.Errorf("%w: cannot demote the last enabled admin", ErrConflict)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET role=?, updated_at=? WHERE username=?`, role, time.Now().Unix(), username); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteUser removes a user while refusing to delete the last enabled admin.
func (s *Store) DeleteUser(ctx context.Context, username string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var targetRole string
	var disabled int
	err = tx.QueryRowContext(ctx, `SELECT role, disabled FROM users WHERE username=?`, username).Scan(&targetRole, &disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if targetRole == "admin" && disabled == 0 {
		var admins int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0`).Scan(&admins); err != nil {
			return err
		}
		if admins <= 1 {
			return fmt.Errorf("%w: cannot delete the last enabled admin", ErrConflict)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM users WHERE username=?`, username); err != nil {
		return err
	}
	return tx.Commit()
}

// ListAPITokens returns recent API tokens (metadata only, no plaintext).
func (s *Store) ListAPITokens(ctx context.Context, limit int) ([]APIToken, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+apiTokenCols+` FROM api_tokens ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list api tokens: %w", err)
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		t, err := scanAPIToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// ---------- API tokens ----------

type APIToken struct {
	ID        int64
	Name      string
	TokenHash string
	Scopes    string
	ExpiresAt int64
	RevokedAt int64
	CreatedBy string
	CreatedAt int64
}

// CreateAPIToken stores only the token hash.
func (s *Store) CreateAPIToken(ctx context.Context, name, tokenHash, scopes string, expiresAt int64, createdBy string) (*APIToken, error) {
	if name == "" || tokenHash == "" || scopes == "" || expiresAt <= 0 || createdBy == "" {
		return nil, fmt.Errorf("%w: name/tokenHash/scopes/expiresAt/createdBy required", ErrInvalid)
	}
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx, `INSERT INTO api_tokens(name,token_hash,scopes,expires_at,created_by,created_at) VALUES(?,?,?,?,?,?)`, name, tokenHash, scopes, expiresAt, createdBy, now)
	if err != nil {
		if isUniqueErr(err) {
			return nil, fmt.Errorf("%w: token hash exists", ErrConflict)
		}
		return nil, fmt.Errorf("store: create api token: %w", err)
	}
	id, _ := res.LastInsertId()
	return s.GetAPITokenByID(ctx, id)
}

func scanAPIToken(sc interface{ Scan(dest ...any) error }) (*APIToken, error) {
	var t APIToken
	var revoked sql.NullInt64
	if err := sc.Scan(&t.ID, &t.Name, &t.TokenHash, &t.Scopes, &t.ExpiresAt, &revoked, &t.CreatedBy, &t.CreatedAt); err != nil {
		return nil, err
	}
	if revoked.Valid {
		t.RevokedAt = revoked.Int64
	}
	return &t, nil
}

const apiTokenCols = `id,name,token_hash,scopes,expires_at,revoked_at,created_by,created_at`

func (s *Store) GetAPITokenByID(ctx context.Context, id int64) (*APIToken, error) {
	t, err := scanAPIToken(s.db.QueryRowContext(ctx, `SELECT `+apiTokenCols+` FROM api_tokens WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get api token: %w", err)
	}
	return t, nil
}

func (s *Store) GetAPITokenByHash(ctx context.Context, hash string) (*APIToken, error) {
	t, err := scanAPIToken(s.db.QueryRowContext(ctx, `SELECT `+apiTokenCols+` FROM api_tokens WHERE token_hash=?`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get api token: %w", err)
	}
	return t, nil
}

func (s *Store) RevokeAPIToken(ctx context.Context, id int64, at int64) error {
	if at == 0 {
		at = time.Now().Unix()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE api_tokens SET revoked_at=? WHERE id=? AND revoked_at IS NULL`, at, id)
	if err != nil {
		return fmt.Errorf("store: revoke api token: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------- agent enrollments ----------

type Enrollment struct {
	ID           int64
	EnrollmentID string
	Name         string
	TokenHash    string
	MaxUses      int
	Uses         int
	ExpiresAt    int64
	RevokedAt    int64
	CreatedBy    string
	CreatedAt    int64
}

// CreateEnrollment creates a campaign enrollment token record. Only TokenHash
// is stored; the caller keeps the plaintext token in memory/config.
func (s *Store) CreateEnrollment(ctx context.Context, name, tokenHash string, maxUses int, expiresAt int64, createdBy string) (*Enrollment, error) {
	if name == "" || tokenHash == "" || createdBy == "" || maxUses <= 0 || expiresAt <= 0 {
		return nil, fmt.Errorf("%w: invalid enrollment parameters", ErrInvalid)
	}
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("store: enrollment id: %w", err)
	}
	publicID := "enr_" + hex.EncodeToString(raw)
	now := time.Now().Unix()
	_, err := s.db.ExecContext(ctx, `INSERT INTO agent_enrollments(enrollment_id,name,token_hash,max_uses,uses,expires_at,created_by,created_at) VALUES(?,?,?,?,0,?,?,?)`,
		publicID, name, tokenHash, maxUses, expiresAt, createdBy, now)
	if err != nil {
		if isUniqueErr(err) {
			return nil, fmt.Errorf("%w: token hash exists", ErrConflict)
		}
		return nil, fmt.Errorf("store: create enrollment: %w", err)
	}
	return s.GetEnrollmentByID(ctx, publicID)
}

const enrollmentCols = `id,enrollment_id,name,token_hash,max_uses,uses,expires_at,revoked_at,created_by,created_at`

func scanEnrollment(sc interface{ Scan(dest ...any) error }) (*Enrollment, error) {
	var e Enrollment
	var revoked sql.NullInt64
	if err := sc.Scan(&e.ID, &e.EnrollmentID, &e.Name, &e.TokenHash, &e.MaxUses, &e.Uses, &e.ExpiresAt, &revoked, &e.CreatedBy, &e.CreatedAt); err != nil {
		return nil, err
	}
	if revoked.Valid {
		e.RevokedAt = revoked.Int64
	}
	return &e, nil
}

func (s *Store) GetEnrollmentByID(ctx context.Context, enrollmentID string) (*Enrollment, error) {
	e, err := scanEnrollment(s.db.QueryRowContext(ctx, `SELECT `+enrollmentCols+` FROM agent_enrollments WHERE enrollment_id=?`, enrollmentID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get enrollment: %w", err)
	}
	return e, nil
}

func (s *Store) GetEnrollmentByTokenHash(ctx context.Context, tokenHash string) (*Enrollment, error) {
	e, err := scanEnrollment(s.db.QueryRowContext(ctx, `SELECT `+enrollmentCols+` FROM agent_enrollments WHERE token_hash=?`, tokenHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get enrollment: %w", err)
	}
	return e, nil
}

// ConsumeEnrollment atomically increments the use count if the enrollment is
// active, unexpired and has capacity. It returns ErrEnrollmentExhausted
// otherwise (including not-found, to avoid token enumeration).
func (s *Store) ConsumeEnrollment(ctx context.Context, enrollmentID string, now int64) (*Enrollment, error) {
	if now == 0 {
		now = time.Now().Unix()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE agent_enrollments SET uses=uses+1 WHERE enrollment_id=? AND revoked_at IS NULL AND expires_at > ? AND uses < max_uses`, enrollmentID, now)
	if err != nil {
		return nil, fmt.Errorf("store: consume enrollment: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return nil, ErrEnrollmentExhausted
	}
	e, err := scanEnrollment(tx.QueryRowContext(ctx, `SELECT `+enrollmentCols+` FROM agent_enrollments WHERE enrollment_id=?`, enrollmentID))
	if err != nil {
		return nil, fmt.Errorf("store: read consumed enrollment: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return e, nil
}

// ---------- agents ----------

type Agent struct {
	AgentID        string
	EnrollID       string
	Arch           string
	OS             string
	Kernel         string
	AgentVersion   string
	SourceIP       string
	State          string
	FirstSeen      int64
	LastSeen       int64
	DisconnectedAt int64
	Labels         string
	PublicKey      []byte
	// Caps is the capability list advertised by the agent in HELLO.caps
	// (task type names plus protocol capabilities such as task_lease_v1).
	Caps []string
}

// UpsertAgent inserts or refreshes an agent record.
func (s *Store) UpsertAgent(ctx context.Context, a Agent) error {
	if a.AgentID == "" || a.Arch == "" || a.AgentVersion == "" {
		return fmt.Errorf("%w: agent_id/arch/agent_version required", ErrInvalid)
	}
	now := time.Now().Unix()
	if a.FirstSeen == 0 {
		a.FirstSeen = now
	}
	if a.LastSeen == 0 {
		a.LastSeen = now
	}
	if a.State == "" {
		a.State = "online"
	}
	if a.Labels == "" {
		a.Labels = "{}"
	}
	capsJSON := "[]"
	if len(a.Caps) > 0 {
		if b, err := json.Marshal(a.Caps); err == nil {
			capsJSON = string(b)
		}
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO agents(agent_id,enroll_id,arch,os,kernel,agent_version,source_ip,state,first_seen,last_seen,disconnected_at,labels,public_key,capabilities)
		VALUES(?,?,?,?,?,?,?,?,?,?,NULL,?,?,?)
		ON CONFLICT(agent_id) DO UPDATE SET
		  enroll_id=excluded.enroll_id, arch=excluded.arch, os=excluded.os, kernel=excluded.kernel,
		  agent_version=excluded.agent_version, source_ip=excluded.source_ip, state=excluded.state,
		  last_seen=excluded.last_seen, disconnected_at=NULL, labels=excluded.labels, public_key=excluded.public_key,
		  capabilities=CASE WHEN excluded.capabilities='[]' THEN agents.capabilities ELSE excluded.capabilities END`,
		a.AgentID, a.EnrollID, a.Arch, a.OS, a.Kernel, a.AgentVersion, a.SourceIP, a.State, a.FirstSeen, a.LastSeen, a.Labels, a.PublicKey, capsJSON)
	if err != nil {
		return fmt.Errorf("store: upsert agent: %w", err)
	}
	return nil
}

const agentCols = `agent_id,COALESCE(enroll_id,''),arch,COALESCE(os,''),COALESCE(kernel,''),agent_version,COALESCE(source_ip,''),state,first_seen,last_seen,COALESCE(disconnected_at,0),labels,public_key,COALESCE(capabilities,'[]')`

func scanAgent(sc interface{ Scan(dest ...any) error }) (*Agent, error) {
	var a Agent
	var disconnected int64
	var capsJSON string
	if err := sc.Scan(&a.AgentID, &a.EnrollID, &a.Arch, &a.OS, &a.Kernel, &a.AgentVersion, &a.SourceIP, &a.State, &a.FirstSeen, &a.LastSeen, &disconnected, &a.Labels, &a.PublicKey, &capsJSON); err != nil {
		return nil, err
	}
	a.DisconnectedAt = disconnected
	_ = json.Unmarshal([]byte(capsJSON), &a.Caps)
	return &a, nil
}

func (s *Store) GetAgent(ctx context.Context, agentID string) (*Agent, error) {
	a, err := scanAgent(s.db.QueryRowContext(ctx, `SELECT `+agentCols+` FROM agents WHERE agent_id=?`, agentID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get agent: %w", err)
	}
	return a, nil
}

func (s *Store) ListAgents(ctx context.Context, limit int) ([]Agent, error) {
	if limit <= 0 || limit > 10000 {
		limit = 1000
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+agentCols+` FROM agents ORDER BY last_seen DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list agents: %w", err)
	}
	defer rows.Close()
	var out []Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (s *Store) MarkAgentOffline(ctx context.Context, agentID string, at int64) error {
	if at == 0 {
		at = time.Now().Unix()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE agents SET state='offline', disconnected_at=?, last_seen=last_seen WHERE agent_id=?`, at, agentID)
	if err != nil {
		return fmt.Errorf("store: mark agent offline: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------- tasks ----------

type Task struct {
	ID             string
	Type           string
	Payload        []byte
	State          string
	Priority       int
	TargetSelector string
	CreatedBy      string
	CreatedAt      int64
	UpdatedAt      int64
	ExpiresAt      int64
	Attempts       int
	Result         string
	Error          string
	IdempotencyKey string
}

func (s *Store) CreateTask(ctx context.Context, t Task) (*Task, error) {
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
	_, err := s.db.ExecContext(ctx, `INSERT INTO tasks(id,type,payload,state,priority,target_selector,created_by,created_at,updated_at,expires_at,attempts,result,error,idempotency_key)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, t.ID, t.Type, t.Payload, t.State, t.Priority, t.TargetSelector, t.CreatedBy, t.CreatedAt, t.UpdatedAt, expires, t.Attempts, nilIfEmpty(t.Result), nilIfEmpty(t.Error), t.IdempotencyKey)
	if err != nil {
		if isUniqueErr(err) {
			return nil, fmt.Errorf("%w: task id exists", ErrConflict)
		}
		return nil, fmt.Errorf("store: create task: %w", err)
	}
	return s.GetTask(ctx, t.ID)
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func scanTask(sc interface{ Scan(dest ...any) error }) (*Task, error) {
	var t Task
	var expires sql.NullInt64
	var result, errMsg sql.NullString
	if err := sc.Scan(&t.ID, &t.Type, &t.Payload, &t.State, &t.Priority, &t.TargetSelector, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt, &expires, &t.Attempts, &result, &errMsg, &t.IdempotencyKey); err != nil {
		return nil, err
	}
	if expires.Valid {
		t.ExpiresAt = expires.Int64
	}
	t.Result = result.String
	t.Error = errMsg.String
	return &t, nil
}

const taskCols = `id,type,payload,state,priority,COALESCE(target_selector,''),created_by,created_at,updated_at,expires_at,attempts,result,error,COALESCE(idempotency_key,'')`

func (s *Store) GetTask(ctx context.Context, id string) (*Task, error) {
	t, err := scanTask(s.db.QueryRowContext(ctx, `SELECT `+taskCols+` FROM tasks WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get task: %w", err)
	}
	return t, nil
}

func (s *Store) ListTasks(ctx context.Context, limit int) ([]Task, error) {
	if limit <= 0 || limit > 10000 {
		limit = 500
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+taskCols+` FROM tasks ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list tasks: %w", err)
	}
	defer rows.Close()
	var out []Task
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// UpdateTaskState updates state/result/error and increments attempts when state is assigned/failed.
func (s *Store) UpdateTaskState(ctx context.Context, id, state, result, errMsg string) error {
	if state == "" {
		return fmt.Errorf("%w: state required", ErrInvalid)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE tasks SET state=?, result=?, error=?, updated_at=?, attempts=attempts+CASE WHEN ? IN ('assigned','failed') THEN 1 ELSE 0 END WHERE id=?`,
		state, nilIfEmpty(result), nilIfEmpty(errMsg), time.Now().Unix(), state, id)
	if err != nil {
		return fmt.Errorf("store: update task state: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------- audit ----------

type AuditEntry struct {
	ID        int64
	TS        int64
	Actor     string
	ActorType string
	Action    string
	Target    string
	Result    string
	RequestID string
	SourceIP  string
	Detail    string
}

func (s *Store) AppendAudit(ctx context.Context, e AuditEntry) error {
	if e.TS == 0 {
		e.TS = time.Now().Unix()
	}
	if e.Actor == "" || e.ActorType == "" || e.Action == "" || e.Result == "" {
		return fmt.Errorf("%w: audit actor/actor_type/action/result required", ErrInvalid)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit_log(ts,actor,actor_type,action,target,result,request_id,source_ip,detail) VALUES(?,?,?,?,?,?,?,?,?)`,
		e.TS, e.Actor, e.ActorType, e.Action, nilIfEmpty(e.Target), e.Result, nilIfEmpty(e.RequestID), nilIfEmpty(e.SourceIP), nilIfEmpty(e.Detail))
	if err != nil {
		return fmt.Errorf("store: append audit: %w", err)
	}
	return nil
}

func (s *Store) ListAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 10000 {
		limit = 500
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,ts,actor,actor_type,action,COALESCE(target,''),result,COALESCE(request_id,''),COALESCE(source_ip,''),COALESCE(detail,'') FROM audit_log ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list audit: %w", err)
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.ActorType, &e.Action, &e.Target, &e.Result, &e.RequestID, &e.SourceIP, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
