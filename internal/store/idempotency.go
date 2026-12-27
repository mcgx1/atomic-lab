package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// IdempotencyRecord stores a completed 2xx response for a POST request key.
type IdempotencyRecord struct {
	Key       string
	Method    string
	Path      string
	Status    int
	Body      []byte
	CreatedAt int64
}

// GetIdempotency returns a stored response or ErrNotFound. If the key is known
// but method/path differ, ErrConflict is returned to prevent key reuse across
// different operations.
func (s *Store) GetIdempotency(ctx context.Context, key, method, path string) (*IdempotencyRecord, error) {
	var rec IdempotencyRecord
	err := s.db.QueryRowContext(ctx, `SELECT key,method,path,status,body,created_at FROM idempotency_keys WHERE key=?`, key).
		Scan(&rec.Key, &rec.Method, &rec.Path, &rec.Status, &rec.Body, &rec.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get idempotency: %w", err)
	}
	if rec.Method != method || rec.Path != path {
		return nil, fmt.Errorf("%w: idempotency key reused with different method/path", ErrConflict)
	}
	return &rec, nil
}

// PutIdempotency stores a response record (last write wins for the same key).
func (s *Store) PutIdempotency(ctx context.Context, rec IdempotencyRecord) error {
	if rec.Key == "" || rec.Method == "" || rec.Path == "" || rec.Status < 100 || rec.Status > 599 {
		return fmt.Errorf("%w: invalid idempotency record", ErrInvalid)
	}
	if rec.CreatedAt == 0 {
		rec.CreatedAt = time.Now().Unix()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO idempotency_keys(key,method,path,status,body,created_at) VALUES(?,?,?,?,?,?)
		ON CONFLICT(key) DO UPDATE SET method=excluded.method,path=excluded.path,status=excluded.status,body=excluded.body,created_at=excluded.created_at`,
		rec.Key, rec.Method, rec.Path, rec.Status, rec.Body, rec.CreatedAt)
	if err != nil {
		return fmt.Errorf("store: put idempotency: %w", err)
	}
	return nil
}

// CleanupIdempotency deletes records older than olderThanUnix.
func (s *Store) CleanupIdempotency(ctx context.Context, olderThanUnix int64) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM idempotency_keys WHERE created_at < ?`, olderThanUnix)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup idempotency: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}
