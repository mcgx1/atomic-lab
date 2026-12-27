package store

import (
	"context"
	"fmt"
)

// MetricsSnapshot is an SQL-aggregated, bounded-cost snapshot for /metrics.
type MetricsSnapshot struct {
	AgentsByState  map[string]int64
	TasksByState   map[string]int64
	JobsByState    map[string]int64
	AssetsByStatus map[string]int64
	FindingsTotal  int64
}

func (s *Store) groupCount(ctx context.Context, query string) (map[string]int64, error) {
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]int64)
	for rows.Next() {
		var key string
		var n int64
		if err := rows.Scan(&key, &n); err != nil {
			return nil, err
		}
		out[key] = n
	}
	return out, rows.Err()
}

// SnapshotMetrics computes state/status counts with SQL GROUP BY queries so
// the result does not depend on List* pagination caps and does not load rows.
func (s *Store) SnapshotMetrics(ctx context.Context) (*MetricsSnapshot, error) {
	m := &MetricsSnapshot{}
	var err error
	if m.AgentsByState, err = s.groupCount(ctx, `SELECT state, COUNT(*) FROM agents GROUP BY state`); err != nil {
		return nil, fmt.Errorf("store: metrics agents: %w", err)
	}
	if m.TasksByState, err = s.groupCount(ctx, `SELECT state, COUNT(*) FROM tasks GROUP BY state`); err != nil {
		return nil, fmt.Errorf("store: metrics tasks: %w", err)
	}
	if m.JobsByState, err = s.groupCount(ctx, `SELECT state, COUNT(*) FROM propagation_jobs GROUP BY state`); err != nil {
		return nil, fmt.Errorf("store: metrics jobs: %w", err)
	}
	if m.AssetsByStatus, err = s.groupCount(ctx, `SELECT status, COUNT(*) FROM assets GROUP BY status`); err != nil {
		return nil, fmt.Errorf("store: metrics assets: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM exploit_findings`).Scan(&m.FindingsTotal); err != nil {
		return nil, fmt.Errorf("store: metrics findings: %w", err)
	}
	return m, nil
}
