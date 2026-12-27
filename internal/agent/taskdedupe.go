package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"atomic-lab/internal/protocol"
)

// TaskJournalEnv is the optional environment variable that enables the local
// persistent task-result journal. Its value is the journal file path:
//
//	ATOMIC_LAB_TASK_JOURNAL=/var/lib/atomic-lab/agent-tasks.jsonl
//
// Empty or unset disables the journal (in-memory dedupe only), which keeps the
// default behaviour unchanged for existing deployments and tests. The path
// should be unique to one agent identity: journal keys are not namespaced by
// agent ID, so sharing a journal file between agents could replay another
// agent's result for the same idempotency key.
const TaskJournalEnv = "ATOMIC_LAB_TASK_JOURNAL"

// taskJournalMaxEntries bounds both the in-memory journal index and the number
// of JSON lines kept in the journal file. Oldest entries are evicted first.
const taskJournalMaxEntries = 512

// taskJournalRecord is one JSON line of the journal file.
type taskJournalRecord struct {
	Key    string              `json:"key"`
	TaskID string              `json:"task_id"`
	Result protocol.TaskResult `json:"result"`
}

// taskJournal is a bounded, local, file-backed result log that survives agent
// restarts. It is safe for concurrent use. A nil *taskJournal is a valid,
// disabled journal.
type taskJournal struct {
	mu      sync.Mutex
	path    string
	max     int
	logger  *slog.Logger
	entries map[string]protocol.TaskResult
	order   []string // insertion order of keys in entries (oldest first)
	lines   int      // valid record lines currently present in the file
}

// openTaskJournalFromEnv returns a loaded journal when TaskJournalEnv is set,
// or nil when the feature is disabled. Failures loading a missing or corrupt
// file are logged and never fail agent construction.
func openTaskJournalFromEnv(logger *slog.Logger) *taskJournal {
	path := strings.TrimSpace(os.Getenv(TaskJournalEnv))
	if path == "" {
		return nil
	}
	return loadTaskJournal(path, taskJournalMaxEntries, logger)
}

func loadTaskJournal(path string, maxEntries int, logger *slog.Logger) *taskJournal {
	if logger == nil {
		logger = slog.Default()
	}
	if maxEntries <= 0 {
		maxEntries = taskJournalMaxEntries
	}
	j := &taskJournal{
		path:    path,
		max:     maxEntries,
		logger:  logger,
		entries: make(map[string]protocol.TaskResult),
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		logger.Warn("agent: task journal directory unavailable", "path", path, "err", err)
	}
	dirty := false
	f, err := os.Open(path)
	switch {
	case err == nil:
		r := bufio.NewReader(f)
		for {
			line, readErr := r.ReadBytes('\n')
			if trimmed := bytes.TrimSpace(line); len(trimmed) > 0 {
				rec, ok := decodeTaskJournalRecord(trimmed)
				if !ok {
					// Torn trailing writes or foreign/corrupt lines are skipped;
					// the remaining valid records are still usable.
					dirty = true
				} else {
					j.putLocked(rec.Key, rec.Result)
					j.lines++
				}
			}
			if readErr != nil {
				if !errors.Is(readErr, io.EOF) {
					logger.Warn("agent: task journal read failed", "path", path, "err", readErr)
					dirty = true
				}
				break
			}
		}
		_ = f.Close()
	case errors.Is(err, os.ErrNotExist):
		// First run with the journal enabled: start empty.
	default:
		logger.Warn("agent: task journal open failed", "path", path, "err", err)
	}
	if j.lines > j.max {
		dirty = true
	}
	if dirty {
		j.compactLocked()
	}
	return j
}

func decodeTaskJournalRecord(line []byte) (taskJournalRecord, bool) {
	var rec taskJournalRecord
	if err := json.Unmarshal(line, &rec); err != nil {
		return rec, false
	}
	if rec.Key == "" {
		return rec, false
	}
	if rec.TaskID == "" {
		rec.TaskID = rec.Result.TaskID
	}
	if rec.TaskID == "" {
		return rec, false
	}
	rec.Result.TaskID = rec.TaskID
	return rec, true
}

// putLocked stores a result and evicts the oldest entries beyond the cap.
// The caller must hold j.mu.
func (j *taskJournal) putLocked(key string, result protocol.TaskResult) {
	if _, exists := j.entries[key]; !exists {
		j.order = append(j.order, key)
	}
	j.entries[key] = result
	for len(j.order) > j.max {
		oldest := j.order[0]
		j.order = j.order[1:]
		delete(j.entries, oldest)
	}
}

// lookup returns the journaled result for key, if any. It is safe on a nil
// (disabled) journal.
func (j *taskJournal) lookup(key string) (protocol.TaskResult, bool) {
	if j == nil {
		return protocol.TaskResult{}, false
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	res, ok := j.entries[key]
	return res, ok
}

// record appends a completed result to the journal. The file never holds more
// than max records: once appending would exceed the cap, the journal is
// compacted atomically to the retained entries. Write failures are logged and
// do not affect task result delivery.
func (j *taskJournal) record(key string, result protocol.TaskResult) {
	if j == nil {
		return
	}
	rec := taskJournalRecord{Key: key, TaskID: result.TaskID, Result: result}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.putLocked(key, result)
	if j.lines+1 > j.max {
		j.compactLocked()
		return
	}
	if err := j.appendLocked(rec); err != nil {
		j.logger.Warn("agent: task journal append failed", "path", j.path, "err", err)
		return
	}
	j.lines++
}

// appendLocked appends one JSON line to the journal file. The caller must hold
// j.mu.
func (j *taskJournal) appendLocked(rec taskJournalRecord) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(j.path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(j.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// compactLocked atomically rewrites the journal with the currently retained
// entries (oldest first). The caller must hold j.mu.
func (j *taskJournal) compactLocked() {
	dir := filepath.Dir(j.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		j.logger.Warn("agent: task journal directory unavailable", "path", j.path, "err", err)
		return
	}
	tmp, err := os.CreateTemp(dir, ".task-journal-*.tmp")
	if err != nil {
		j.logger.Warn("agent: task journal compaction failed", "path", j.path, "err", err)
		return
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	w := bufio.NewWriter(tmp)
	for _, key := range j.order {
		res, ok := j.entries[key]
		if !ok {
			continue
		}
		b, err := json.Marshal(taskJournalRecord{Key: key, TaskID: res.TaskID, Result: res})
		if err != nil {
			j.logger.Warn("agent: task journal compaction failed", "path", j.path, "err", err)
			return
		}
		if _, err := w.Write(append(b, '\n')); err != nil {
			j.logger.Warn("agent: task journal compaction failed", "path", j.path, "err", err)
			return
		}
	}
	if err := w.Flush(); err != nil {
		j.logger.Warn("agent: task journal compaction failed", "path", j.path, "err", err)
		return
	}
	if err := tmp.Sync(); err != nil {
		j.logger.Warn("agent: task journal compaction failed", "path", j.path, "err", err)
		return
	}
	if err := tmp.Close(); err != nil {
		j.logger.Warn("agent: task journal compaction failed", "path", j.path, "err", err)
		return
	}
	if err := os.Rename(tmpName, j.path); err != nil {
		j.logger.Warn("agent: task journal compaction failed", "path", j.path, "err", err)
		return
	}
	renamed = true
	j.lines = len(j.order)
}
