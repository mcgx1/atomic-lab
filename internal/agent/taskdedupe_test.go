package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"atomic-lab/internal/protocol"
)

func TestCacheKeyIdempotencyPriorityAndLease(t *testing.T) {
	payloadA := json.RawMessage(`{"n":1}`)
	payloadB := json.RawMessage(`{"n":2}`)
	base := protocol.TaskAssign{TaskID: "task-a", Type: "noop", Payload: payloadA, TTLSeconds: 30, IdempotencyKey: "idem-1"}

	// A non-empty IdempotencyKey is the whole key: TaskID, payload, TTL, lease
	// and type changes all map to the same logical task.
	if got := cacheKey(base); got != "idem:idem-1" {
		t.Fatalf("cacheKey with idempotency key = %q, want %q", got, "idem:idem-1")
	}
	for name, variant := range map[string]protocol.TaskAssign{
		"different TaskID":  {TaskID: "task-b", Type: "noop", Payload: payloadA, TTLSeconds: 30, IdempotencyKey: "idem-1"},
		"different payload": {TaskID: "task-a", Type: "noop", Payload: payloadB, TTLSeconds: 30, IdempotencyKey: "idem-1"},
		"different lease":   {TaskID: "task-a", Type: "noop", Payload: payloadA, TTLSeconds: 30, IdempotencyKey: "idem-1", LeaseID: "lease-2"},
		"different TTL":     {TaskID: "task-a", Type: "noop", Payload: payloadA, TTLSeconds: 60, IdempotencyKey: "idem-1"},
	} {
		if got := cacheKey(variant); got != "idem:idem-1" {
			t.Fatalf("%s: cacheKey = %q, want idem:idem-1", name, got)
		}
	}
	if cacheKey(base) == cacheKey(protocol.TaskAssign{TaskID: "task-a", Type: "noop", Payload: payloadA, TTLSeconds: 30, IdempotencyKey: "idem-2"}) {
		t.Fatal("different idempotency keys collided")
	}

	// Without an IdempotencyKey the legacy TaskID+hash key is used and payload,
	// TTL, type and lease all participate in the hash.
	legacy := protocol.TaskAssign{TaskID: "task-a", Type: "noop", Payload: payloadA, TTLSeconds: 30}
	legacyKey := cacheKey(legacy)
	if !strings.HasPrefix(legacyKey, "task-a:") || legacyKey == "idem:idem-1" {
		t.Fatalf("legacy cacheKey = %q, want task-a:<hash>", legacyKey)
	}
	legacySame := legacy
	if cacheKey(legacySame) != legacyKey {
		t.Fatal("legacy cacheKey is not deterministic")
	}
	legacyOtherPayload := legacy
	legacyOtherPayload.Payload = payloadB
	if cacheKey(legacyOtherPayload) == legacyKey {
		t.Fatal("legacy cacheKey ignored payload changes for the same TaskID")
	}
	legacyOtherTTL := legacy
	legacyOtherTTL.TTLSeconds = 31
	if cacheKey(legacyOtherTTL) == legacyKey {
		t.Fatal("legacy cacheKey ignored TTL changes")
	}
	legacyOtherType := legacy
	legacyOtherType.Type = "ping"
	if cacheKey(legacyOtherType) == legacyKey {
		t.Fatal("legacy cacheKey ignored type changes")
	}
	legacyOtherTask := legacy
	legacyOtherTask.TaskID = "task-b"
	if cacheKey(legacyOtherTask) == legacyKey {
		t.Fatal("legacy cacheKey ignored TaskID changes")
	}

	leasedA := legacy
	leasedA.LeaseID = "lease-A"
	leasedB := legacy
	leasedB.LeaseID = "lease-B"
	if cacheKey(leasedA) == legacyKey {
		t.Fatal("lease-less and leased assignments share a cache key")
	}
	if cacheKey(leasedA) == cacheKey(leasedB) {
		t.Fatal("different LeaseIDs share a cache key")
	}
	if cacheKey(leasedA) != cacheKey(protocol.TaskAssign{TaskID: "task-a", Type: "noop", Payload: payloadA, TTLSeconds: 30, LeaseID: "lease-A"}) {
		t.Fatal("leased cacheKey is not deterministic")
	}
	leaseNoIdem := base
	leaseNoIdem.IdempotencyKey = ""
	leaseNoIdem.LeaseID = "lease-A"
	if cacheKey(leaseNoIdem) != cacheKey(leasedA) {
		t.Fatal("dropping the idempotency key should fall back to the same leased legacy key")
	}
}

func TestTaskJournalDisabledWhenEnvEmpty(t *testing.T) {
	t.Setenv(TaskJournalEnv, "")
	a := newTestAgent(t, Config{})
	if a.journal != nil {
		t.Fatal("journal must be disabled when ATOMIC_LAB_TASK_JOURNAL is empty")
	}
	// A nil journal is a valid no-op implementation.
	if _, ok := a.journal.lookup("anything"); ok {
		t.Fatal("nil journal lookup reported a hit")
	}
	a.journal.record("anything", protocol.TaskResult{TaskID: "t", Status: "ok"})
}

type idemUpdateFixture struct {
	dir  string
	pub  string
	priv ed25519.PrivateKey
	data []byte
	hits int32
	srv  *httptest.Server
}

func newIdemUpdateFixture(t *testing.T) *idemUpdateFixture {
	t.Helper()
	data := []byte("signed-update-for-task-idempotency")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &idemUpdateFixture{dir: t.TempDir(), pub: hex.EncodeToString(pub), priv: priv, data: data}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&f.hits, 1)
		_, _ = w.Write(data)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *idemUpdateFixture) hitCount() int32 { return atomic.LoadInt32(&f.hits) }

func (f *idemUpdateFixture) payload(t *testing.T, filename string) json.RawMessage {
	t.Helper()
	sum := sha256.Sum256(f.data)
	b, err := json.Marshal(map[string]any{
		"url":       f.srv.URL + "/agent",
		"sha256":    hex.EncodeToString(sum[:]),
		"signature": hex.EncodeToString(ed25519.Sign(f.priv, f.data)),
		"filename":  filename,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (f *idemUpdateFixture) newAgent(t *testing.T) *Agent {
	t.Helper()
	return newTestAgent(t, Config{UpdatePublicKeyHex: f.pub, UpdateStagingDir: f.dir})
}

// runIdemHandleTask drives handleTask over a pipe and returns the single
// TASK_RESULT frame it writes, mirroring how a C2 connection consumes results.
func runIdemHandleTask(t *testing.T, a *Agent, task protocol.TaskAssign) protocol.TaskResult {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.handleTask(ctx, serverConn, task)
	}()
	_ = clientConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var res protocol.TaskResult
	for {
		frame, err := protocol.ReadFrame(clientConn, protocol.DefaultMaxPayload)
		if err != nil {
			t.Fatalf("read task result frame: %v", err)
		}
		if frame.Type == protocol.TypeTaskAccept {
			// Lease-fenced agents acknowledge acceptance before running.
			continue
		}
		if frame.Type != protocol.TypeTaskResult {
			t.Fatalf("frame type = %s, want TASK_RESULT", frame.Type)
		}
		if err := protocol.UnmarshalPayload(frame.Payload, &res); err != nil {
			t.Fatalf("decode task result: %v", err)
		}
		break
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("handleTask did not return after sending its result")
	}
	return res
}

func TestHandleTaskIdempotencyKeyReplaysAcrossTaskIDs(t *testing.T) {
	t.Setenv(TaskJournalEnv, "")
	f := newIdemUpdateFixture(t)
	a := f.newAgent(t)
	payload := f.payload(t, "idem-first.bin")

	first := protocol.TaskAssign{TaskID: "task-first", Type: "update", Payload: payload, TTLSeconds: 5, IdempotencyKey: "idem-update-1", LeaseID: "lease-1"}
	res1 := runIdemHandleTask(t, a, first)
	if res1.Status != "ok" || res1.ErrorCode != "" {
		t.Fatalf("first execution failed: %+v output=%s", res1, res1.Output)
	}
	if res1.TaskID != "task-first" || res1.IdempotencyKey != "idem-update-1" || res1.LeaseID != "lease-1" {
		t.Fatalf("first result identity = %+v", res1)
	}
	if got := f.hitCount(); got != 1 {
		t.Fatalf("first execution hit the server %d times, want 1", got)
	}

	// Resend of the same logical task under a new TaskID and lease: the cached
	// result must be replayed instead of downloading and staging again.
	second := protocol.TaskAssign{TaskID: "task-second", Type: "update", Payload: payload, TTLSeconds: 5, IdempotencyKey: "idem-update-1", LeaseID: "lease-2"}
	res2 := runIdemHandleTask(t, a, second)
	if got := f.hitCount(); got != 1 {
		t.Fatalf("idempotent replay executed the task again: server hits=%d, want 1", got)
	}
	if res2.Status != "ok" || res2.ErrorCode != "" {
		t.Fatalf("replayed result = %+v", res2)
	}
	if res2.TaskID != "task-second" || res2.IdempotencyKey != "idem-update-1" || res2.LeaseID != "lease-2" {
		t.Fatalf("replayed result was not aligned with the current assignment: %+v", res2)
	}
	if string(res2.Output) != string(res1.Output) {
		t.Fatalf("replayed output differs:\nfirst:  %s\nsecond: %s", res1.Output, res2.Output)
	}
}

func TestHandleTaskLegacyKeyBindsPayloadAndLease(t *testing.T) {
	t.Setenv(TaskJournalEnv, "")
	f := newIdemUpdateFixture(t)
	a := f.newAgent(t)
	payloadA := f.payload(t, "legacy-a.bin")
	payloadB := f.payload(t, "legacy-b.bin")

	base := protocol.TaskAssign{TaskID: "legacy-task", Type: "update", Payload: payloadA, TTLSeconds: 5}
	res := runIdemHandleTask(t, a, base)
	if res.Status != "ok" || res.TaskID != "legacy-task" || res.IdempotencyKey != "" || res.LeaseID != "" {
		t.Fatalf("legacy task result = %+v output=%s", res, res.Output)
	}
	if got := f.hitCount(); got != 1 {
		t.Fatalf("legacy task executed %d times, want 1", got)
	}

	// Exact resend without idempotency key or lease is served from cache.
	res = runIdemHandleTask(t, a, base)
	if got := f.hitCount(); got != 1 || res.Status != "ok" || res.TaskID != "legacy-task" {
		t.Fatalf("legacy resend was not replayed: hits=%d result=%+v", got, res)
	}

	// Same TaskID and payload but a new lease must execute again.
	leasedA := base
	leasedA.LeaseID = "lease-A"
	res = runIdemHandleTask(t, a, leasedA)
	if res.Status != "ok" || res.TaskID != "legacy-task" || res.LeaseID != "lease-A" {
		t.Fatalf("leased task result = %+v output=%s", res, res.Output)
	}
	if got := f.hitCount(); got != 2 {
		t.Fatalf("new lease reused the lease-less entry: hits=%d, want 2", got)
	}

	// Repeating the exact leased assignment is a cache hit.
	res = runIdemHandleTask(t, a, leasedA)
	if got := f.hitCount(); got != 2 || res.Status != "ok" || res.LeaseID != "lease-A" {
		t.Fatalf("leased resend was not replayed: hits=%d result=%+v", got, res)
	}

	// A different lease for the same TaskID and payload is a distinct entry.
	leasedB := leasedA
	leasedB.LeaseID = "lease-B"
	res = runIdemHandleTask(t, a, leasedB)
	if res.Status != "ok" || res.LeaseID != "lease-B" {
		t.Fatalf("lease-B task result = %+v output=%s", res, res.Output)
	}
	if got := f.hitCount(); got != 3 {
		t.Fatalf("lease-B shared lease-A's entry: hits=%d, want 3", got)
	}

	// Same TaskID and lease but a different payload must not replay the old entry.
	otherPayload := leasedA
	otherPayload.Payload = payloadB
	res = runIdemHandleTask(t, a, otherPayload)
	if res.Status != "ok" || res.LeaseID != "lease-A" {
		t.Fatalf("payload-B task result = %+v output=%s", res, res.Output)
	}
	if got := f.hitCount(); got != 4 {
		t.Fatalf("same TaskID with a different payload reused the old entry: hits=%d, want 4", got)
	}
}

func TestTaskJournalPersistsIdempotentResultAcrossRestart(t *testing.T) {
	f := newIdemUpdateFixture(t)
	journalPath := filepath.Join(t.TempDir(), "journal", "tasks.jsonl")
	t.Setenv(TaskJournalEnv, journalPath)
	payload := f.payload(t, "persist.bin")

	a1 := f.newAgent(t)
	first := protocol.TaskAssign{TaskID: "persist-first", Type: "update", Payload: payload, TTLSeconds: 5, IdempotencyKey: "persist-key-1", LeaseID: "lease-1"}
	res1 := runIdemHandleTask(t, a1, first)
	if res1.Status != "ok" || res1.TaskID != "persist-first" || res1.LeaseID != "lease-1" {
		t.Fatalf("first execution failed: %+v output=%s", res1, res1.Output)
	}
	if got := f.hitCount(); got != 1 {
		t.Fatalf("first execution hits=%d, want 1", got)
	}
	if _, err := os.Stat(journalPath); err != nil {
		t.Fatalf("journal file was not created at %s: %v", journalPath, err)
	}
	if info, err := os.Stat(filepath.Dir(journalPath)); err != nil || !info.IsDir() {
		t.Fatalf("journal directory missing: err=%v", err)
	}

	// Legacy (no idempotency key) entries are journaled too: the TaskID+lease
	// hash is stable across restarts.
	legacyPayload := f.payload(t, "persist-legacy.bin")
	legacy := protocol.TaskAssign{TaskID: "persist-legacy", Type: "update", Payload: legacyPayload, TTLSeconds: 5, LeaseID: "lease-L"}
	resLegacy := runIdemHandleTask(t, a1, legacy)
	if resLegacy.Status != "ok" || resLegacy.LeaseID != "lease-L" {
		t.Fatalf("legacy journaled execution failed: %+v output=%s", resLegacy, resLegacy.Output)
	}
	if got := f.hitCount(); got != 2 {
		t.Fatalf("legacy execution hits=%d, want 2", got)
	}

	// A fresh agent instance has an empty in-memory cache; the journaled result
	// must be replayed under the new TaskID/lease without re-executing.
	a2 := f.newAgent(t)
	second := protocol.TaskAssign{TaskID: "persist-second", Type: "update", Payload: payload, TTLSeconds: 5, IdempotencyKey: "persist-key-1", LeaseID: "lease-2"}
	res2 := runIdemHandleTask(t, a2, second)
	if got := f.hitCount(); got != 2 {
		t.Fatalf("restarted agent re-executed the journaled task: hits=%d, want 2", got)
	}
	if res2.Status != "ok" || res2.TaskID != "persist-second" || res2.IdempotencyKey != "persist-key-1" || res2.LeaseID != "lease-2" {
		t.Fatalf("journal replay identity = %+v", res2)
	}
	if string(res2.Output) != string(res1.Output) {
		t.Fatalf("journal replay output differs:\nfirst:  %s\nsecond: %s", res1.Output, res2.Output)
	}
	a2.mu.Lock()
	_, cachedInMemory := a2.cache[cacheKey(second)]
	a2.mu.Unlock()
	if !cachedInMemory {
		t.Fatal("journal replay did not repopulate the in-memory cache")
	}

	resLegacyReplay := runIdemHandleTask(t, a2, legacy)
	if got := f.hitCount(); got != 2 {
		t.Fatalf("legacy journal entry was not replayed after restart: hits=%d, want 2", got)
	}
	if resLegacyReplay.TaskID != "persist-legacy" || resLegacyReplay.LeaseID != "lease-L" || string(resLegacyReplay.Output) != string(resLegacy.Output) {
		t.Fatalf("legacy journal replay = %+v, want output %s", resLegacyReplay, resLegacy.Output)
	}
	// A different lease after restart is not mistaken for the journaled execution.
	legacyNewLease := legacy
	legacyNewLease.LeaseID = "lease-L2"
	resLegacyNewLease := runIdemHandleTask(t, a2, legacyNewLease)
	if resLegacyNewLease.Status != "ok" || resLegacyNewLease.LeaseID != "lease-L2" {
		t.Fatalf("legacy task with new lease failed: %+v output=%s", resLegacyNewLease, resLegacyNewLease.Output)
	}
	if got := f.hitCount(); got != 3 {
		t.Fatalf("legacy task with a new lease reused the old journal entry: hits=%d, want 3", got)
	}
}

func TestTaskJournalBoundedAndToleratesCorruption(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "tasks.jsonl")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Missing file + missing parent directories are fine; the directory is created.
	j := loadTaskJournal(path, 3, logger)
	if j == nil {
		t.Fatal("loadTaskJournal returned nil for a missing file")
	}
	if info, err := os.Stat(filepath.Dir(path)); err != nil || !info.IsDir() {
		t.Fatalf("journal directory was not created: err=%v", err)
	}

	for i := 1; i <= 5; i++ {
		key := fmt.Sprintf("k%d", i)
		j.record(key, protocol.TaskResult{TaskID: fmt.Sprintf("t%d", i), Status: "ok", Output: json.RawMessage(fmt.Sprintf(`{"n":%d}`, i))})
	}
	for _, gone := range []string{"k1", "k2"} {
		if _, ok := j.lookup(gone); ok {
			t.Fatalf("entry %s should have been evicted (cap 3)", gone)
		}
	}
	for i := 3; i <= 5; i++ {
		res, ok := j.lookup(fmt.Sprintf("k%d", i))
		if !ok || res.TaskID != fmt.Sprintf("t%d", i) || res.Status != "ok" {
			t.Fatalf("entry k%d = %+v ok=%v", i, res, ok)
		}
	}
	lines := readIdemJournalLines(t, path)
	if len(lines) != 3 {
		t.Fatalf("journal file has %d records, want 3: %v", len(lines), lines)
	}
	joined := strings.Join(lines, "\n")
	for _, want := range []string{`"key":"k3"`, `"key":"k4"`, `"key":"k5"`} {
		if !strings.Contains(joined, want) {
			t.Fatalf("journal file missing %s: %s", want, joined)
		}
	}
	for _, gone := range []string{`"key":"k1"`, `"key":"k2"`} {
		if strings.Contains(joined, gone) {
			t.Fatalf("evicted entry %s still on disk: %s", gone, joined)
		}
	}

	// A fresh load sees exactly the retained entries (newest at the end).
	j2 := loadTaskJournal(path, 3, logger)
	for _, kept := range []string{"k3", "k4", "k5"} {
		if _, ok := j2.lookup(kept); !ok {
			t.Fatalf("reloaded journal lost %s", kept)
		}
	}
	for _, gone := range []string{"k1", "k2"} {
		if _, ok := j2.lookup(gone); ok {
			t.Fatalf("reloaded journal resurrected %s", gone)
		}
	}
	// Appending one more record to a full journal keeps the file bounded.
	j2.record("k6", protocol.TaskResult{TaskID: "t6", Status: "ok"})
	lines = readIdemJournalLines(t, path)
	if len(lines) != 3 || strings.Contains(strings.Join(lines, "\n"), `"key":"k3"`) {
		t.Fatalf("journal after appending to a full log = %v", lines)
	}
	j3 := loadTaskJournal(path, 3, logger)
	for _, kept := range []string{"k4", "k5", "k6"} {
		if _, ok := j3.lookup(kept); !ok {
			t.Fatalf("journal after compaction lost %s: %v", kept, lines)
		}
	}

	// Corrupt, invalid and half-written lines are skipped; valid records survive
	// and loading compacts the file down to those valid records.
	corruptPath := filepath.Join(dir, "corrupt", "tasks.jsonl")
	if err := os.MkdirAll(filepath.Dir(corruptPath), 0o700); err != nil {
		t.Fatal(err)
	}
	content := strings.Join([]string{
		`not json at all`,
		`{"key":"good-1","task_id":"task-good-1","result":{"task_id":"task-good-1","status":"ok","output":{"pong":true}}}`,
		`{"key":"","task_id":"empty-key","result":{"task_id":"empty-key","status":"ok"}}`,
		`{"key":"no-task-id","result":{"status":"ok"}}`,
		`{"key":"good-2","task_id":"task-good-2","result":{"status":"ok"}}`,
		`{"key":"truncated","task_id":"task-trunc`,
	}, "\n")
	if err := os.WriteFile(corruptPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	j4 := loadTaskJournal(corruptPath, 3, logger)
	res, ok := j4.lookup("good-1")
	if !ok || res.TaskID != "task-good-1" || res.Status != "ok" || string(res.Output) != `{"pong":true}` {
		t.Fatalf("valid record before corrupt lines was lost: %+v ok=%v", res, ok)
	}
	res, ok = j4.lookup("good-2")
	if !ok || res.TaskID != "task-good-2" || res.Status != "ok" {
		t.Fatalf("record with task_id fallback was lost: %+v ok=%v", res, ok)
	}
	for _, bad := range []string{"empty-key", "no-task-id", "truncated"} {
		if _, ok := j4.lookup(bad); ok {
			t.Fatalf("invalid entry %s was loaded", bad)
		}
	}
	if lines = readIdemJournalLines(t, corruptPath); len(lines) != 2 {
		t.Fatalf("corrupt journal was not compacted to valid records: %v", lines)
	}
}

func readIdemJournalLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read journal %s: %v", path, err)
	}
	var lines []string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	return lines
}
