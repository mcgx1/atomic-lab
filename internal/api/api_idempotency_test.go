package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func doReqIdem(t *testing.T, srv *Server, method, path, token, key string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rdr)
	req.RemoteAddr = "192.0.2.10:12345"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestAPIIdempotencyPropagationJobsAndTasks(t *testing.T) {
	srv, st, _ := setupAPI(t)
	adminToken, viewerToken := bootstrapTokens(t, st)
	body := map[string]any{"name": "idem-job", "mode": "exploit", "cidrs": []string{"192.168.56.0/30"}, "ports": []int{80}, "plugin_ids": []string{"V-01-shellshock"}, "targets": []map[string]any{{"address": "192.168.56.21", "port": 80, "protocol": "http"}}}
	first := doReqIdem(t, srv, http.MethodPost, "/api/v1/propagation/jobs", adminToken, "job-key-1", body)
	if first.Code != http.StatusCreated {
		t.Fatalf("first job=%d body=%s", first.Code, first.Body.String())
	}
	second := doReqIdem(t, srv, http.MethodPost, "/api/v1/propagation/jobs", adminToken, "job-key-1", body)
	if second.Code != http.StatusCreated {
		t.Fatalf("replayed job=%d body=%s", second.Code, second.Body.String())
	}
	if second.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatalf("missing Idempotency-Replayed header: %v", second.Header())
	}
	if first.Body.String() != second.Body.String() {
		t.Fatalf("replayed body differs:\nfirst=%s\nsecond=%s", first.Body.String(), second.Body.String())
	}
	jobs, err := st.ListPropagationJobs(context.Background(), 100)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("jobs count=%d err=%v (idempotent create should produce one job)", len(jobs), err)
	}
	// Same key with a different payload must replay the original response, not create a second job.
	body2 := map[string]any{"name": "different-name", "cidrs": []string{"192.168.56.0/30"}}
	third := doReqIdem(t, srv, http.MethodPost, "/api/v1/propagation/jobs", adminToken, "job-key-1", body2)
	if third.Code != http.StatusCreated || third.Body.String() != first.Body.String() {
		t.Fatalf("key replay with different body=%d body=%s", third.Code, third.Body.String())
	}
	// A different key creates another job.
	fourth := doReqIdem(t, srv, http.MethodPost, "/api/v1/propagation/jobs", adminToken, "job-key-2", body)
	if fourth.Code != http.StatusCreated {
		t.Fatalf("second key=%d body=%s", fourth.Code, fourth.Body.String())
	}
	jobs, _ = st.ListPropagationJobs(context.Background(), 100)
	if len(jobs) != 2 {
		t.Fatalf("jobs count after second key=%d, want 2", len(jobs))
	}
	// Viewer failure is not cached under admin's key space and remains 403.
	viewerRec := doReqIdem(t, srv, http.MethodPost, "/api/v1/propagation/jobs", viewerToken, "job-key-1", body)
	if viewerRec.Code != http.StatusForbidden {
		t.Fatalf("viewer idempotent create=%d", viewerRec.Code)
	}
	// Invalid key length rejected.
	bad := doReqIdem(t, srv, http.MethodPost, "/api/v1/tasks", adminToken, string(make([]byte, 129)), map[string]any{"type": "noop"})
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("long key=%d", bad.Code)
	}
	// Tasks POST also idempotent.
	taskBody := map[string]any{"type": "noop", "payload": map[string]any{"hello": "idem"}}
	t1 := doReqIdem(t, srv, http.MethodPost, "/api/v1/tasks", adminToken, "task-key-1", taskBody)
	if t1.Code != http.StatusCreated {
		t.Fatalf("first task=%d body=%s", t1.Code, t1.Body.String())
	}
	t2 := doReqIdem(t, srv, http.MethodPost, "/api/v1/tasks", adminToken, "task-key-1", taskBody)
	if t2.Code != http.StatusCreated || t2.Header().Get("Idempotency-Replayed") != "true" || t2.Body.String() != t1.Body.String() {
		t.Fatalf("replayed task=%d headers=%v body=%s", t2.Code, t2.Header(), t2.Body.String())
	}
	tasks, err := st.ListTasks(context.Background(), 100)
	if err != nil || len(tasks) != 1 {
		t.Fatalf("tasks count=%d err=%v", len(tasks), err)
	}
	// Failed validation response (400) is not cached: a corrected request with the same key succeeds.
	badTask := doReqIdem(t, srv, http.MethodPost, "/api/v1/tasks", adminToken, "task-key-bad", map[string]any{"type": "nope"})
	if badTask.Code != http.StatusBadRequest {
		t.Fatalf("bad task=%d", badTask.Code)
	}
	goodTask := doReqIdem(t, srv, http.MethodPost, "/api/v1/tasks", adminToken, "task-key-bad", map[string]any{"type": "noop"})
	if goodTask.Code != http.StatusCreated {
		t.Fatalf("retry after 400 with same key=%d body=%s", goodTask.Code, goodTask.Body.String())
	}
}

func TestAPIIdempotencyConcurrentSameKey(t *testing.T) {
	srv, st, _ := setupAPI(t)
	adminToken, _ := bootstrapTokens(t, st)
	body := map[string]any{"name": "concurrent-idem", "mode": "exploit", "cidrs": []string{"192.168.56.0/30"}, "ports": []int{80}, "plugin_ids": []string{"V-01-shellshock"}}
	start := make(chan struct{})
	results := make(chan *httptest.ResponseRecorder, 2)
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			results <- doReqIdem(t, srv, http.MethodPost, "/api/v1/propagation/jobs", adminToken, "concurrent-key-1", body)
		}()
	}
	close(start)
	r1 := <-results
	r2 := <-results
	if r1.Code != http.StatusCreated || r2.Code != http.StatusCreated {
		t.Fatalf("concurrent codes=%d/%d bodies=%s / %s", r1.Code, r2.Code, r1.Body.String(), r2.Body.String())
	}
	if r1.Body.String() != r2.Body.String() {
		t.Fatalf("concurrent responses differ:\n%s\n%s", r1.Body.String(), r2.Body.String())
	}
	replayed := 0
	if r1.Header().Get("Idempotency-Replayed") == "true" {
		replayed++
	}
	if r2.Header().Get("Idempotency-Replayed") == "true" {
		replayed++
	}
	if replayed != 1 {
		t.Fatalf("replayed headers=%d, want 1 (one execute + one replay)", replayed)
	}
	jobs, err := st.ListPropagationJobs(context.Background(), 100)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("concurrent idempotent jobs=%d err=%v, want 1", len(jobs), err)
	}
}
