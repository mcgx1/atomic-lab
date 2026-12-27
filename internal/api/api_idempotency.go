package api

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"atomic-lab/internal/store"
)

type idempotencyRecorder struct {
	header http.Header
	status int
	body   bytes.Buffer
	wrote  bool
}

func newIdempotencyRecorder() *idempotencyRecorder {
	return &idempotencyRecorder{header: make(http.Header)}
}

func (r *idempotencyRecorder) Header() http.Header { return r.header }

func (r *idempotencyRecorder) WriteHeader(code int) {
	if r.wrote {
		return
	}
	r.wrote = true
	r.status = code
}

func (r *idempotencyRecorder) Write(p []byte) (int, error) {
	if !r.wrote {
		r.WriteHeader(http.StatusOK)
	}
	r.body.Write(p)
	return len(p), nil
}

func (r *idempotencyRecorder) commit(w http.ResponseWriter) {
	for k, vals := range r.header {
		w.Header()[k] = append([]string(nil), vals...)
	}
	status := r.status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = w.Write(r.body.Bytes())
}

type idemCall struct {
	done   chan struct{}
	record *store.IdempotencyRecord
}

func replayIdempotent(w http.ResponseWriter, rec *store.IdempotencyRecord) {
	w.Header().Set("Idempotency-Replayed", "true")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(rec.Status)
	_, _ = w.Write(rec.Body)
}

// serveIdempotent replays a persisted 2xx response for the same actor/method/
// path/key. Concurrent first requests with the same key are serialised through
// idemInflight so the handler runs only once; waiters replay the stored result.
func (s *Server) serveIdempotent(w http.ResponseWriter, r *http.Request, ac *actor, key string) {
	key = strings.TrimSpace(key)
	if len(key) == 0 || len(key) > 128 {
		writeError(w, http.StatusBadRequest, "bad_request", "Idempotency-Key must be 1..128 characters", ac.ReqID)
		return
	}
	// TokenID is stable and unique; token names are not unique and a recreated
	// token with the same name must not replay old responses.
	fullKey := strconv.FormatInt(ac.TokenID, 10) + "|" + r.Method + "|" + r.URL.Path + "|" + key
	for {
		rec, err := s.Store.GetIdempotency(r.Context(), fullKey, r.Method, r.URL.Path)
		if err == nil {
			replayIdempotent(w, rec)
			return
		}
		if !errors.Is(err, store.ErrNotFound) {
			s.Logger.Error("api: idempotency lookup", "err", err)
			writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
			return
		}
		s.idemMu.Lock()
		if s.idemInflight == nil {
			s.idemInflight = make(map[string]*idemCall)
		}
		if call, ok := s.idemInflight[fullKey]; ok {
			s.idemMu.Unlock()
			select {
			case <-call.done:
				if call.record != nil {
					replayIdempotent(w, call.record)
					return
				}
				continue
			case <-r.Context().Done():
				return
			}
		}
		call := &idemCall{done: make(chan struct{})}
		s.idemInflight[fullKey] = call
		s.idemMu.Unlock()
		finished := false
		finish := func() {
			if finished {
				return
			}
			finished = true
			s.idemMu.Lock()
			delete(s.idemInflight, fullKey)
			close(call.done)
			s.idemMu.Unlock()
		}
		defer finish()

		rw := newIdempotencyRecorder()
		s.mux.ServeHTTP(rw, r)
		status := rw.status
		if status == 0 {
			status = http.StatusOK
		}
		// Only cache successful creations. Failed validation/conflict requests
		// may be retried with the same key.
		if status >= 200 && status < 300 {
			rec := store.IdempotencyRecord{
				Key: fullKey, Method: r.Method, Path: r.URL.Path, Status: status,
				Body: append([]byte(nil), rw.body.Bytes()...), CreatedAt: time.Now().Unix(),
			}
			// Persistence must not be cancelled by a leader client disconnect;
			// also hand the in-memory response to concurrent waiters even if
			// the database write fails, so they never re-run the handler.
			putCtx, cancelPut := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
			if err := s.Store.PutIdempotency(putCtx, rec); err != nil {
				s.Logger.Error("api: idempotency store", "err", err)
				cancelPut()
				writeError(w, http.StatusInternalServerError, "internal", "idempotency persistence failed; request not acknowledged", ac.ReqID)
				return
			}
			cancelPut()
			storedRec := rec
			call.record = &storedRec
			// Opportunistic retention cleanup (7 days); index on created_at keeps
			// this cheap even at moderate lab request rates.
			cleanupCtx, cancelCleanup := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Second)
			_, _ = s.Store.CleanupIdempotency(cleanupCtx, time.Now().Add(-7*24*time.Hour).Unix())
			cancelCleanup()
		}
		rw.commit(w)
		return
	}
}
