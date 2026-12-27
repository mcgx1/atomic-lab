package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"atomic-lab/internal/auth"
)

func TestAPIUserAndTokenAdminEndpoints(t *testing.T) {
	srv, st, _ := setupAPI(t)
	adminToken, viewerToken := bootstrapTokens(t, st)

	// RBAC: viewer denied on all admin endpoints.
	for _, tc := range []struct{ method, path string }{{"GET", "/api/v1/users"}, {"POST", "/api/v1/users"}, {"GET", "/api/v1/tokens"}, {"POST", "/api/v1/tokens"}} {
		rec := doReq(t, srv, tc.method, tc.path, viewerToken, map[string]any{})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer %s %s = %d, want 403", tc.method, tc.path, rec.Code)
		}
	}
	// The bootstrap API token is created_by "bootstrap"; create a matching admin
	// user so self-protection and last-admin protections can be exercised.
	if rec := doReq(t, srv, http.MethodPost, "/api/v1/users", adminToken, map[string]any{"username": "bootstrap", "role": "admin"}); rec.Code != http.StatusCreated {
		t.Fatalf("create bootstrap admin=%d body=%s", rec.Code, rec.Body.String())
	}
	rec := doReq(t, srv, http.MethodPost, "/api/v1/users", adminToken, map[string]any{"username": "bob", "role": "operator"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create user=%d body=%s", rec.Code, rec.Body.String())
	}
	var created struct {
		User     userDTO `json:"user"`
		Password string  `json:"password"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.User.Username != "bob" || created.User.Role != "operator" || created.Password == "" || strings.Contains(rec.Body.String(), "argon2") {
		t.Fatalf("create user response wrong: %s", rec.Body.String())
	}
	bob, err := st.GetUserByUsername(context.Background(), "bob")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := auth.VerifyPassword(created.Password, bob.PasswordHash); !ok {
		t.Fatal("returned one-time password does not verify")
	}
	// Duplicate is conflict, invalid role bad request.
	if rec = doReq(t, srv, http.MethodPost, "/api/v1/users", adminToken, map[string]any{"username": "bob", "role": "viewer"}); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate user=%d", rec.Code)
	}
	if rec = doReq(t, srv, http.MethodPost, "/api/v1/users", adminToken, map[string]any{"username": "baduser", "role": "root"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid role=%d", rec.Code)
	}
	rec = doReq(t, srv, http.MethodGet, "/api/v1/users", adminToken, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"username":"bob"`) || strings.Contains(rec.Body.String(), "argon2") {
		t.Fatalf("list users=%d body=%s", rec.Code, rec.Body.String())
	}
	// Patch role/disabled.
	rec = doReq(t, srv, http.MethodPatch, "/api/v1/users/bob", adminToken, map[string]any{"role": "viewer", "disabled": true})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"role":"viewer"`) || !strings.Contains(rec.Body.String(), `"disabled":true`) {
		t.Fatalf("patch user=%d body=%s", rec.Code, rec.Body.String())
	}
	// Self disable refused.
	rec = doReq(t, srv, http.MethodPatch, "/api/v1/users/bootstrap", adminToken, map[string]any{"disabled": true})
	if rec.Code != http.StatusConflict {
		t.Fatalf("self disable=%d", rec.Code)
	}
	// Last admin demotion refused.
	rec = doReq(t, srv, http.MethodPatch, "/api/v1/users/bootstrap", adminToken, map[string]any{"role": "viewer"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("last admin demote=%d body=%s", rec.Code, rec.Body.String())
	}
	// Delete user and verify gone.
	rec = doReq(t, srv, http.MethodDelete, "/api/v1/users/bob", adminToken, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete bob=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, err := st.GetUserByUsername(context.Background(), "bob"); err == nil {
		t.Fatal("bob still exists after delete")
	}
	if rec = doReq(t, srv, http.MethodDelete, "/api/v1/users/bob", adminToken, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("delete missing=%d", rec.Code)
	}
	if rec = doReq(t, srv, http.MethodDelete, "/api/v1/users/bootstrap", adminToken, nil); rec.Code != http.StatusConflict {
		t.Fatalf("self delete=%d body=%s", rec.Code, rec.Body.String())
	}
	// Token lifecycle.
	rec = doReq(t, srv, http.MethodPost, "/api/v1/tokens", adminToken, map[string]any{"name": "ci", "scopes": "operator", "ttl_hours": 12})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create token=%d body=%s", rec.Code, rec.Body.String())
	}
	var tk struct {
		Token string `json:"token"`
		ID    int64  `json:"id"`
		Name  string `json:"name"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tk); err != nil {
		t.Fatal(err)
	}
	if tk.Token == "" || tk.ID == 0 || tk.Name != "ci" {
		t.Fatalf("token response: %s", rec.Body.String())
	}
	row, err := st.GetAPITokenByHash(context.Background(), auth.HashToken(tk.Token))
	if err != nil || row.Scopes != "operator" || row.RevokedAt != 0 {
		t.Fatalf("stored token: %+v err=%v", row, err)
	}
	rec = doReq(t, srv, http.MethodGet, "/api/v1/tokens", adminToken, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"name":"ci"`) || strings.Contains(rec.Body.String(), tk.Token) {
		t.Fatalf("list tokens=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodPost, "/api/v1/tokens/999999/revoke", adminToken, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("revoke missing=%d", rec.Code)
	}
	rec = doReq(t, srv, http.MethodPost, "/api/v1/tokens/"+jsonNumber(tk.ID)+"/revoke", adminToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke=%d body=%s", rec.Code, rec.Body.String())
	}
	row, _ = st.GetAPITokenByHash(context.Background(), auth.HashToken(tk.Token))
	if row.RevokedAt == 0 {
		t.Fatal("token not revoked")
	}
}

func jsonNumber(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
