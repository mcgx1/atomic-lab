package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"atomic-lab/internal/auth"
	"atomic-lab/internal/store"
)

type userDTO struct {
	ID             int64  `json:"id"`
	Username       string `json:"username"`
	Role           string `json:"role"`
	Disabled       bool   `json:"disabled"`
	FailedAttempts int    `json:"failed_attempts"`
	LockedUntil    int64  `json:"locked_until,omitempty"`
	CreatedAt      int64  `json:"created_at"`
	UpdatedAt      int64  `json:"updated_at"`
}

func toUserDTO(u *store.User) userDTO {
	return userDTO{ID: u.ID, Username: u.Username, Role: u.Role, Disabled: u.Disabled, FailedAttempts: u.FailedAttempts, LockedUntil: u.LockedUntil, CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt}
}

func requireAdmin(w http.ResponseWriter, ac *actor) bool {
	if !ac.has("admin") {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", ac.ReqID)
		return false
	}
	return true
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !requireAdmin(w, ac) {
		return
	}
	users, err := s.Store.ListUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	out := make([]userDTO, 0, len(users))
	for i := range users {
		out = append(out, toUserDTO(&users[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out, "count": len(out)})
}

type createUserRequest struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	Password string `json:"password,omitempty"`
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !requireAdmin(w, ac) {
		return
	}
	var req createUserRequest
	if err := decodeJSON(w, r, s.MaxBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body", ac.ReqID)
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	req.Role = strings.ToLower(strings.TrimSpace(req.Role))
	if req.Username == "" || req.Username == "admin" || len(req.Username) > 64 || !validUsername(req.Username) {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid username", ac.ReqID)
		return
	}
	if req.Role == "" {
		req.Role = "viewer"
	}
	if req.Role != "admin" && req.Role != "operator" && req.Role != "viewer" {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid role", ac.ReqID)
		return
	}
	password := req.Password
	generated := false
	if password == "" {
		var err error
		password, err = auth.NewToken(16)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal", "cannot generate password", ac.ReqID)
			return
		}
		generated = true
	}
	hash, err := auth.HashPassword(password, nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot hash password", ac.ReqID)
		return
	}
	user, err := s.Store.CreateUser(r.Context(), store.CreateUserParams{Username: req.Username, PasswordHash: hash, Role: req.Role})
	if err != nil {
		if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrInvalid) {
			writeError(w, http.StatusConflict, "conflict", "username already exists or is invalid", ac.ReqID)
			return
		}
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	s.audit(r, ac, "user.create", user.Username, "ok", "role="+user.Role)
	out := map[string]any{"user": toUserDTO(user)}
	if generated {
		// Plaintext is returned exactly once on creation; only Argon2id hash is stored.
		out["password"] = password
	}
	writeJSON(w, http.StatusCreated, out)
}

func validUsername(name string) bool {
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

type updateUserRequest struct {
	Role     *string `json:"role,omitempty"`
	Disabled *bool   `json:"disabled,omitempty"`
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !requireAdmin(w, ac) {
		return
	}
	username := r.PathValue("username")
	var req updateUserRequest
	if err := decodeJSON(w, r, s.MaxBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body", ac.ReqID)
		return
	}
	if req.Role == nil && req.Disabled == nil {
		writeError(w, http.StatusBadRequest, "bad_request", "role or disabled required", ac.ReqID)
		return
	}
	if req.Role != nil {
		role := strings.ToLower(*req.Role)
		if role != "admin" && role != "operator" && role != "viewer" {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid role", ac.ReqID)
			return
		}
		if err := s.Store.SetUserRole(r.Context(), username, role); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "user not found", ac.ReqID)
				return
			}
			if errors.Is(err, store.ErrConflict) {
				writeError(w, http.StatusConflict, "conflict", "cannot demote the last enabled admin", ac.ReqID)
				return
			}
			writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
			return
		}
		s.audit(r, ac, "user.role", username, "ok", "role="+role)
	}
	if req.Disabled != nil {
		if err := s.Store.SetUserDisabled(r.Context(), username, *req.Disabled); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "user not found", ac.ReqID)
				return
			}
			if errors.Is(err, store.ErrConflict) {
				writeError(w, http.StatusConflict, "conflict", "cannot disable the last enabled admin", ac.ReqID)
				return
			}
			writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
			return
		}
		action := "user.enable"
		if *req.Disabled {
			action = "user.disable"
		}
		s.audit(r, ac, action, username, "ok", "")
	}
	user, err := s.Store.GetUserByUsername(r.Context(), username)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "user not found", ac.ReqID)
		return
	}
	writeJSON(w, http.StatusOK, toUserDTO(user))
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !requireAdmin(w, ac) {
		return
	}
	username := r.PathValue("username")
	if err := s.Store.DeleteUser(r.Context(), username); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found", ac.ReqID)
			return
		}
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "cannot delete the last enabled admin", ac.ReqID)
			return
		}
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	s.audit(r, ac, "user.remove", username, "ok", "")
	w.WriteHeader(http.StatusNoContent)
}

type tokenDTO struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Scopes    string `json:"scopes"`
	ExpiresAt int64  `json:"expires_at"`
	RevokedAt int64  `json:"revoked_at,omitempty"`
	CreatedBy string `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !requireAdmin(w, ac) {
		return
	}
	tokens, err := s.Store.ListAPITokens(r.Context(), 500)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	out := make([]tokenDTO, 0, len(tokens))
	for _, t := range tokens {
		out = append(out, tokenDTO{ID: t.ID, Name: t.Name, Scopes: t.Scopes, ExpiresAt: t.ExpiresAt, RevokedAt: t.RevokedAt, CreatedBy: t.CreatedBy, CreatedAt: t.CreatedAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": out, "count": len(out)})
}

type createTokenRequest struct {
	Name     string `json:"name"`
	Scopes   string `json:"scopes"`
	TTLHours int    `json:"ttl_hours,omitempty"`
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !requireAdmin(w, ac) {
		return
	}
	var req createTokenRequest
	if err := decodeJSON(w, r, s.MaxBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body", ac.ReqID)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Scopes = strings.TrimSpace(req.Scopes)
	if req.Name == "" || req.Scopes == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "name and scopes required", ac.ReqID)
		return
	}
	ttl := req.TTLHours
	if ttl == 0 {
		ttl = 24
	}
	if ttl < 1 || ttl > 24*365 {
		writeError(w, http.StatusBadRequest, "bad_request", "ttl_hours out of range", ac.ReqID)
		return
	}
	raw, err := auth.NewToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot generate token", ac.ReqID)
		return
	}
	t, err := s.Store.CreateAPIToken(r.Context(), req.Name, auth.HashToken(raw), req.Scopes, time.Now().Add(time.Duration(ttl)*time.Hour).Unix(), ac.Name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	s.audit(r, ac, "token.create", fmt.Sprintf("%d", t.ID), "ok", "name="+t.Name+" scopes="+t.Scopes)
	writeJSON(w, http.StatusCreated, map[string]any{"token": raw, "id": t.ID, "name": t.Name, "scopes": t.Scopes, "expires_at": t.ExpiresAt, "created_by": t.CreatedBy})
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	ac := getActor(r)
	if !requireAdmin(w, ac) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid token id", ac.ReqID)
		return
	}
	if err := s.Store.RevokeAPIToken(r.Context(), id, time.Now().Unix()); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "token not found", ac.ReqID)
			return
		}
		writeError(w, http.StatusInternalServerError, "internal", "internal error", ac.ReqID)
		return
	}
	s.audit(r, ac, "token.revoke", fmt.Sprintf("%d", id), "ok", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}
