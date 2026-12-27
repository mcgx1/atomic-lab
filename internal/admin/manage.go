package admin

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"atomic-lab/internal/auth"
	"atomic-lab/internal/store"
)

func validRole(role string) bool {
	return role == "admin" || role == "operator" || role == "viewer"
}

func (s *Server) cmdUser(ctx context.Context, ac actor, args []string, w io.Writer) int {
	if !ac.isAdmin() {
		fmt.Fprintln(w, "permission denied: admin role required")
		return 1
	}
	if len(args) < 1 {
		fmt.Fprintln(w, "usage: user <list|create|reset-password|disable|enable|role|remove> ...")
		return 2
	}
	switch strings.ToLower(args[0]) {
	case "list":
		users, err := s.Store.ListUsers(ctx)
		if err != nil {
			fmt.Fprintln(w, "error: cannot list users")
			return 1
		}
		for _, u := range users {
			fmt.Fprintf(w, "%s role=%s disabled=%v failed=%d\r\n", u.Username, u.Role, u.Disabled, u.FailedAttempts)
		}
		return 0
	case "create":
		if len(args) != 3 {
			fmt.Fprintln(w, "usage: user create <username> <admin|operator|viewer>")
			return 2
		}
		username, role := args[1], strings.ToLower(args[2])
		if !validRole(role) {
			fmt.Fprintln(w, "invalid role (use admin, operator or viewer)")
			return 2
		}
		password, err := auth.NewToken(16)
		if err != nil {
			fmt.Fprintln(w, "error: cannot generate password")
			return 1
		}
		hash, err := auth.HashPassword(password, nil)
		if err != nil {
			fmt.Fprintln(w, "error: cannot hash password")
			return 1
		}
		if _, err := s.Store.CreateUser(ctx, store.CreateUserParams{Username: username, PasswordHash: hash, Role: role}); err != nil {
			fmt.Fprintln(w, "error: create user failed (duplicate or invalid username)")
			return 1
		}
		s.audit(ac, "user.create", username, "ok", "role="+role)
		fmt.Fprintf(w, "created user=%s role=%s password=%s\r\n", username, role, password)
		fmt.Fprintln(w, "(password is shown once; change/reset it appropriately)")
		return 0
	case "reset-password":
		if len(args) != 2 {
			fmt.Fprintln(w, "usage: user reset-password <username>")
			return 2
		}
		password, err := auth.NewToken(16)
		if err != nil {
			fmt.Fprintln(w, "error: cannot generate password")
			return 1
		}
		hash, err := auth.HashPassword(password, nil)
		if err != nil {
			fmt.Fprintln(w, "error: cannot hash password")
			return 1
		}
		if err := s.Store.UpdateUserPasswordHash(ctx, args[1], hash); err != nil {
			fmt.Fprintln(w, "user not found")
			return 1
		}
		s.audit(ac, "user.reset_password", args[1], "ok", "")
		fmt.Fprintf(w, "reset user=%s password=%s\r\n", args[1], password)
		return 0
	case "disable", "enable":
		if len(args) != 2 {
			fmt.Fprintf(w, "usage: user %s <username>\r\n", args[0])
			return 2
		}
		disable := strings.EqualFold(args[0], "disable")
		if disable && strings.EqualFold(args[1], ac.Username) {
			fmt.Fprintln(w, "refusing to disable the currently logged-in account")
			return 1
		}
		if err := s.Store.SetUserDisabled(ctx, args[1], disable); err != nil {
			fmt.Fprintln(w, "user not found")
			return 1
		}
		action := "user.enable"
		if disable {
			action = "user.disable"
		}
		s.audit(ac, action, args[1], "ok", "")
		fmt.Fprintf(w, "%s user=%s\r\n", args[0]+"d", args[1])
		return 0
	case "role":
		if len(args) != 3 {
			fmt.Fprintln(w, "usage: user role <username> <admin|operator|viewer>")
			return 2
		}
		role := strings.ToLower(args[2])
		if !validRole(role) {
			fmt.Fprintln(w, "invalid role (use admin, operator or viewer)")
			return 2
		}
		if err := s.Store.SetUserRole(ctx, args[1], role); err != nil {
			fmt.Fprintln(w, "error: cannot change role (not found or last enabled admin)")
			return 1
		}
		s.audit(ac, "user.role", args[1], "ok", "role="+role)
		fmt.Fprintf(w, "updated user=%s role=%s\r\n", args[1], role)
		return 0
	case "remove":
		if len(args) != 2 {
			fmt.Fprintln(w, "usage: user remove <username>")
			return 2
		}
		if strings.EqualFold(args[1], ac.Username) {
			fmt.Fprintln(w, "refusing to remove the currently logged-in account")
			return 1
		}
		if err := s.Store.DeleteUser(ctx, args[1]); err != nil {
			fmt.Fprintln(w, "error: cannot remove user (not found or last enabled admin)")
			return 1
		}
		s.audit(ac, "user.remove", args[1], "ok", "")
		fmt.Fprintf(w, "removed user=%s\r\n", args[1])
		return 0
	default:
		fmt.Fprintln(w, "usage: user <list|create|reset-password|disable|enable|role|remove> ...")
		return 2
	}
}

func (s *Server) cmdToken(ctx context.Context, ac actor, args []string, w io.Writer) int {
	if !ac.isAdmin() {
		fmt.Fprintln(w, "permission denied: admin role required")
		return 1
	}
	if len(args) < 1 {
		fmt.Fprintln(w, "usage: token <create|list|revoke> ...")
		return 2
	}
	switch strings.ToLower(args[0]) {
	case "list":
		tokens, err := s.Store.ListAPITokens(ctx, 200)
		if err != nil {
			fmt.Fprintln(w, "error: cannot list tokens")
			return 1
		}
		for _, t := range tokens {
			fmt.Fprintf(w, "id=%d name=%q scopes=%q expires=%d revoked=%v\r\n", t.ID, t.Name, t.Scopes, t.ExpiresAt, t.RevokedAt != 0)
		}
		return 0
	case "create":
		if len(args) < 3 || len(args) > 4 {
			fmt.Fprintln(w, "usage: token create <name> <scopes> [ttl-hours]")
			return 2
		}
		ttl := 24
		if len(args) == 4 {
			n, err := strconv.Atoi(args[3])
			if err != nil || n < 1 || n > 24*365 {
				fmt.Fprintln(w, "invalid ttl-hours")
				return 2
			}
			ttl = n
		}
		raw, err := auth.NewToken(32)
		if err != nil {
			fmt.Fprintln(w, "error: cannot generate token")
			return 1
		}
		expires := time.Now().Add(time.Duration(ttl) * time.Hour).Unix()
		t, err := s.Store.CreateAPIToken(ctx, args[1], auth.HashToken(raw), args[2], expires, ac.Username)
		if err != nil {
			fmt.Fprintln(w, "error: create token failed")
			return 1
		}
		s.audit(ac, "token.create", fmt.Sprintf("%d", t.ID), "ok", "name="+t.Name+" scopes="+t.Scopes)
		fmt.Fprintf(w, "created token id=%d name=%s scopes=%s expires=%d\r\n", t.ID, t.Name, t.Scopes, t.ExpiresAt)
		fmt.Fprintf(w, "token=%s\r\n", raw)
		return 0
	case "revoke":
		if len(args) != 2 {
			fmt.Fprintln(w, "usage: token revoke <id>")
			return 2
		}
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil || id <= 0 {
			fmt.Fprintln(w, "invalid token id")
			return 2
		}
		if err := s.Store.RevokeAPIToken(ctx, id, 0); err != nil {
			fmt.Fprintln(w, "token not found")
			return 1
		}
		s.audit(ac, "token.revoke", args[1], "ok", "")
		fmt.Fprintf(w, "revoked token id=%d\r\n", id)
		return 0
	default:
		fmt.Fprintln(w, "usage: token <create|list|revoke> ...")
		return 2
	}
}
