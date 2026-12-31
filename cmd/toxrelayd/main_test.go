package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"atomic-lab/internal/store"
)

var cliAdmin = strings.Repeat("a1", 32)

func TestRunStandaloneExecQueuesStoreAssignment(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "c2.sqlite3")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("seed store.Open: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("seed store.Migrate: %v", err)
	}
	if err := st.UpsertAgent(ctx, store.Agent{
		AgentID: "agent-1", Arch: "amd64", OS: "linux", AgentVersion: "test-1", State: "online", Caps: []string{"ping"},
	}); err != nil {
		t.Fatalf("seed UpsertAgent: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("seed store.Close: %v", err)
	}

	input := `{"type":"message","from":"` + cliAdmin + `","message":"exec agent-1 ping {\"note\":\"hi\"}"}` + "\n"
	var stdout, stderr bytes.Buffer
	code := run([]string{"-db", dbPath, "-admins", cliAdmin, "-log-level", "error", "-workers", "2", "-max-reply-bytes", "4096"}, strings.NewReader(input), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run exit=%d, want 0; stderr=%s", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr at error log level: %s", stderr.String())
	}
	raw := strings.TrimSpace(stdout.String())
	lines := strings.Split(raw, "\n")
	if len(lines) != 1 {
		t.Fatalf("stdout lines=%d, want 1: %q", len(lines), raw)
	}
	var send struct {
		Type    string `json:"type"`
		To      string `json:"to"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &send); err != nil {
		t.Fatalf("stdout is not a JSON send line: %v (%q)", err, lines[0])
	}
	if send.Type != "send" || send.To != cliAdmin || !strings.Contains(send.Message, "queued task tox-") {
		t.Fatalf("unexpected send line: %+v", send)
	}

	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("verify store.Open: %v", err)
	}
	defer st2.Close()
	tasks, err := st2.ListTasks(ctx, 10)
	if err != nil || len(tasks) != 1 {
		t.Fatalf("ListTasks: tasks=%d err=%v", len(tasks), err)
	}
	task := tasks[0]
	if task.Type != "ping" || string(task.Payload) != `{"note":"hi"}` || task.TargetSelector != "agent-1" || task.CreatedBy != "tox:"+cliAdmin {
		t.Errorf("standalone task mismatch: %+v payload=%q", task, task.Payload)
	}
	assignments, err := st2.ListTaskAssignments(ctx, task.ID)
	if err != nil || len(assignments) != 1 {
		t.Fatalf("ListTaskAssignments: assignments=%+v err=%v", assignments, err)
	}
	if assignments[0].AgentID != "agent-1" || assignments[0].State != "pending" || assignments[0].LeaseID != "" {
		t.Errorf("standalone assignment must be pending (no hub push): %+v", assignments[0])
	}
}

func TestRunStoreAliasAndStdoutPurity(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "alias.sqlite3")
	var stdout, stderr bytes.Buffer
	input := `{"type":"ready","extra":true}` + "\n" + `{"type":"unknown","x":1}` + "\n"
	code := run([]string{"-store", dbPath, "-admins", cliAdmin, "-log-level", "error"}, strings.NewReader(input), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run -store exit=%d; stderr=%s", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("non-message events wrote to stdout: %q", stdout.String())
	}
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("database path from -store alias was not opened: %v", err)
	}
}

func TestRunFlagValidation(t *testing.T) {
	dbA := filepath.Join(t.TempDir(), "a.sqlite3")
	dbB := filepath.Join(t.TempDir(), "b.sqlite3")
	badArgs := [][]string{
		{"-workers", "0"},
		{"-workers", "65"},
		{"-max-reply-bytes", "0"},
		{"-task-ttl-sec", "0"},
		{"-rate-limit-per-min", "0"},
		{"-rate-limit-per-min", "601"},
		{"-rate-burst", "0"},
		{"-rate-burst", "1001"},
		{"-db", dbA, "-store", dbB},
		{"-does-not-exist"},
	}
	for _, args := range badArgs {
		var stdout, stderr bytes.Buffer
		code := run(args, strings.NewReader(""), &stdout, &stderr)
		if code != 2 {
			t.Errorf("run(%v) exit=%d, want 2; stderr=%s", args, code, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Errorf("run(%v) wrote to stdout: %q", args, stdout.String())
		}
	}
}

func TestSplitAdminsAndParseLevel(t *testing.T) {
	got := splitAdmins(" a , ,b,, c ")
	want := []string{"a", "b", "c"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("splitAdmins=%v, want %v", got, want)
	}
	for in, want := range map[string]slog.Level{
		"debug": slog.LevelDebug, "INFO": slog.LevelInfo, "warning": slog.LevelWarn,
		"WARN": slog.LevelWarn, "error": slog.LevelError, "nonsense": slog.LevelInfo,
	} {
		if got := parseLevel(in); got != want {
			t.Errorf("parseLevel(%q)=%v, want %v", in, got, want)
		}
	}
}

func TestRunPolicyFlagsWiring(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "policy.sqlite3")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("seed store.Open: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("seed store.Migrate: %v", err)
	}
	if err := st.UpsertAgent(ctx, store.Agent{
		AgentID: "agent-1", Arch: "amd64", OS: "linux", AgentVersion: "test-1", State: "online", Caps: []string{"ping"},
	}); err != nil {
		t.Fatalf("seed UpsertAgent: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("seed store.Close: %v", err)
	}

	readonlyAdmin := strings.Repeat("b2", 32)
	input := strings.Join([]string{
		`{"type":"message","from":"` + readonlyAdmin + `","message":"exec agent-1 ping"}`,
		`{"type":"message","from":"` + cliAdmin + `","message":"exec agent-1 ping"}`,
		`{"type":"message","from":"` + cliAdmin + `","message":"{\"id\":\"e1\",\"cmd\":\"exec agent-1 ping\"}"}`,
		`{"type":"message","from":"` + cliAdmin + `","message":"{\"id\":\"e2\",\"cmd\":\"exec agent-1 ping\"}"}`,
		`{"type":"message","from":"` + cliAdmin + `","message":"{\"id\":\"e3\",\"cmd\":\"exec agent-1 ping\"}"}`,
	}, "\n") + "\n"
	var stdout, stderr bytes.Buffer
	args := []string{
		"-db", dbPath, "-admins", cliAdmin, "-readonly-admins", readonlyAdmin,
		"-require-envelope-id", "-rate-limit-per-min", "60", "-rate-burst", "3",
		"-log-level", "error", "-workers", "1",
	}
	if code := run(args, strings.NewReader(input), &stdout, &stderr); code != 0 {
		t.Fatalf("run exit=%d, want 0; stderr=%s", code, stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("stdout lines=%d, want 5: %q", len(lines), stdout.String())
	}
	type sendLine struct {
		Type    string `json:"type"`
		To      string `json:"to"`
		Message string `json:"message"`
	}
	var sends []sendLine
	for i, line := range lines {
		var s sendLine
		if err := json.Unmarshal([]byte(line), &s); err != nil {
			t.Fatalf("stdout line %d is not JSON: %v", i, err)
		}
		sends = append(sends, s)
	}
	want := []struct {
		to   string
		text string
	}{
		{readonlyAdmin, "read-only admin"},
		{cliAdmin, "requires an envelope"},
		{cliAdmin, "queued task tox-"},
		{cliAdmin, "queued task tox-"},
		{cliAdmin, "rate limit exceeded"},
	}
	for i, w := range want {
		if sends[i].Type != "send" || sends[i].To != w.to || !strings.Contains(sends[i].Message, w.text) {
			t.Errorf("send %d=%+v, want to=%s containing %q", i, sends[i], w.to, w.text)
		}
	}

	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("verify store.Open: %v", err)
	}
	defer st2.Close()
	tasks, err := st2.ListTasks(ctx, 10)
	if err != nil {
		t.Fatalf("ListTasks: %v", err)
	}
	if len(tasks) != 2 {
		t.Fatalf("tasks=%d, want 2 (only the two enveloped commands)", len(tasks))
	}
}
