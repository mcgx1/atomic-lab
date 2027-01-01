package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"atomic-lab/internal/propagation"
	"atomic-lab/internal/propagatorrpc"
)

var workerSSMarkerRE = regexp.MustCompile(`echo (ATOMIC_SS_[0-9a-f]+)`)

func startWorkerMockShellshock(t *testing.T) (string, int) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.49 (Unix)")
		ua := r.Header.Get("User-Agent")
		if strings.Contains(ua, "() { :; };") {
			if m := workerSSMarkerRE.FindStringSubmatch(ua); len(m) == 2 {
				_, _ = io.WriteString(w, m[1]+"\n")
				return
			}
			if strings.Contains(ua, "'id'") {
				_, _ = io.WriteString(w, "uid=0(root) gid=0(root)\n")
				return
			}
		}
		if r.URL.Path == "/cgi-bin/status" {
			_, _ = io.WriteString(w, "Status OK\n")
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port := 0
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}
	return host, port
}

func TestRunExploitJobShellshockCheckAndExploit(t *testing.T) {
	host, port := startWorkerMockShellshock(t)
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	job := &propagatorrpc.Job{
		ID: "job-exploit-worker", Mode: "exploit", Protocol: "http",
		Targets:   []propagatorrpc.TargetDTO{{Address: host, Port: port, Protocol: "http"}},
		PluginIDs: []string{"V-01-shellshock"}, CheckOnly: false, MaxExploitAttempts: 1,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	results, findings, counts := runExploitJob(ctx, scope, job, nil, 2, 3*time.Second)
	if len(results) != 1 || results[0].Status != "exploited" || results[0].Port != port {
		t.Fatalf("unexpected results: %+v", results)
	}
	if len(findings) != 1 || findings[0].PluginID != "V-01-shellshock" || findings[0].CheckStatus != "vulnerable" || findings[0].ExploitStatus != "success" {
		t.Fatalf("unexpected findings: %+v", findings)
	}
	if counts["exploited"] != 1 {
		t.Fatalf("unexpected counts: %v", counts)
	}

	// Check-only job must not exploit, only report vulnerable.
	job.CheckOnly = true
	results2, findings2, counts2 := runExploitJob(ctx, scope, job, nil, 2, 3*time.Second)
	if len(results2) != 1 || results2[0].Status != "vulnerable" {
		t.Fatalf("check-only results: %+v", results2)
	}
	if len(findings2) != 1 || findings2[0].CheckStatus != "vulnerable" || findings2[0].ExploitStatus != "not_attempted" {
		t.Fatalf("check-only findings: %+v", findings2)
	}
	if counts2["vulnerable"] != 1 || counts2["exploited"] != 0 {
		t.Fatalf("check-only counts: %v", counts2)
	}

	// Explicit out-of-scope target must be skipped before any network access.
	job.CheckOnly = false
	job.Targets = []propagatorrpc.TargetDTO{{Address: "192.168.57.10", Port: 80, Protocol: "http"}}
	results3, findings3, counts3 := runExploitJob(ctx, scope, job, nil, 1, time.Second)
	if len(results3) != 0 || len(findings3) != 0 || counts3["out_of_scope"] != 1 {
		t.Fatalf("out-of-scope handling wrong: results=%+v findings=%+v counts=%v", results3, findings3, counts3)
	}
}

func TestDeliverySupportAndStatusPriority(t *testing.T) {
	for _, kind := range []string{"ssh", "telnet", "shellshock-http", "docker-exec", "conn-shell", "react2shell-flight-exec", "xwiki-groovy-http"} {
		if !deliverySupportedKind(kind) {
			t.Fatalf("kind %q should support delivery", kind)
		}
	}
	if deliverySupportedKind("redis") {
		t.Fatal("redis executor must not be considered shell delivery-capable")
	}
	if !(exploitStatusPriority("delivered") > exploitStatusPriority("exploited") &&
		exploitStatusPriority("exploited") > exploitStatusPriority("vulnerable") &&
		exploitStatusPriority("vulnerable") > exploitStatusPriority("not_vulnerable")) {
		t.Fatal("status priority ordering wrong")
	}
}

func TestEffectiveHeartbeatClampedToLease(t *testing.T) {
	if got := effectiveHeartbeat(0, 0); got != 30*time.Second {
		t.Fatalf("default heartbeat=%v", got)
	}
	if got := effectiveHeartbeat(0, 5*time.Second); got != 5*time.Second {
		t.Fatalf("configured heartbeat=%v", got)
	}
	// A 5-minute configured heartbeat must be clamped to <= one third of the
	// remaining 90s lease, so the job cannot be re-leased before first renewal.
	leaseUntil := time.Now().Add(90 * time.Second).Unix()
	got := effectiveHeartbeat(leaseUntil, 5*time.Minute)
	if got > 31*time.Second || got < 25*time.Second {
		t.Fatalf("lease-clamped heartbeat=%v, want ~30s", got)
	}
	// Small configured heartbeat stays untouched.
	if got := effectiveHeartbeat(leaseUntil, 3*time.Second); got != 3*time.Second {
		t.Fatalf("small heartbeat changed=%v", got)
	}
}

func TestRunAutoJobProbesAndExploitsOpenPort(t *testing.T) {
	host, port := startWorkerMockShellshock(t)
	scope, err := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	prop := propagation.NewPropagator(scope, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	job := &propagatorrpc.Job{
		ID: "auto-open", Mode: "auto", Protocol: "http",
		Targets:   []propagatorrpc.TargetDTO{{Address: host, Port: port}},
		PluginIDs: []string{"V-01-shellshock"}, CheckOnly: false, MaxExploitAttempts: 1,
	}
	results, findings, stats := runAutoJob(ctx, prop, job, nil, nil, 2, 3*time.Second)
	if stats["auto_probed"] != 1 || stats["open_ports"] != 1 || stats["exploited"] != 1 {
		t.Fatalf("unexpected auto stats: %v", stats)
	}
	if len(results) != 1 || results[0].Status != "exploited" {
		t.Fatalf("unexpected auto results: %+v", results)
	}
	if len(findings) != 1 || findings[0].ExploitStatus != "success" || findings[0].PluginID != "V-01-shellshock" {
		t.Fatalf("unexpected auto findings: %+v", findings)
	}
	// A closed port must be filtered out by the probe before any plugin runs.
	closedJob := &propagatorrpc.Job{
		ID: "auto-closed", Mode: "auto", Protocol: "http",
		Targets:   []propagatorrpc.TargetDTO{{Address: "127.0.0.1", Port: 1}},
		PluginIDs: []string{"V-01-shellshock"}, CheckOnly: false,
	}
	results2, findings2, stats2 := runAutoJob(ctx, prop, closedJob, nil, nil, 1, time.Second)
	if len(results2) != 0 || len(findings2) != 0 || stats2["open_ports"] != 0 || stats2["no_open_ports"] != 1 {
		t.Fatalf("closed port auto handling: results=%+v findings=%+v stats=%v", results2, findings2, stats2)
	}
}

func TestRunAutoCheckOnlyDoesNotAttemptCredentialsOrDelivery(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := 0
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}
	var received atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				buf := make([]byte, 512)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						received.Add(int64(n))
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	defer func() { ln.Close(); wg.Wait() }()

	scope, _ := propagation.NewScope([]string{"127.0.0.0/8"}, nil)
	prop := propagation.NewPropagator(scope, nil, nil)
	creds := []propagation.Credential{{ID: "lab", Username: "labuser", Password: "labpass"}}
	art := propagation.NewArtifact("tiny", "0.0.1", "linux", "amd64", []byte("#!/bin/sh\necho hi\n"))
	job := &propagatorrpc.Job{
		ID: "auto-check-only", Mode: "auto", Protocol: "ssh", CheckOnly: true,
		Targets:   []propagatorrpc.TargetDTO{{Address: "127.0.0.1", Port: port, Protocol: "ssh"}},
		PluginIDs: []string{"V-NONEXISTENT-PLUGIN"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	results, findings, stats := runAutoJob(ctx, prop, job, creds, &art, 2, time.Second)
	if stats["auto_probed"] != 1 || stats["open_ports"] != 1 {
		t.Fatalf("probe stats wrong: %v", stats)
	}
	_ = results
	_ = findings
	time.Sleep(150 * time.Millisecond)
	if n := received.Load(); n != 0 {
		t.Fatalf("check-only auto job sent %d bytes to the SSH target: credential propagation ran despite CheckOnly", n)
	}
}

func TestIsFatalHeartbeatError(t *testing.T) {
	fatal := []string{
		`propagatorrpc: /rpc/v1/jobs/j1/heartbeat status=409 body={"error":"stale lease"}`,
		`propagatorrpc: /rpc/v1/jobs/j1/heartbeat status=403 body={"error":"forbidden"}`,
		`propagatorrpc: /rpc/v1/jobs/j1/heartbeat status=404 body={"error":"missing"}`,
	}
	for _, m := range fatal {
		if !isFatalHeartbeatError(errors.New(m)) {
			t.Errorf("expected fatal heartbeat error for %q", m)
		}
	}
	transient := []string{
		`Post "https://127.0.0.1:7443/rpc/v1/jobs/j1/heartbeat": dial tcp 127.0.0.1:7443: connectex: No connection could be made`,
		`propagatorrpc: /rpc/v1/jobs/j1/heartbeat status=500 body=boom`,
		`propagatorrpc: /rpc/v1/jobs/j1/heartbeat status=503 body=unavailable`,
	}
	for _, m := range transient {
		if isFatalHeartbeatError(errors.New(m)) {
			t.Errorf("transient heartbeat error misclassified as fatal: %q", m)
		}
	}
	if isFatalHeartbeatError(nil) {
		t.Error("nil error must not be fatal")
	}
}
