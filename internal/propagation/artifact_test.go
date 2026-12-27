package propagation

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

func TestArtifactValidateAndTamper(t *testing.T) {
	data := []byte("agent-binary-payload")
	a := NewArtifact("agent-linux-amd64", "0.1.0", "linux", "amd64", data)
	if err := a.Validate(); err != nil {
		t.Fatalf("valid artifact rejected: %v", err)
	}
	if a.Size != int64(len(data)) || len(a.SHA256) != 64 {
		t.Fatalf("bad metadata: %+v", a)
	}
	tampered := a
	tampered.Data = []byte("tampered-payload")
	if err := tampered.Validate(); err == nil {
		t.Fatal("tampered artifact should fail validation")
	}
	empty := Artifact{}
	if err := empty.Validate(); err == nil {
		t.Fatal("empty artifact should fail")
	}
	wrongSize := a
	wrongSize.Size = a.Size + 1
	if err := wrongSize.Validate(); err == nil {
		t.Fatal("wrong size should fail")
	}
}

func TestDeliverOverSSHExecutor(t *testing.T) {
	srv := startMockSSH(t, "labuser", "labpass")
	conn := NewSSHConnector(quietLogger())
	conn.Timeout = 2 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	target := Target{Address: "127.0.0.1", Port: srv.ln.Addr().(*net.TCPAddr).Port, Protocol: "ssh"}
	exec, err := conn.Dial(ctx, target, Credential{Username: "labuser", Password: "labpass"})
	if err != nil {
		t.Fatal(err)
	}
	defer exec.Close()
	artifact := NewArtifact("agent-linux-amd64", "0.1.0", "linux", "amd64", []byte("deliver-me"))
	dr, err := Deliver(ctx, exec, artifact, "/tmp/.lab-agent-deliver", 0o700)
	if err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if !dr.Verified || !dr.Started || dr.Path != "/tmp/.lab-agent-deliver" {
		t.Fatalf("unexpected delivery result: %+v", dr)
	}
	srv.mu.Lock()
	got := srv.uploads["/tmp/.lab-agent-deliver"]
	started := srv.started["/tmp/.lab-agent-deliver"]
	mode := srv.modes["/tmp/.lab-agent-deliver"]
	srv.mu.Unlock()
	if !bytes.Equal(got, artifact.Data) || !started || mode != "0700" {
		t.Fatalf("remote state wrong: data=%q started=%v mode=%q", got, started, mode)
	}
	if _, err := Deliver(ctx, exec, artifact, "relative/path", 0o700); err == nil {
		t.Fatal("relative remote path should fail")
	}
}

func TestExpandTargetsAndRunJob(t *testing.T) {
	// /30 skips network and broadcast -> .1 and .2.
	scope, err := NewScope([]string{"192.168.56.0/24", "127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	targets, err := ExpandTargets([]string{"192.168.56.0/30"}, []int{22}, "ssh", scope, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || targets[0].Address != "192.168.56.1" || targets[1].Address != "192.168.56.2" {
		t.Fatalf("unexpected expanded targets: %+v", targets)
	}
	if _, err := ExpandTargets([]string{"192.168.56.0/24"}, []int{22}, "ssh", scope, 10); err == nil {
		t.Fatal("oversized target expansion should fail")
	}
	if _, err := ExpandTargets([]string{"not-a-cidr"}, []int{22}, "ssh", scope, 100); err == nil {
		t.Fatal("invalid CIDR should fail")
	}

	srv := startMockSSH(t, "labuser", "labpass")
	prop := NewPropagator(scope, nil, quietLogger())
	port := srv.ln.Addr().(*net.TCPAddr).Port
	artifact := NewArtifact("agent-linux-amd64", "0.1.0", "linux", "amd64", []byte("job-agent-bytes"))
	spec := JobSpec{
		JobID:   "job-1",
		Targets: []Target{{Address: "127.0.0.1", Port: port, Protocol: "ssh"}},
		Credentials: []Credential{
			{ID: "bad", Username: "labuser", Password: "wrong"},
			{ID: "good", Username: "labuser", Password: "labpass"},
		},
		Artifact: &artifact, RemotePath: "/tmp/.lab-job-agent", Concurrency: 2, PerTargetTimeout: 8 * time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	report := prop.RunJob(ctx, spec)
	if report.Total != 1 || len(report.Results) != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	res := report.Results[0]
	if res.Status != "delivered" || res.CredentialID != "good" || res.RemotePath != "/tmp/.lab-job-agent" {
		t.Fatalf("unexpected target result: %+v", res)
	}
	srv.mu.Lock()
	started := srv.started["/tmp/.lab-job-agent"]
	uploaded := append([]byte(nil), srv.uploads["/tmp/.lab-job-agent"]...)
	srv.mu.Unlock()
	if !started || !bytes.Equal(uploaded, artifact.Data) {
		t.Fatalf("job delivery did not reach mock host: started=%v uploaded=%q", started, uploaded)
	}
	// Report JSON must never contain the password.
	raw, _ := json.Marshal(report)
	if strings.Contains(string(raw), "labpass") || strings.Contains(string(raw), "wrong") {
		t.Fatalf("report leaked credentials: %s", raw)
	}
	// With OnlineCheck returning true status becomes online.
	spec.OnlineCheck = func(ctx context.Context, t Target) bool { return true }
	report2 := prop.RunJob(ctx, spec)
	if len(report2.Results) != 1 || report2.Results[0].Status != "online" {
		t.Fatalf("expected online status: %+v", report2.Results)
	}
	// Out-of-scope target is never dialed.
	outside := JobSpec{Targets: []Target{{Address: "192.168.57.10", Port: 22, Protocol: "ssh"}}, Credentials: spec.Credentials, Concurrency: 1}
	rep3 := prop.RunJob(ctx, outside)
	if len(rep3.Results) != 1 || rep3.Results[0].Status != "out_of_scope" {
		t.Fatalf("expected out_of_scope: %+v", rep3.Results)
	}
	// All wrong credentials -> auth_failed.
	spec.Credentials = []Credential{{ID: "bad", Username: "labuser", Password: "wrong"}}
	rep4 := prop.RunJob(ctx, spec)
	if len(rep4.Results) != 1 || rep4.Results[0].Status != "auth_failed" {
		t.Fatalf("expected auth_failed: %+v", rep4.Results)
	}
}
