package campaign

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func testAgents() []Agent {
	return []Agent{
		{AgentID: "agent-b", Arch: "arm64", OS: "linux", Online: true},
		{AgentID: "agent-a", Arch: "amd64", OS: "linux", Online: true},
	}
}

func basePlanInput() PlanInput {
	return PlanInput{
		CampaignID: "lab-http-20270101T000000Z-abcd1234", Name: "lab-http", Vector: "http",
		URLs: []string{"http://127.0.0.1:8080/a?x=1"}, AllowedCIDRs: []string{"127.0.0.0/8"},
		Rate: 200, Concurrency: 4, DurationSec: 15, MaxRequests: 500, TimeoutMs: 2000, Priority: 7,
	}
}

func TestBuildPlanPerAgentPayloadAndTasks(t *testing.T) {
	in := basePlanInput()
	in.ExtraOptions = map[string]any{"method": "POST", "payload_size": 32}
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	plan, err := BuildPlan(in, testAgents(), now)
	if err != nil {
		t.Fatal(err)
	}
	if plan.CampaignID != in.CampaignID || plan.NodeCount != 2 || len(plan.Nodes) != 2 {
		t.Fatalf("plan metadata=%+v", plan)
	}
	if plan.APIScheduling != "immediate" || plan.Rate != 200 || plan.Concurrency != 4 ||
		plan.DurationSec != 15 || plan.MaxRequests != 500 || plan.TimeoutMs != 2000 || plan.Priority != 7 {
		t.Fatalf("plan normalized fields=%+v", plan)
	}
	if plan.Nodes[0].AgentID != "agent-a" || plan.Nodes[1].AgentID != "agent-b" {
		t.Fatalf("nodes not sorted: %+v", plan.Nodes)
	}
	if plan.Nodes[0].Index != 1 || plan.Nodes[1].Index != 2 ||
		!strings.HasPrefix(plan.Nodes[0].TaskID, "task-"+in.CampaignID+"-001-") ||
		!strings.HasPrefix(plan.Nodes[1].TaskID, "task-"+in.CampaignID+"-002-") {
		t.Fatalf("task ids=%q/%q", plan.Nodes[0].TaskID, plan.Nodes[1].TaskID)
	}
	for _, node := range plan.Nodes {
		var payload map[string]any
		if err := json.Unmarshal(node.Payload, &payload); err != nil {
			t.Fatalf("node payload: %v", err)
		}
		if payload["vector"] != "http" || payload["rate"].(float64) != 200 ||
			payload["concurrency"].(float64) != 4 || payload["duration_sec"].(float64) != 15 ||
			payload["max_requests"].(float64) != 500 || payload["timeout_ms"].(float64) != 2000 {
			t.Fatalf("payload core fields=%v", payload)
		}
		if payload["method"] != "POST" || payload["payload_size"].(float64) != 32 {
			t.Fatalf("payload extra fields=%v", payload)
		}
		if _, exists := payload["start_at"]; exists {
			t.Fatal("start_at must not be embedded in the agent attack payload")
		}
		if _, exists := payload["targets"]; exists {
			t.Fatal("URL vector unexpectedly embedded targets")
		}
		urls, _ := payload["urls"].([]any)
		if len(urls) != 1 || urls[0] != "http://127.0.0.1:8080/a?x=1" {
			t.Fatalf("payload urls=%v", payload["urls"])
		}
		cidrs, _ := payload["allowed_cidrs"].([]any)
		if len(cidrs) != 1 || cidrs[0] != "127.0.0.0/8" {
			t.Fatalf("payload allowed_cidrs=%v", payload["allowed_cidrs"])
		}
	}
	reqs := plan.TaskRequests()
	if len(reqs) != 2 || reqs[0].Type != "attack" || reqs[0].TargetSelector != "agent-a" ||
		reqs[0].ID != plan.Nodes[0].TaskID || reqs[1].TargetSelector != "agent-b" || reqs[0].Priority != 7 {
		t.Fatalf("task requests=%+v", reqs)
	}
	body, err := json.Marshal(reqs[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "start_at") {
		t.Fatalf("task request unexpectedly contains start_at: %s", body)
	}
}

func TestBuildPlanDefaultsAndStartAt(t *testing.T) {
	in := basePlanInput()
	in.Rate, in.Concurrency, in.DurationSec, in.MaxRequests, in.TimeoutMs = 0, 0, 0, 0, 0
	start := time.Date(2027, 2, 3, 13, 5, 6, 0, time.FixedZone("UTC+8", 8*3600))
	in.StartAt = &start
	now := time.Date(2027, 2, 3, 3, 0, 0, 0, time.UTC)
	plan, err := BuildPlan(in, testAgents(), now)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Rate != DefaultRate || plan.Concurrency != DefaultConcurrency || plan.DurationSec != DefaultDurationSec ||
		plan.MaxRequests != DefaultMaxRequests || plan.TimeoutMs != DefaultTimeoutMs {
		t.Fatalf("defaults not applied: %+v", plan)
	}
	if plan.StartAt == nil || !plan.StartAt.Equal(start) || plan.StartAt.Location() != time.UTC {
		t.Fatalf("start_at=%v, want UTC %v", plan.StartAt, start.UTC())
	}
	if plan.APIScheduling != "client_wait_until_start_at" {
		t.Fatalf("api scheduling=%s", plan.APIScheduling)
	}
	for _, node := range plan.Nodes {
		if node.StartAt == nil || !node.StartAt.Equal(start.UTC()) {
			t.Fatalf("node start_at=%v", node.StartAt)
		}
	}
	if got, want := StartDelay(plan.StartAt, now), plan.StartAt.Sub(now); got != want {
		t.Fatalf("StartDelay=%v want %v", got, want)
	}
	if StartDelay(plan.StartAt, plan.StartAt.Add(time.Second)) != 0 {
		t.Fatal("past start_at should have zero delay")
	}
	if StartDelay(nil, now) != 0 {
		t.Fatal("nil start_at should have zero delay")
	}
}

func TestBuildPlanScopeAndTargetRules(t *testing.T) {
	t.Run("out of scope URL", func(t *testing.T) {
		in := basePlanInput()
		in.AllowedCIDRs = []string{"10.0.0.0/8"}
		_, err := BuildPlan(in, testAgents(), time.Now())
		if !errors.Is(err, ErrOutOfScope) {
			t.Fatalf("error=%v, want ErrOutOfScope", err)
		}
	})
	t.Run("hostname URL rejected", func(t *testing.T) {
		in := basePlanInput()
		in.URLs = []string{"http://localhost:8080/"}
		_, err := BuildPlan(in, testAgents(), time.Now())
		if !errors.Is(err, ErrOutOfScope) {
			t.Fatalf("error=%v, want ErrOutOfScope", err)
		}
	})
	t.Run("empty allowed cidr", func(t *testing.T) {
		in := basePlanInput()
		in.AllowedCIDRs = nil
		if _, err := BuildPlan(in, testAgents(), time.Now()); err == nil {
			t.Fatal("empty allowed_cidrs accepted")
		}
	})
	t.Run("public cidr rejected by default", func(t *testing.T) {
		in := basePlanInput()
		in.AllowedCIDRs = []string{"8.8.8.0/24"}
		in.URLs = []string{"http://8.8.8.8:80/"}
		if _, err := BuildPlan(in, testAgents(), time.Now()); err == nil {
			t.Fatal("public CIDR accepted without explicit override")
		}
	})
	t.Run("public cidr explicit override", func(t *testing.T) {
		in := basePlanInput()
		in.AllowedCIDRs = []string{"8.8.8.0/24"}
		in.URLs = []string{"http://8.8.8.8:80/"}
		in.AllowPublicCIDR = true
		if _, err := BuildPlan(in, testAgents(), time.Now()); err != nil {
			t.Fatalf("explicit public override rejected: %v", err)
		}
	})
	t.Run("udp target in scope", func(t *testing.T) {
		in := basePlanInput()
		in.Vector = "udp"
		in.URLs = nil
		in.Targets = []string{"10.1.2.3:9000"}
		in.AllowedCIDRs = []string{"10.0.0.0/8"}
		plan, err := BuildPlan(in, testAgents(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		var payload map[string]any
		if err := json.Unmarshal(plan.Nodes[0].Payload, &payload); err != nil {
			t.Fatal(err)
		}
		targets, _ := payload["targets"].([]any)
		if len(targets) != 1 || targets[0] != "10.1.2.3:9000" {
			t.Fatalf("targets=%v", payload["targets"])
		}
		if _, exists := payload["urls"]; exists {
			t.Fatal("non-URL vector unexpectedly embedded urls")
		}
	})
	t.Run("target out of scope", func(t *testing.T) {
		in := basePlanInput()
		in.Vector = "udp"
		in.URLs = nil
		in.Targets = []string{"192.168.1.10:9000"}
		_, err := BuildPlan(in, testAgents(), time.Now())
		if !errors.Is(err, ErrOutOfScope) {
			t.Fatalf("error=%v, want ErrOutOfScope", err)
		}
	})
	t.Run("hostname target rejected", func(t *testing.T) {
		in := basePlanInput()
		in.Vector = "udp"
		in.URLs = nil
		in.Targets = []string{"example.com:9000"}
		_, err := BuildPlan(in, testAgents(), time.Now())
		if !errors.Is(err, ErrOutOfScope) {
			t.Fatalf("error=%v, want ErrOutOfScope", err)
		}
	})
	t.Run("url and target mismatch", func(t *testing.T) {
		in := basePlanInput()
		in.Targets = []string{"127.0.0.1:9000"}
		if _, err := BuildPlan(in, testAgents(), time.Now()); err == nil {
			t.Fatal("URL vector accepted --target")
		}
		in = basePlanInput()
		in.Vector = "udp"
		in.Targets = []string{"127.0.0.1:9000"}
		if _, err := BuildPlan(in, testAgents(), time.Now()); err == nil {
			t.Fatal("non-URL vector accepted --url")
		}
	})
}

func TestBuildPlanRejectsBadInputs(t *testing.T) {
	tests := []struct {
		name string
		edit func(*PlanInput, *[]Agent)
	}{
		{name: "empty agents", edit: func(_ *PlanInput, a *[]Agent) { *a = nil }},
		{name: "unknown vector", edit: func(in *PlanInput, _ *[]Agent) { in.Vector = "teleport" }},
		{name: "rate high", edit: func(in *PlanInput, _ *[]Agent) { in.Rate = MaxRate + 1 }},
		{name: "rate negative", edit: func(in *PlanInput, _ *[]Agent) { in.Rate = -1 }},
		{name: "concurrency high", edit: func(in *PlanInput, _ *[]Agent) { in.Concurrency = MaxConcurrency + 1 }},
		{name: "duration high", edit: func(in *PlanInput, _ *[]Agent) { in.DurationSec = MaxDurationSec + 1 }},
		{name: "max requests high", edit: func(in *PlanInput, _ *[]Agent) { in.MaxRequests = MaxRequestsCap + 1 }},
		{name: "timeout high", edit: func(in *PlanInput, _ *[]Agent) { in.TimeoutMs = MaxTimeoutMs + 1 }},
		{name: "priority high", edit: func(in *PlanInput, _ *[]Agent) { in.Priority = 101 }},
		{name: "reserved extra", edit: func(in *PlanInput, _ *[]Agent) {
			in.ExtraOptions = map[string]any{"allowed_cidrs": []string{"0.0.0.0/0"}}
		}},
		{name: "start_at in extra", edit: func(in *PlanInput, _ *[]Agent) {
			in.ExtraOptions = map[string]any{"start_at": "2027-01-01T00:00:00Z"}
		}},
		{name: "bad campaign id", edit: func(in *PlanInput, _ *[]Agent) { in.CampaignID = "../escape" }},
		{name: "bad campaign name", edit: func(in *PlanInput, _ *[]Agent) { in.Name = "../escape" }},
		{name: "empty URLs", edit: func(in *PlanInput, _ *[]Agent) { in.URLs = nil }},
		{name: "duplicate agents", edit: func(_ *PlanInput, a *[]Agent) {
			*a = append(*a, (*a)[0])
		}},
		{name: "bad protected ip", edit: func(in *PlanInput, _ *[]Agent) { in.ProtectedIPs = []string{"not-an-ip"} }},
		{name: "h2 wrong scheme for mode", edit: func(in *PlanInput, _ *[]Agent) {
			in.Vector = "h2-ping"
			in.URLs = []string{"https://127.0.0.1:8443/"}
			in.ExtraOptions = map[string]any{"h2_mode": "h2c-prior"}
		}},
		{name: "h2 mixed schemes", edit: func(in *PlanInput, _ *[]Agent) {
			in.Vector = "h2-ping"
			in.URLs = []string{"http://127.0.0.1:8080/", "https://127.0.0.1:8443/"}
		}},
		{name: "slowread https", edit: func(in *PlanInput, _ *[]Agent) {
			in.Vector = "slowread"
			in.URLs = []string{"https://127.0.0.1:8443/"}
		}},
		{name: "h2_mode wrong type", edit: func(in *PlanInput, _ *[]Agent) {
			in.Vector = "h2-ping"
			in.URLs = []string{"http://127.0.0.1:8080/"}
			in.ExtraOptions = map[string]any{"h2_mode": 42}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := basePlanInput()
			agents := testAgents()
			tc.edit(&in, &agents)
			if _, err := BuildPlan(in, agents, time.Now()); err == nil {
				t.Fatal("BuildPlan accepted invalid input")
			}
		})
	}
	in := basePlanInput()
	_, err := BuildPlan(in, nil, time.Now())
	if !errors.Is(err, ErrNoAgents) {
		t.Fatalf("empty agents error=%v, want ErrNoAgents", err)
	}
}

func TestBuildPlanH2AndEdgeOptions(t *testing.T) {
	in := basePlanInput()
	in.Vector = "h2-ping"
	in.URLs = []string{"http://127.0.0.1:8080/h2"}
	in.ExtraOptions = map[string]any{"h2_mode": "h2c-prior", "tls_ca_file": "/tmp/unused.pem"}
	plan, err := BuildPlan(in, testAgents(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(plan.Nodes[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["h2_mode"] != "h2c-prior" || payload["tls_ca_file"] != "/tmp/unused.pem" {
		t.Fatalf("h2 options not preserved: %v", payload)
	}
	if !strings.Contains(strings.Join(plan.Notes, " "), "http2 mode: h2c-prior") {
		t.Fatalf("notes=%v", plan.Notes)
	}
}

func TestGenerateCampaignIDAndNames(t *testing.T) {
	now := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	id, err := GenerateCampaignID("lab-01", now, []byte{1, 2, 3, 4})
	if err != nil {
		t.Fatal(err)
	}
	if id != "lab-01-20270102T030405Z-01020304" {
		t.Fatalf("id=%q", id)
	}
	if err := ValidateCampaignID(id); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCampaignName("../bad"); err == nil {
		t.Fatal("path-like campaign name accepted")
	}
	if _, err := GenerateCampaignID("lab", now, []byte{1, 2}); err == nil {
		t.Fatal("short randomness accepted")
	}
}
