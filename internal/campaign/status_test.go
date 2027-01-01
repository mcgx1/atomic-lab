package campaign

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func statusRecord() *CampaignRecord {
	return &CampaignRecord{
		CampaignID: "status-test-20270101T000000Z-abcd1234", Name: "status-test",
		Nodes: []CampaignNode{
			{Index: 1, AgentID: "a", TaskID: "t1", State: "pending"},
			{Index: 2, AgentID: "b", TaskID: "t2", State: "pending"},
			{Index: 3, AgentID: "c", TaskID: "t3", State: "pending"},
			{Index: 4, AgentID: "d", TaskID: "t4", State: "pending"},
			{Index: 5, AgentID: "e", TaskID: "t5", State: "pending"},
			{Index: 6, AgentID: "f", TaskID: "t6", State: "pending"},
		},
	}
}

func TestBuildStatusReportAggregationAndFailures(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	tasks := map[string]Task{
		"t1": {ID: "t1", State: "succeeded", Result: json.RawMessage(`{"stats":{"attempts":10,"sent":8,"bytes":1000,"errors":1}}`)},
		"t2": {ID: "t2", State: "failed", Error: "ERR_ATTACK_FAILED: boom", Result: json.RawMessage(`{"stats":{"attempts":5,"sent":2,"bytes":300,"errors":4},"error":"target rejected"}`)},
		"t3": {ID: "t3", State: "pending"},
		"t4": {ID: "t4", State: "assigned"},
		"t5": {ID: "t5", State: "expired", Error: "ERR_LEASE_EXPIRED: lease expired"},
	}
	fetchErrs := map[string]error{"t6": errors.New("HTTP 503 unavailable")}
	report := BuildStatusReport(statusRecord(), tasks, fetchErrs, now)
	if report.CampaignID == "" || report.Name != "status-test" || !report.CheckedAt.Equal(now) {
		t.Fatalf("report metadata=%+v", report)
	}
	if report.Summary.Total != 6 || report.Summary.Succeeded != 1 || report.Summary.Failed != 1 ||
		report.Summary.InProgress != 2 || report.Summary.Expired != 1 || report.Summary.QueryErrors != 1 {
		t.Fatalf("summary=%+v", report.Summary)
	}
	if report.Summary.Stats.Attempts != 15 || report.Summary.Stats.Sent != 10 ||
		report.Summary.Stats.Bytes != 1300 || report.Summary.Stats.Errors != 5 || report.Summary.Stats.NodesWithStat != 2 {
		t.Fatalf("aggregate stats=%+v", report.Summary.Stats)
	}
	if len(report.Failed) != 3 {
		t.Fatalf("failed nodes=%+v, want failed+expired+query_error", report.Failed)
	}
	byID := map[string]NodeStatus{}
	for _, n := range report.Nodes {
		byID[n.TaskID] = n
	}
	if byID["t2"].ErrorCode != "ERR_ATTACK_FAILED" || byID["t2"].Error == "" || byID["t2"].Stats == nil {
		t.Fatalf("failed node=%+v", byID["t2"])
	}
	if byID["t5"].ErrorCode != "ERR_LEASE_EXPIRED" || byID["t6"].State != "query_error" || byID["t6"].Error == "" {
		t.Fatalf("expired/query nodes=%+v / %+v", byID["t5"], byID["t6"])
	}
	if byID["t1"].Stats == nil || byID["t1"].Stats.Sent != 8 {
		t.Fatalf("succeeded node stats=%+v", byID["t1"])
	}
	if report.Terminal() {
		t.Fatal("report with pending/in-progress/query_error should not be terminal")
	}
}

func TestStatusReportTerminalAndCancelled(t *testing.T) {
	rec := statusRecord()
	rec.Nodes = rec.Nodes[:2]
	tasks := map[string]Task{
		"t1": {ID: "t1", State: "succeeded", Result: json.RawMessage(`{"stats":{"attempts":1,"sent":1,"bytes":2,"errors":0}}`)},
		"t2": {ID: "t2", State: "cancelled"},
	}
	report := BuildStatusReport(rec, tasks, nil, time.Now())
	if report.Summary.Succeeded != 1 || report.Summary.Cancelled != 1 || len(report.Failed) != 0 {
		t.Fatalf("report=%+v", report)
	}
	if !report.Terminal() {
		t.Fatal("all-terminal report was not terminal")
	}
}

func TestParseAttackResultStringAndMalformed(t *testing.T) {
	stats, errText, err := ParseAttackResult(json.RawMessage(`"{\"stats\":{\"attempts\":2,\"sent\":1,\"bytes\":3,\"errors\":1},\"error\":\"wrapped\"}"`))
	if err != nil || stats == nil || stats.Attempts != 2 || stats.Sent != 1 || stats.Bytes != 3 || stats.Errors != 1 || errText != "wrapped" {
		t.Fatalf("stats=%+v errText=%q err=%v", stats, errText, err)
	}
	stats, errText, err = ParseAttackResult(json.RawMessage(`{"assignments":2,"succeeded":2}`))
	if err != nil || stats != nil || errText != "" {
		t.Fatalf("no-stats result=%+v/%q/%v", stats, errText, err)
	}
	if _, _, err := ParseAttackResult(json.RawMessage(`not-json`)); err == nil {
		t.Fatal("malformed result accepted")
	}
}
