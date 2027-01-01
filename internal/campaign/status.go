package campaign

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"
)

// ParseAttackResult extracts the attack vector stats and optional error message
// from a task result. The agent's successful output is {"stats":{...}}; an
// error may additionally include {"error":"..."}.
func ParseAttackResult(result json.RawMessage) (*TaskStats, string, error) {
	trimmed := bytes.TrimSpace(result)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, "", nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return nil, "", err
		}
		trimmed = bytes.TrimSpace([]byte(s))
	}
	var env struct {
		Stats *TaskStats `json:"stats"`
		Error string     `json:"error"`
	}
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return nil, "", err
	}
	return env.Stats, env.Error, nil
}

// BuildStatusReport combines the persisted campaign node list with fetched
// task DTOs. tasks/fetchErrs are keyed by task id; a fetch error marks only
// that node as query_error and never hides the rest of the campaign.
func BuildStatusReport(rec *CampaignRecord, tasks map[string]Task, fetchErrs map[string]error, now time.Time) StatusReport {
	report := StatusReport{CampaignID: rec.CampaignID, Name: rec.Name, CheckedAt: now.UTC()}
	if len(rec.Nodes) == 0 {
		return report
	}
	report.Nodes = make([]NodeStatus, 0, len(rec.Nodes))
	report.Summary.Total = len(rec.Nodes)
	for _, node := range rec.Nodes {
		ns := NodeStatus{Index: node.Index, AgentID: node.AgentID, TaskID: node.TaskID}
		if err, ok := fetchErrs[node.TaskID]; ok && err != nil {
			ns.State = "query_error"
			ns.Error = err.Error()
			report.Summary.QueryErrors++
			report.Nodes = append(report.Nodes, ns)
			report.Failed = append(report.Failed, ns)
			continue
		}
		task, ok := tasks[node.TaskID]
		if !ok {
			ns.State = "unknown"
			ns.Error = "task not present in API response"
			report.Summary.Unknown++
			report.Nodes = append(report.Nodes, ns)
			report.Failed = append(report.Failed, ns)
			continue
		}
		state := strings.ToLower(strings.TrimSpace(task.State))
		if state == "" {
			state = "unknown"
		}
		ns.State = state
		ns.Error = task.Error
		if code := extractErrorCode(task.Error); code != "" {
			ns.ErrorCode = code
		}
		if stats, resultErr, err := ParseAttackResult(task.Result); err == nil {
			ns.Stats = stats
			if ns.Error == "" && resultErr != "" {
				ns.Error = resultErr
			}
		}
		if ns.Stats != nil {
			report.Summary.Stats.Attempts += ns.Stats.Attempts
			report.Summary.Stats.Sent += ns.Stats.Sent
			report.Summary.Stats.Bytes += ns.Stats.Bytes
			report.Summary.Stats.Errors += ns.Stats.Errors
			report.Summary.Stats.NodesWithStat++
		}
		switch state {
		case "succeeded":
			report.Summary.Succeeded++
		case "failed":
			report.Summary.Failed++
			report.Failed = append(report.Failed, ns)
		case "pending", "assigned", "running", "queued", "leased", "accepted":
			report.Summary.InProgress++
		case "cancelled", "canceled":
			report.Summary.Cancelled++
		case "expired":
			report.Summary.Expired++
			report.Failed = append(report.Failed, ns)
		case "needs_reconcile":
			report.Summary.NeedsReconcile++
			report.Failed = append(report.Failed, ns)
		default:
			report.Summary.Unknown++
			report.Failed = append(report.Failed, ns)
		}
		report.Nodes = append(report.Nodes, ns)
	}
	return report
}

func extractErrorCode(errText string) string {
	errText = strings.TrimSpace(errText)
	if !strings.HasPrefix(errText, "ERR_") {
		return ""
	}
	if i := strings.IndexAny(errText, ": "); i >= 0 {
		return errText[:i]
	}
	return errText
}
