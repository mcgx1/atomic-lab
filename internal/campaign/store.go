package campaign

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// CampaignNode is the persisted per-node dispatch record. State reflects the
// last locally known task/assignment state; status fetches current task DTOs.
type CampaignNode struct {
	Index       int             `json:"index"`
	AgentID     string          `json:"agent_id"`
	Arch        string          `json:"arch,omitempty"`
	OS          string          `json:"os,omitempty"`
	TaskID      string          `json:"task_id"`
	Payload     json.RawMessage `json:"payload"`
	State       string          `json:"state"`
	Error       string          `json:"error,omitempty"`
	CreatedAt   int64           `json:"created_at,omitempty"`
	SubmittedAt *time.Time      `json:"submitted_at,omitempty"`
	CancelledAt *time.Time      `json:"cancelled_at,omitempty"`
}

// CampaignRecord is stored at campaigns/<name>.json. It never contains the API
// bearer token, only the non-secret API base URL used for audit context.
type CampaignRecord struct {
	CampaignID          string         `json:"campaign_id"`
	Name                string         `json:"name"`
	Vector              string         `json:"vector"`
	APIBase             string         `json:"api_base,omitempty"`
	CreatedAt           time.Time      `json:"created_at"`
	StartAt             *time.Time     `json:"start_at,omitempty"`
	APIScheduling       string         `json:"api_scheduling"`
	Priority            int            `json:"priority"`
	AllowedCIDRs        []string       `json:"allowed_cidrs"`
	ProtectedIPs        []string       `json:"protected_ips,omitempty"`
	DispatchConcurrency int            `json:"dispatch_concurrency"`
	Nodes               []CampaignNode `json:"nodes"`
	Notes               []string       `json:"notes,omitempty"`
}

// BuildRecord creates an unresolved campaign record from a plan. Nodes start
// in "not_submitted"; launch fills task states or submit errors.
func BuildRecord(p *Plan, apiBase string, dispatchConcurrency int, now time.Time) (*CampaignRecord, error) {
	if p == nil {
		return nil, errors.New("campaign: nil plan")
	}
	if dispatchConcurrency < 1 || dispatchConcurrency > MaxDispatchConcurrent {
		return nil, fmt.Errorf("campaign: dispatch concurrency %d outside 1..%d", dispatchConcurrency, MaxDispatchConcurrent)
	}
	rec := &CampaignRecord{
		CampaignID: p.CampaignID, Name: p.Name, Vector: p.Vector, APIBase: apiBase,
		CreatedAt: now.UTC(), StartAt: p.StartAt, APIScheduling: p.APIScheduling,
		Priority: p.Priority, AllowedCIDRs: append([]string(nil), p.AllowedCIDRs...),
		ProtectedIPs: append([]string(nil), p.ProtectedIPs...), DispatchConcurrency: dispatchConcurrency,
		Notes: append([]string(nil), p.Notes...),
	}
	rec.Nodes = make([]CampaignNode, 0, len(p.Nodes))
	for _, n := range p.Nodes {
		rec.Nodes = append(rec.Nodes, CampaignNode{
			Index: n.Index, AgentID: n.AgentID, Arch: n.Arch, OS: n.OS,
			TaskID: n.TaskID, Payload: append(json.RawMessage(nil), n.Payload...), State: "not_submitted",
		})
	}
	return rec, nil
}

// CampaignFilePath validates name and returns campaignsDir/<name>.json.
func CampaignFilePath(dir, name string) (string, error) {
	if err := ValidateCampaignName(name); err != nil {
		return "", err
	}
	if dir == "" {
		dir = "campaigns"
	}
	return filepath.Join(dir, name+".json"), nil
}

// SaveRecord writes the campaign record atomically via a temporary file in
// the same directory. The token is not part of the record.
func SaveRecord(path string, rec *CampaignRecord) error {
	if rec == nil {
		return errors.New("campaign: nil record")
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("campaign: encode campaign record: %w", err)
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("campaign: create campaign dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".campaign-*.tmp")
	if err != nil {
		return fmt.Errorf("campaign: create temp record: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("campaign: chmod temp record: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("campaign: write temp record: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("campaign: close temp record: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("campaign: install campaign record: %w", err)
	}
	cleanup = false
	return nil
}

// LoadRecord reads and validates a campaign record. It rejects a record whose
// path name and embedded campaign name disagree.
func LoadRecord(path string) (*CampaignRecord, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("campaign: read record: %w", err)
	}
	var rec CampaignRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, fmt.Errorf("campaign: decode record: %w", err)
	}
	if err := ValidateCampaignName(rec.Name); err != nil {
		return nil, err
	}
	if err := ValidateCampaignID(rec.CampaignID); err != nil {
		return nil, err
	}
	if len(rec.Nodes) == 0 {
		return nil, errors.New("campaign: record has no nodes")
	}
	if len(rec.Nodes) > MaxCampaignNodes {
		return nil, fmt.Errorf("campaign: record has %d nodes, max %d", len(rec.Nodes), MaxCampaignNodes)
	}
	want := rec.Name + ".json"
	if filepath.Base(path) != want {
		return nil, fmt.Errorf("campaign: record name %q does not match file %q", rec.Name, filepath.Base(path))
	}
	return &rec, nil
}
