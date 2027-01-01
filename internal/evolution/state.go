package evolution

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	StateSchema = "atomic.evolution.state/v1"

	StatusBaseline   = "baseline"
	StatusPlanned    = "planned"
	StatusBuilt      = "built"
	StatusRolledBack = "rolled_back"
	StatusRetired    = "retired"

	MaxOutcomeBatch = 10000
)

var ErrNotInitialized = errors.New("evolution: state is not initialized")

// GenerationRecord is the controller's ledger entry. The manifest is the
// immutable content-addressed description; the record points at it and
// tracks only lifecycle status. No binary is built in this MVP.
type GenerationRecord struct {
	Genotype       Genotype     `json:"genotype"`
	Status         string       `json:"status"`
	Mutation       string       `json:"mutation"`
	ManifestPath   string       `json:"manifest_path"`
	ManifestSHA256 string       `json:"manifest_sha256"`
	CreatedAt      string       `json:"created_at"`
	Build          *BuildRecord `json:"build,omitempty"`
}

// ObservationRecord is an operator-supplied aggregate. Counts must be
// disjoint: success means a positive result other than an online event,
// online is a positive retention/online event, failure is negative, and
// censored is excluded from reward. Positive evidence = success + online.
type ObservationRecord struct {
	ID           string `json:"id"`
	GenerationID string `json:"generation_id"`
	Success      int    `json:"success"`
	Failure      int    `json:"failure"`
	Online       int    `json:"online"`
	Censored     int    `json:"censored,omitempty"`
	Source       string `json:"source"`
	Note         string `json:"note,omitempty"`
	ObservedAt   string `json:"observed_at"`
	RecordedAt   string `json:"recorded_at"`
}

// DecisionRecord freezes the selector inputs and output at tick time.
type DecisionRecord struct {
	ID                   string   `json:"id"`
	At                   string   `json:"at"`
	Seed                 int64    `json:"seed"`
	Policy               Policy   `json:"policy"`
	Selector             Decision `json:"selector"`
	PlannedNewGeneration string   `json:"planned_new_generation,omitempty"`
	PlanOnly             bool     `json:"plan_only"`
}

// State is the sole mutable controller ledger, stored at evolution/state.json.
// Secrets (tokens, passwords, enrollment tokens) are never fields here.
type State struct {
	Schema               string              `json:"schema"`
	InitializedAt        string              `json:"initialized_at"`
	UpdatedAt            string              `json:"updated_at"`
	BaselineGenerationID string              `json:"baseline_generation_id"`
	ActiveGenerationID   string              `json:"active_generation_id"`
	NextOrdinal          int                 `json:"next_ordinal"`
	Halted               bool                `json:"halted"`
	HaltReason           string              `json:"halt_reason,omitempty"`
	HaltedAt             string              `json:"halted_at,omitempty"`
	RollbackCount        int                 `json:"rollback_count"`
	LastRollbackAt       string              `json:"last_rollback_at,omitempty"`
	Generations          []GenerationRecord  `json:"generations"`
	Observations         []ObservationRecord `json:"observations"`
	Decisions            []DecisionRecord    `json:"decisions"`
	LastC2               *C2Snapshot         `json:"last_c2,omitempty"`
}

func StatePath(root string) string { return filepath.Join(root, "state.json") }

func parseStoredTime(value string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, errors.New("timestamp is not RFC3339")
	}
	return t, nil
}

func cleanShortText(value string, max int, allowEmpty bool) bool {
	if value == "" {
		return allowEmpty
	}
	if len(value) > max {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validSource(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for _, r := range value {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == ':' || r == '-') {
			return false
		}
	}
	return true
}

func validateObservationRecord(o ObservationRecord) error {
	if o.ID == "" || !cleanShortText(o.ID, 64, false) {
		return errors.New("state: invalid observation id")
	}
	if o.GenerationID == "" {
		return errors.New("state: observation generation_id is empty")
	}
	for name, n := range map[string]int{"success": o.Success, "failure": o.Failure, "online": o.Online, "censored": o.Censored} {
		if n < 0 || n > MaxOutcomeBatch {
			return fmt.Errorf("state: observation %s count for %s must be in [0,%d]", o.ID, name, MaxOutcomeBatch)
		}
	}
	if o.Success+o.Failure+o.Online+o.Censored == 0 {
		return fmt.Errorf("state: observation %s has no outcomes", o.ID)
	}
	if !validSource(o.Source) {
		return fmt.Errorf("state: observation %s has invalid source", o.ID)
	}
	if !cleanShortText(o.Note, 256, true) {
		return fmt.Errorf("state: observation %s note is too long or contains control characters", o.ID)
	}
	if _, err := parseStoredTime(o.ObservedAt); err != nil {
		return fmt.Errorf("state: observation %s observed_at: %w", o.ID, err)
	}
	if _, err := parseStoredTime(o.RecordedAt); err != nil {
		return fmt.Errorf("state: observation %s recorded_at: %w", o.ID, err)
	}
	return nil
}

// ValidateState performs structural and referential checks. Manifest bytes
// are verified separately by verifyStateManifests in the engine.
func ValidateState(s *State) error {
	if s == nil {
		return errors.New("state: nil")
	}
	if s.Schema != StateSchema {
		return fmt.Errorf("state: schema must be %q", StateSchema)
	}
	if _, err := parseStoredTime(s.InitializedAt); err != nil {
		return errors.New("state: invalid initialized_at")
	}
	if _, err := parseStoredTime(s.UpdatedAt); err != nil {
		return errors.New("state: invalid updated_at")
	}
	if s.RollbackCount < 0 {
		return errors.New("state: rollback_count must not be negative")
	}
	if s.Halted {
		if strings.TrimSpace(s.HaltReason) == "" || !cleanShortText(s.HaltReason, 256, false) {
			return errors.New("state: halted state requires a short reason")
		}
		if _, err := parseStoredTime(s.HaltedAt); err != nil {
			return errors.New("state: halted state requires halted_at")
		}
	} else if s.HaltReason != "" || s.HaltedAt != "" {
		return errors.New("state: halt metadata present while not halted")
	}
	if s.RollbackCount > 0 {
		if _, err := parseStoredTime(s.LastRollbackAt); err != nil {
			return errors.New("state: rollback_count requires last_rollback_at")
		}
	}
	if len(s.Generations) == 0 {
		return errors.New("state: no baseline generation")
	}
	if s.BaselineGenerationID != "evo-g0000" {
		return errors.New("state: baseline_generation_id must be evo-g0000")
	}
	if s.ActiveGenerationID != s.BaselineGenerationID {
		return errors.New("state: active_generation_id must remain on the baseline in dry-run mode")
	}
	ids := make(map[string]struct{}, len(s.Generations))
	ordinals := make(map[int]struct{}, len(s.Generations))
	maxOrdinal := -1
	baselineCount := 0
	for i, rec := range s.Generations {
		gt := rec.Genotype.Normalize()
		if err := gt.Validate(); err != nil {
			return fmt.Errorf("state: generation %d: %w", i, err)
		}
		if _, dup := ids[gt.GenerationID]; dup {
			return fmt.Errorf("state: duplicate generation %q", gt.GenerationID)
		}
		if _, dup := ordinals[gt.Ordinal]; dup {
			return fmt.Errorf("state: duplicate ordinal %d", gt.Ordinal)
		}
		ids[gt.GenerationID] = struct{}{}
		ordinals[gt.Ordinal] = struct{}{}
		if gt.Ordinal > maxOrdinal {
			maxOrdinal = gt.Ordinal
		}
		switch rec.Status {
		case StatusBaseline:
			if gt.Ordinal != 0 || gt.GenerationID != s.BaselineGenerationID || i != 0 {
				return errors.New("state: only the first generation may be the baseline")
			}
			baseline := BaselineGenotype()
			got, _ := gt.CanonicalJSON()
			want, _ := baseline.CanonicalJSON()
			if !bytes.Equal(got, want) {
				return errors.New("state: baseline genotype has been altered")
			}
			baselineCount++
		case StatusPlanned, StatusBuilt, StatusRolledBack, StatusRetired:
			if gt.Ordinal == 0 {
				return errors.New("state: baseline must have status baseline")
			}
		default:
			return fmt.Errorf("state: generation %q has unsupported status %q", gt.GenerationID, rec.Status)
		}
		if _, err := parseStoredTime(rec.CreatedAt); err != nil {
			return fmt.Errorf("state: generation %q has invalid created_at", gt.GenerationID)
		}
		if !cleanShortText(rec.Mutation, 512, false) {
			return fmt.Errorf("state: generation %q has invalid mutation note", gt.GenerationID)
		}
		rel, err := manifestRelativePath(gt.GenerationID)
		if err != nil {
			return err
		}
		if rec.ManifestPath != rel {
			return fmt.Errorf("state: generation %q has unexpected manifest path", gt.GenerationID)
		}
		if len(rec.ManifestSHA256) != 64 {
			return fmt.Errorf("state: generation %q has invalid manifest_sha256", gt.GenerationID)
		}
		if rec.Status == StatusBuilt && rec.Build == nil {
			return fmt.Errorf("state: built generation %q is missing its build record", gt.GenerationID)
		}
		if rec.Build != nil {
			if rec.Status == StatusPlanned || rec.Status == StatusBaseline {
				return fmt.Errorf("state: generation %q has a build record while status is %s", gt.GenerationID, rec.Status)
			}
			if err := validateBuildRecord(gt, rec.Build); err != nil {
				return fmt.Errorf("state: generation %q: %w", gt.GenerationID, err)
			}
		}
	}
	if baselineCount != 1 {
		return errors.New("state: exactly one baseline is required")
	}
	if s.NextOrdinal <= maxOrdinal {
		return errors.New("state: next_ordinal must be greater than every allocated ordinal")
	}

	obsIDs := make(map[string]struct{}, len(s.Observations))
	for _, o := range s.Observations {
		if err := validateObservationRecord(o); err != nil {
			return err
		}
		if _, dup := obsIDs[o.ID]; dup {
			return fmt.Errorf("state: duplicate observation id %q", o.ID)
		}
		obsIDs[o.ID] = struct{}{}
		if _, ok := ids[o.GenerationID]; !ok {
			return fmt.Errorf("state: observation %q references unknown generation", o.ID)
		}
	}
	decIDs := make(map[string]struct{}, len(s.Decisions))
	for _, d := range s.Decisions {
		if d.ID == "" || !cleanShortText(d.ID, 64, false) {
			return errors.New("state: invalid decision id")
		}
		if _, dup := decIDs[d.ID]; dup {
			return fmt.Errorf("state: duplicate decision id %q", d.ID)
		}
		decIDs[d.ID] = struct{}{}
		if _, err := parseStoredTime(d.At); err != nil {
			return fmt.Errorf("state: decision %q has invalid timestamp", d.ID)
		}
		if _, ok := ids[d.Selector.ArmID]; !ok {
			return fmt.Errorf("state: decision %q selected unknown generation", d.ID)
		}
		if d.Selector.Strategy != StrategyThompson && d.Selector.Strategy != StrategyUCB1 {
			return fmt.Errorf("state: decision %q has invalid strategy", d.ID)
		}
		if d.Selector.Reason == "" || !d.PlanOnly {
			return fmt.Errorf("state: decision %q must be a plan-only dry-run decision", d.ID)
		}
		if err := d.Policy.Validate(); err != nil {
			return fmt.Errorf("state: decision %q policy: %w", d.ID, err)
		}
	}
	return nil
}

func LoadState(root string) (*State, error) {
	data, err := os.ReadFile(StatePath(root))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotInitialized
		}
		return nil, fmt.Errorf("state: read: %w", err)
	}
	var s State
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("state: decode: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("state: trailing JSON value")
		}
		return nil, fmt.Errorf("state: trailing data: %w", err)
	}
	for i := range s.Generations {
		s.Generations[i].Genotype = s.Generations[i].Genotype.Normalize()
	}
	if err := ValidateState(&s); err != nil {
		return nil, err
	}
	return &s, nil
}

// SaveState writes a 0600 temporary file, fsyncs it, then renames it over
// state.json. This avoids exposing a partially written state after a crash.
func SaveState(root string, s *State) error {
	if err := ValidateState(s); err != nil {
		return err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return fmt.Errorf("state: create root: %w", err)
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("state: encode: %w", err)
	}
	data = append(data, '\n')
	tmp := StatePath(root) + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("state: create temp: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("state: write temp: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("state: sync temp: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("state: close temp: %w", err)
	}
	if err := os.Rename(tmp, StatePath(root)); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("state: replace: %w", err)
	}
	return nil
}
