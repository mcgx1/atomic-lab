package evolution

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	PlanSchema = "atomic.evolution.plan/v1"

	PlanStatusPlanned  = "planned_dry_run"
	PlanStatusHalted   = "blocked_halted"
	PlanStatusStopFile = "blocked_stop_file"
	PlanModeDryRun     = "dry-run"
	nextStepDryRun     = "operator review only: no builder or live executor is implemented; build, validation, enrollment and activation remain future work"
)

var ErrAlreadyInitialized = errors.New("evolution: state already exists; refusing to overwrite")

// Engine coordinates local state, selection and safety checks. It performs no
// build, starts no process, provisions no enrollment and submits no C2 task.
type Engine struct {
	root     string
	cfg      Config
	governor Governor
	selector *Selector
	now      func() time.Time
	// goRunner is an internal test injection point. Production leaves it nil
	// and executes the real offline Go toolchain through executeGoBuild.
	goRunner func(context.Context, goBuildSpec) error
}

func NewEngine(root string, cfg Config) (*Engine, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("evolution: root directory is required")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	gov, err := NewGovernor(cfg.Policy)
	if err != nil {
		return nil, err
	}
	sel, err := NewSelector(cfg.Selector)
	if err != nil {
		return nil, err
	}
	return &Engine{
		root: root, cfg: cfg, governor: gov, selector: sel,
		now: func() time.Time { return time.Now().UTC() },
	}, nil
}

func DefaultEngine(root string) (*Engine, error) {
	return NewEngine(root, DefaultConfig())
}

func (e *Engine) Root() string { return e.root }

func formatNow(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func newGenerationRecord(gt Genotype, status, mutation string, stored StoredManifest, createdAt time.Time) GenerationRecord {
	return GenerationRecord{
		Genotype:       gt.Normalize(),
		Status:         status,
		Mutation:       mutation,
		ManifestPath:   stored.Path,
		ManifestSHA256: stored.SHA256,
		CreatedAt:      formatNow(createdAt),
	}
}

func (e *Engine) stopPresent() (bool, error) {
	_, err := os.Stat(filepath.Join(e.root, "STOP"))
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, fmt.Errorf("evolution: inspect STOP file: %w", err)
}

// Init creates the ledger with a baseline and, when the budget allows, the
// first single-gene experimental generation. Both are metadata-only records;
// the baseline descriptor describes an already-existing control arm and is
// not a claim that this controller built or launched it.
func (e *Engine) Init() (*State, error) {
	if _, err := os.Stat(StatePath(e.root)); err == nil {
		return nil, ErrAlreadyInitialized
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("evolution: inspect state path: %w", err)
	}
	now := e.now().UTC()
	ts := formatNow(now)
	state := &State{
		Schema:               StateSchema,
		InitializedAt:        ts,
		UpdatedAt:            ts,
		BaselineGenerationID: "evo-g0000",
		ActiveGenerationID:   "evo-g0000",
		NextOrdinal:          1,
		Generations:          make([]GenerationRecord, 0, e.cfg.Policy.MaxGenerations),
		Observations:         make([]ObservationRecord, 0),
		Decisions:            make([]DecisionRecord, 0),
	}
	var cleanupDirs []string
	cleanup := func() {
		for i := len(cleanupDirs) - 1; i >= 0; i-- {
			_ = os.RemoveAll(cleanupDirs[i])
		}
	}
	addRecord := func(gt Genotype, status, mutation string) error {
		m, _, _, err := NewManifest(gt, mutation, now)
		if err != nil {
			return err
		}
		dir := filepath.Join(e.root, "generations", gt.GenerationID)
		_, statErr := os.Stat(dir)
		existed := statErr == nil
		if !existed {
			// Track before writing so a partial manifest/checksum failure is
			// also cleaned up by the caller.
			cleanupDirs = append(cleanupDirs, dir)
		}
		stored, err := WriteImmutableManifest(e.root, m)
		if err != nil {
			return err
		}
		state.Generations = append(state.Generations, newGenerationRecord(gt, status, mutation, stored, now))
		return nil
	}

	baseline := BaselineGenotype()
	if err := e.governor.CheckGenotype(baseline); err != nil {
		return nil, err
	}
	if err := addRecord(baseline, StatusBaseline, "baseline"); err != nil {
		cleanup()
		return nil, err
	}
	if e.cfg.Policy.MaxGenerations > 1 {
		ordinal := state.NextOrdinal
		gt, mutation, err := CandidateGenotype(ordinal, e.cfg.Policy.MaxAgentsPerGeneration)
		if err != nil {
			cleanup()
			return nil, err
		}
		if err := e.governor.CheckNewGeneration(gt, state.Generations); err != nil {
			cleanup()
			return nil, err
		}
		if err := addRecord(gt, StatusPlanned, mutation); err != nil {
			cleanup()
			return nil, err
		}
		state.NextOrdinal = ordinal + 1
	}
	state.UpdatedAt = ts
	if err := SaveState(e.root, state); err != nil {
		cleanup()
		return nil, err
	}
	return state, nil
}

// verifyStateManifests binds every ledger entry to its immutable manifest and
// re-hashes the bytes. State alone is not trusted when the manifest disagrees.
func (e *Engine) verifyStateManifests(s *State) error {
	for _, rec := range s.Generations {
		m, err := VerifyManifest(e.root, rec.ManifestPath, rec.ManifestSHA256)
		if err != nil {
			return fmt.Errorf("evolution: integrity check for %s: %w", rec.Genotype.GenerationID, err)
		}
		if m.GenerationID != rec.Genotype.GenerationID || m.Ordinal != rec.Genotype.Ordinal ||
			m.ParentGenerationID != rec.Genotype.ParentGenerationID || m.Mutation != rec.Mutation ||
			m.CreatedAt != rec.CreatedAt {
			return fmt.Errorf("evolution: integrity check for %s: state and manifest disagree", rec.Genotype.GenerationID)
		}
		wantGenotype, err := rec.Genotype.SHA256Hex()
		if err != nil {
			return err
		}
		gotGenotype, err := m.Genotype.SHA256Hex()
		if err != nil {
			return err
		}
		if wantGenotype != gotGenotype || wantGenotype != m.GenotypeSHA256 {
			return fmt.Errorf("evolution: integrity check for %s: genotype digest mismatch", rec.Genotype.GenerationID)
		}
		stateJSON, err := rec.Genotype.CanonicalJSON()
		if err != nil {
			return err
		}
		manifestJSON, err := m.Genotype.CanonicalJSON()
		if err != nil {
			return err
		}
		if !bytes.Equal(stateJSON, manifestJSON) {
			return fmt.Errorf("evolution: integrity check for %s: genotype content mismatch", rec.Genotype.GenerationID)
		}
	}
	return nil
}

// LoadVerifiedState is a read-only integrity-checked state load.
func (e *Engine) LoadVerifiedState() (*State, error) {
	s, err := LoadState(e.root)
	if err != nil {
		return nil, err
	}
	if err := e.verifyStateManifests(s); err != nil {
		return nil, err
	}
	if err := e.verifyBuildRecords(s); err != nil {
		return nil, err
	}
	return s, nil
}

// ObservationInput is the accepted JSON document for `observe`.
type ObservationInput struct {
	GenerationID string `json:"generation_id"`
	Success      int    `json:"success"`
	Failure      int    `json:"failure"`
	Online       int    `json:"online"`
	Censored     int    `json:"censored,omitempty"`
	Source       string `json:"source,omitempty"`
	Note         string `json:"note,omitempty"`
	ObservedAt   string `json:"observed_at,omitempty"`
}

func DecodeObservationStrict(data []byte) (ObservationInput, error) {
	var in ObservationInput
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return ObservationInput{}, fmt.Errorf("observe: decode: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return ObservationInput{}, errors.New("observe: trailing JSON value")
		}
		return ObservationInput{}, fmt.Errorf("observe: trailing data: %w", err)
	}
	return in, nil
}

// Observe appends a synthetic or externally measured aggregate. It updates
// local statistics only; it never contacts C2 or launches a trial.
func (e *Engine) Observe(in ObservationInput) (ObservationRecord, error) {
	now := e.now().UTC()
	in.GenerationID = strings.TrimSpace(in.GenerationID)
	in.Source = strings.TrimSpace(in.Source)
	if in.Source == "" {
		in.Source = "manual"
	}
	if in.GenerationID == "" || !validSource(in.Source) || !cleanShortText(in.Note, 256, true) {
		return ObservationRecord{}, errors.New("observe: invalid generation_id, source or note")
	}
	if in.Success < 0 || in.Failure < 0 || in.Online < 0 || in.Censored < 0 ||
		in.Success > MaxOutcomeBatch || in.Failure > MaxOutcomeBatch || in.Online > MaxOutcomeBatch || in.Censored > MaxOutcomeBatch {
		return ObservationRecord{}, fmt.Errorf("observe: each count must be in [0,%d]", MaxOutcomeBatch)
	}
	if in.Success+in.Failure+in.Online+in.Censored == 0 {
		return ObservationRecord{}, errors.New("observe: at least one of success, failure, online or censored must be positive")
	}
	observedAt := now
	if in.ObservedAt != "" {
		t, err := time.Parse(time.RFC3339Nano, in.ObservedAt)
		if err != nil {
			return ObservationRecord{}, errors.New("observe: observed_at must be RFC3339")
		}
		if t.After(now.Add(5 * time.Minute)) {
			return ObservationRecord{}, errors.New("observe: observed_at is too far in the future")
		}
		observedAt = t.UTC()
	}
	s, err := e.LoadVerifiedState()
	if err != nil {
		return ObservationRecord{}, err
	}
	known := false
	for _, rec := range s.Generations {
		if rec.Genotype.GenerationID == in.GenerationID {
			known = true
			break
		}
	}
	if !known {
		return ObservationRecord{}, fmt.Errorf("observe: unknown generation %q", in.GenerationID)
	}
	rec := ObservationRecord{
		ID:           fmt.Sprintf("obs-%04d", len(s.Observations)+1),
		GenerationID: in.GenerationID,
		Success:      in.Success,
		Failure:      in.Failure,
		Online:       in.Online,
		Censored:     in.Censored,
		Source:       in.Source,
		Note:         in.Note,
		ObservedAt:   formatNow(observedAt),
		RecordedAt:   formatNow(now),
	}
	if err := validateObservationRecord(rec); err != nil {
		return ObservationRecord{}, err
	}
	s.Observations = append(s.Observations, rec)
	s.UpdatedAt = formatNow(now)
	if err := SaveState(e.root, s); err != nil {
		return ObservationRecord{}, err
	}
	return rec, nil
}

// buildArms maps persisted observations to selector arms. Success and
// online are disjoint positive events; censored observations are audit-only
// and never become failures. A planned generation that violates the current
// policy is disabled, not silently selected.
func (e *Engine) buildArms(s *State) ([]Arm, error) {
	arms := make([]Arm, 0, len(s.Generations))
	baselineOK := false
	for _, rec := range s.Generations {
		gt := rec.Genotype
		arm := Arm{ID: gt.GenerationID, Enabled: false}
		switch rec.Status {
		case StatusBaseline:
			if gt.GenerationID != s.BaselineGenerationID {
				return nil, errors.New("evolution: baseline identity mismatch")
			}
			if err := e.governor.CheckGenotype(gt); err != nil {
				return nil, fmt.Errorf("evolution: baseline fails current policy: %w", err)
			}
			arm.Enabled = true
			baselineOK = true
		case StatusPlanned, StatusBuilt:
			arm.Enabled = e.governor.CheckGenotype(gt) == nil
		case StatusRolledBack, StatusRetired:
			arm.Enabled = false
		default:
			return nil, fmt.Errorf("evolution: generation %q has unsupported status", gt.GenerationID)
		}
		for _, o := range s.Observations {
			if o.GenerationID != gt.GenerationID {
				continue
			}
			at, err := time.Parse(time.RFC3339Nano, o.ObservedAt)
			if err != nil {
				return nil, fmt.Errorf("evolution: observation %s has invalid time", o.ID)
			}
			for i := 0; i < o.Success+o.Online; i++ {
				arm.Samples = append(arm.Samples, Sample{At: at, Success: true})
			}
			for i := 0; i < o.Failure; i++ {
				arm.Samples = append(arm.Samples, Sample{At: at, Success: false})
			}
		}
		arms = append(arms, arm)
	}
	if !baselineOK {
		return nil, errors.New("evolution: no eligible baseline")
	}
	return arms, nil
}

type TickOptions struct {
	Seed    int64
	FetchC2 bool
}

type PlannedGeneration struct {
	GenerationID   string   `json:"generation_id"`
	Genotype       Genotype `json:"genotype"`
	Mutation       string   `json:"mutation"`
	ManifestPath   string   `json:"manifest_path"`
	ManifestSHA256 string   `json:"manifest_sha256"`
}

type ExecutionIntent struct {
	Mode                    string `json:"mode"`
	BuildPerformed          bool   `json:"build_performed"`
	EnrollmentProvisioned   bool   `json:"enrollment_provisioned"`
	AgentsSpawned           bool   `json:"agents_spawned"`
	TasksSubmitted          bool   `json:"tasks_submitted"`
	ActiveGenerationChanged bool   `json:"active_generation_changed"`
	NextStep                string `json:"next_step"`
}

// TickPlan is the dry-run output of one decision. The selected generation is
// a recommendation only; active_generation_id stays on the baseline.
type TickPlan struct {
	Schema                  string             `json:"schema"`
	Mode                    string             `json:"mode"`
	Status                  string             `json:"status"`
	GeneratedAt             string             `json:"generated_at"`
	Seed                    int64              `json:"seed"`
	Message                 string             `json:"message,omitempty"`
	Guardrails              Policy             `json:"guardrails"`
	PlannedNewGeneration    *PlannedGeneration `json:"planned_new_generation,omitempty"`
	Selection               *DecisionRecord    `json:"selection,omitempty"`
	SelectedGenerationID    string             `json:"selected_generation_id,omitempty"`
	SelectedGenerationState string             `json:"selected_generation_state,omitempty"`
	SelectedGenotype        *Genotype          `json:"selected_genotype,omitempty"`
	Execution               ExecutionIntent    `json:"execution"`
	C2                      *C2Snapshot        `json:"c2,omitempty"`
}

func dryRunExecution() ExecutionIntent {
	return ExecutionIntent{
		Mode: PlanModeDryRun, NextStep: nextStepDryRun,
	}
}

// Tick performs at most one metadata-only planning cycle:
//   - refuse to do anything when STOP exists or state is halted/rolled back;
//   - optionally read two GET endpoints from C2 (telemetry only);
//   - if generation budget remains, plan exactly one single-gene candidate;
//   - select among baseline/planned generations with the configured selector;
//   - persist the decision and return a dry-run plan.
func (e *Engine) Tick(ctx context.Context, opts TickOptions) (TickPlan, error) {
	now := e.now().UTC()
	plan := TickPlan{
		Schema: PlanSchema, Mode: PlanModeDryRun, GeneratedAt: formatNow(now),
		Seed: opts.Seed, Guardrails: e.governor.Policy(), Execution: dryRunExecution(),
	}
	s, err := e.LoadVerifiedState()
	if err != nil {
		return TickPlan{}, err
	}
	stop, err := e.stopPresent()
	if err != nil {
		return TickPlan{}, err
	}
	if err := e.governor.CheckControl(ControlState{
		Halted: s.Halted, HaltReason: s.HaltReason, StopFilePresent: stop,
	}); err != nil {
		if errors.Is(err, ErrStopRequested) {
			plan.Status = PlanStatusStopFile
			plan.Message = "STOP file is present; no candidate planned, no selection made, no API call made"
			return plan, nil
		}
		if errors.Is(err, ErrHalted) {
			plan.Status = PlanStatusHalted
			plan.Message = err.Error()
			return plan, nil
		}
		return TickPlan{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var snapshot *C2Snapshot
	if opts.FetchC2 || e.cfg.C2.Enabled {
		token, err := e.cfg.C2.ResolveToken()
		if err != nil {
			return TickPlan{}, err
		}
		client, err := newC2Client(e.cfg.C2, token)
		if err != nil {
			return TickPlan{}, err
		}
		snap, err := client.FetchSnapshot(ctx)
		if err != nil {
			return TickPlan{}, err
		}
		snap.FetchedAt = formatNow(now)
		snapshot = &snap
	}

	plannedID := ""
	var planned *PlannedGeneration
	if len(s.Generations) < e.cfg.Policy.MaxGenerations {
		ordinal := s.NextOrdinal
		gt, mutation, err := CandidateGenotype(ordinal, e.cfg.Policy.MaxAgentsPerGeneration)
		if err != nil {
			return TickPlan{}, err
		}
		if err := e.governor.CheckNewGeneration(gt, s.Generations); err != nil {
			return TickPlan{}, err
		}
		m, _, _, err := NewManifest(gt, mutation, now)
		if err != nil {
			return TickPlan{}, err
		}
		stored, err := WriteImmutableManifest(e.root, m)
		if err != nil {
			return TickPlan{}, err
		}
		s.Generations = append(s.Generations, newGenerationRecord(gt, StatusPlanned, mutation, stored, now))
		s.NextOrdinal = ordinal + 1
		plannedID = gt.GenerationID
		planned = &PlannedGeneration{
			GenerationID: gt.GenerationID, Genotype: gt, Mutation: mutation,
			ManifestPath: stored.Path, ManifestSHA256: stored.SHA256,
		}
	}

	arms, err := e.buildArms(s)
	if err != nil {
		return TickPlan{}, err
	}
	rng := rand.New(rand.NewSource(opts.Seed))
	decision, err := e.selector.Choose(arms, s.BaselineGenerationID, now, rng)
	if err != nil {
		return TickPlan{}, err
	}
	var selected *GenerationRecord
	for i := range s.Generations {
		if s.Generations[i].Genotype.GenerationID == decision.ArmID {
			selected = &s.Generations[i]
			break
		}
	}
	if selected == nil {
		return TickPlan{}, errors.New("evolution: selector chose an unknown generation")
	}
	drec := DecisionRecord{
		ID:                   fmt.Sprintf("dec-%04d", len(s.Decisions)+1),
		At:                   formatNow(now),
		Seed:                 opts.Seed,
		Policy:               e.governor.Policy(),
		Selector:             decision,
		PlannedNewGeneration: plannedID,
		PlanOnly:             true,
	}
	s.Decisions = append(s.Decisions, drec)
	s.UpdatedAt = formatNow(now)
	if snapshot != nil {
		s.LastC2 = snapshot
	}
	if err := SaveState(e.root, s); err != nil {
		return TickPlan{}, err
	}

	gt := selected.Genotype.Normalize()
	selCopy := drec
	plan.Status = PlanStatusPlanned
	plan.PlannedNewGeneration = planned
	plan.Selection = &selCopy
	plan.SelectedGenerationID = decision.ArmID
	plan.SelectedGenerationState = selected.Status
	plan.SelectedGenotype = &gt
	plan.C2 = snapshot
	return plan, nil
}

// ControlResult summarizes an explicit local rollback/halt/resume command.
type ControlResult struct {
	Action                string   `json:"action"`
	At                    string   `json:"at"`
	BaselineGenerationID  string   `json:"baseline_generation_id"`
	ActiveGenerationID    string   `json:"active_generation_id"`
	Halted                bool     `json:"halted"`
	HaltReason            string   `json:"halt_reason,omitempty"`
	RolledBackGenerations []string `json:"rolled_back_generations"`
	RollbackCount         int      `json:"rollback_count"`
	AlreadyInState        bool     `json:"already_in_state"`
	Note                  string   `json:"note"`
}

func normControlReason(reason string, fallback string) (string, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = fallback
	}
	if !cleanShortText(reason, 200, false) {
		return "", errors.New("control: reason must be at most 200 printable characters")
	}
	return reason, nil
}

func (e *Engine) controlResult(action string, s *State, now time.Time, rolled []string, already bool) ControlResult {
	if rolled == nil {
		rolled = make([]string, 0)
	}
	return ControlResult{
		Action: action, At: formatNow(now), BaselineGenerationID: s.BaselineGenerationID,
		ActiveGenerationID: s.ActiveGenerationID, Halted: s.Halted, HaltReason: s.HaltReason,
		RolledBackGenerations: rolled, RollbackCount: s.RollbackCount, AlreadyInState: already,
		Note: "local control state only; this does not stop or delete running agents, jobs, builds or remote artifacts",
	}
}

func (e *Engine) Halt(reason string) (ControlResult, error) {
	reason, err := normControlReason(reason, "operator requested halt")
	if err != nil {
		return ControlResult{}, err
	}
	// Emergency controls deliberately use the structural state load only.
	// A damaged/tampered manifest must not be able to prevent an operator from
	// latching halt or returning the local pointer to baseline. Planning and
	// observation still require full manifest verification.
	s, err := LoadState(e.root)
	if err != nil {
		return ControlResult{}, err
	}
	now := e.now().UTC()
	if s.Halted {
		return e.controlResult("halt", s, now, nil, true), nil
	}
	s.Halted = true
	s.HaltReason = "halt: " + reason
	s.HaltedAt = formatNow(now)
	s.UpdatedAt = formatNow(now)
	if err := SaveState(e.root, s); err != nil {
		return ControlResult{}, err
	}
	return e.controlResult("halt", s, now, nil, false), nil
}

// Rollback retires every non-baseline planned generation, returns the logical
// active pointer to baseline and latches halt. It does not delete audit
// records or repair already-deployed software; resume is a separate explicit
// operator action and never un-retires a rolled-back generation.
func (e *Engine) Rollback(reason string) (ControlResult, error) {
	reason, err := normControlReason(reason, "operator requested rollback")
	if err != nil {
		return ControlResult{}, err
	}
	s, err := LoadState(e.root) // emergency control: do not depend on manifest integrity
	if err != nil {
		return ControlResult{}, err
	}
	now := e.now().UTC()
	rolled := make([]string, 0)
	for i := range s.Generations {
		rec := &s.Generations[i]
		if rec.Status == StatusBaseline {
			continue
		}
		if rec.Status == StatusPlanned || rec.Status == StatusBuilt || rec.Status == StatusRetired {
			rec.Status = StatusRolledBack
			rolled = append(rolled, rec.Genotype.GenerationID)
		}
	}
	already := s.Halted && s.RollbackCount > 0 && len(rolled) == 0
	if already {
		return e.controlResult("rollback", s, now, rolled, true), nil
	}
	s.ActiveGenerationID = s.BaselineGenerationID
	s.Halted = true
	s.HaltReason = "rollback: " + reason
	s.HaltedAt = formatNow(now)
	s.LastRollbackAt = formatNow(now)
	s.RollbackCount++
	s.UpdatedAt = formatNow(now)
	if err := SaveState(e.root, s); err != nil {
		return ControlResult{}, err
	}
	return e.controlResult("rollback", s, now, rolled, false), nil
}

// Resume clears only the halt latch. Rolled-back generations stay
// ineligible; any new candidate must pass the same Governor budget.
func (e *Engine) Resume(reason string) (ControlResult, error) {
	reason, err := normControlReason(reason, "operator requested resume")
	if err != nil {
		return ControlResult{}, err
	}
	s, err := LoadState(e.root) // operator resume must not be blocked by a damaged manifest
	if err != nil {
		return ControlResult{}, err
	}
	now := e.now().UTC()
	if !s.Halted {
		return e.controlResult("resume", s, now, nil, true), nil
	}
	s.Halted = false
	s.HaltReason = ""
	s.HaltedAt = ""
	s.UpdatedAt = formatNow(now)
	if err := SaveState(e.root, s); err != nil {
		return ControlResult{}, err
	}
	_ = reason
	return e.controlResult("resume", s, now, nil, false), nil
}
