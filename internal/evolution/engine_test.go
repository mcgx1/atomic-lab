package evolution

import (
	"encoding/json"
	"errors"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time          { return c.t }
func (c *fakeClock) Advance(d time.Duration) { c.t = c.t.Add(d) }

func newTestEngine(t *testing.T, cfg Config) (*Engine, *fakeClock, string) {
	t.Helper()
	root := t.TempDir()
	eng, err := NewEngine(root, cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	clock := &fakeClock{t: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)}
	eng.now = clock.Now
	return eng, clock, root
}

func mustInit(t *testing.T, eng *Engine) *State {
	t.Helper()
	state, err := eng.Init()
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	return state
}

func generationByID(t *testing.T, s *State, id string) GenerationRecord {
	t.Helper()
	for _, rec := range s.Generations {
		if rec.Genotype.GenerationID == id {
			return rec
		}
	}
	t.Fatalf("generation %s not found", id)
	return GenerationRecord{}
}

func TestInitCreatesBaselineCandidateAndImmutableManifests(t *testing.T) {
	cfg := DefaultConfig()
	eng, _, root := newTestEngine(t, cfg)
	if _, err := eng.LoadVerifiedState(); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("fresh state should be uninitialized, got %v", err)
	}
	state := mustInit(t, eng)
	if len(state.Generations) != 2 || state.NextOrdinal != 2 {
		t.Fatalf("expected baseline + first candidate, got %d generations next=%d", len(state.Generations), state.NextOrdinal)
	}
	if state.BaselineGenerationID != "evo-g0000" || state.ActiveGenerationID != "evo-g0000" {
		t.Fatalf("unexpected baseline/active pointers: %+v", state)
	}
	base := generationByID(t, state, "evo-g0000")
	cand := generationByID(t, state, "evo-g0001")
	if base.Status != StatusBaseline || base.Genotype.BaseVariant != VariantFull {
		t.Fatalf("unexpected baseline record: %+v", base)
	}
	if cand.Status != StatusPlanned || cand.Genotype.BaseVariant != VariantCore ||
		!reflect.DeepEqual(cand.Genotype.BuildTags, []string{"atomiccore"}) {
		t.Fatalf("unexpected first candidate: %+v", cand)
	}
	if state.Halted || state.RollbackCount != 0 || state.LastC2 != nil {
		t.Fatalf("new state should be clean and unhalted: %+v", state)
	}
	loaded, err := eng.LoadVerifiedState()
	if err != nil {
		t.Fatalf("verify new state: %v", err)
	}
	if !reflect.DeepEqual(state, loaded) {
		t.Fatal("state changed across save/load")
	}
	raw, err := os.ReadFile(StatePath(root))
	if err != nil {
		t.Fatal(err)
	}
	lower := strings.ToLower(string(raw))
	for _, forbidden := range []string{"authorization", "bearer ", "password", "token\"", "token="} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("state unexpectedly contains secret-like material %q", forbidden)
		}
	}
	if _, err := eng.Init(); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("second Init must not overwrite state: %v", err)
	}
	// No build artifacts or runtime binaries are produced by init.
	entries, _ := os.ReadDir(root)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	if !reflect.DeepEqual(names, []string{"generations", "state.json"}) {
		t.Fatalf("unexpected files in evolution root: %v", names)
	}
}

func TestInitWithSingleGenerationBudgetCreatesOnlyBaseline(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Policy.MaxGenerations = 1
	eng, _, _ := newTestEngine(t, cfg)
	state := mustInit(t, eng)
	if len(state.Generations) != 1 || state.NextOrdinal != 1 {
		t.Fatalf("max_generations=1 should seed only baseline: %+v", state.Generations)
	}
	plan, err := eng.Tick(nil, TickOptions{Seed: 7})
	if err != nil {
		t.Fatal(err)
	}
	if plan.PlannedNewGeneration != nil || plan.SelectedGenerationID != "evo-g0000" {
		t.Fatalf("single-arm budget should select baseline only: %+v", plan)
	}
}

func TestObserveRewardMappingAndValidation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Selector = pureThompsonConfig()
	eng, clock, root := newTestEngine(t, cfg)
	mustInit(t, eng)
	rec, err := eng.Observe(ObservationInput{
		GenerationID: "evo-g0001", Success: 2, Failure: 1, Online: 3, Censored: 4,
		Source: "simulated", Note: "synthetic demo observation",
	})
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if rec.ID != "obs-0001" || rec.Success != 2 || rec.Failure != 1 || rec.Online != 3 || rec.Censored != 4 {
		t.Fatalf("unexpected record: %+v", rec)
	}
	state, err := eng.LoadVerifiedState()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Observations) != 1 || state.Observations[0] != rec {
		t.Fatalf("observation was not persisted verbatim: %+v", state.Observations)
	}
	arms, err := eng.buildArms(state)
	if err != nil {
		t.Fatal(err)
	}
	var cand Arm
	for _, arm := range arms {
		if arm.ID == "evo-g0001" {
			cand = arm
		}
	}
	if len(cand.Samples) != 6 { // 2 success + 3 online + 1 failure; 4 censored excluded
		t.Fatalf("want 6 reward samples, got %d", len(cand.Samples))
	}
	successes := 0
	for _, sample := range cand.Samples {
		if sample.Success {
			successes++
		}
	}
	if successes != 5 {
		t.Fatalf("want success+online=5 positive samples, got %d", successes)
	}
	d, err := eng.selector.Choose(arms, "evo-g0000", clock.Now(), rand.New(rand.NewSource(11)))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range d.Arms {
		if a.ID == "evo-g0001" {
			if a.PosteriorAlpha != 6 || a.PosteriorBeta != 2 || a.Trials != 6 || a.Successes != 5 || a.Failures != 1 {
				t.Fatalf("unexpected posterior/window: %+v", a)
			}
		}
	}
	before, _ := os.ReadFile(StatePath(root))
	for name, input := range map[string]ObservationInput{
		"unknown generation": {GenerationID: "evo-g0099", Success: 1},
		"all zero":           {GenerationID: "evo-g0001"},
		"negative":           {GenerationID: "evo-g0001", Success: -1, Failure: 1},
		"over batch cap":     {GenerationID: "evo-g0001", Online: MaxOutcomeBatch + 1},
		"bad source":         {GenerationID: "evo-g0001", Success: 1, Source: "bad source!"},
		"future observation": {GenerationID: "evo-g0001", Success: 1, ObservedAt: clock.Now().Add(time.Hour).Format(time.RFC3339)},
		"bad time":           {GenerationID: "evo-g0001", Success: 1, ObservedAt: "yesterday"},
		"control char note":  {GenerationID: "evo-g0001", Success: 1, Note: "bad\nnote"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := eng.Observe(input); err == nil {
				t.Fatal("invalid observation accepted")
			}
		})
	}
	after, _ := os.ReadFile(StatePath(root))
	if string(before) != string(after) {
		t.Fatal("rejected observations modified state")
	}
	if _, err := DecodeObservationStrict([]byte(`{"generation_id":"evo-g0001","success":1,"token":"x"}`)); err == nil {
		t.Fatal("unknown observation field accepted")
	}
	if _, err := DecodeObservationStrict([]byte(`{"generation_id":"evo-g0001","success":1} {}`)); err == nil {
		t.Fatal("trailing observation JSON accepted")
	}
	// An explicit source and past timestamp are accepted and normalized to UTC.
	clock.Advance(2 * time.Minute)
	past := clock.Now().Add(-time.Hour).In(time.FixedZone("UTC+8", 8*3600)).Format(time.RFC3339)
	second, err := eng.Observe(ObservationInput{GenerationID: "evo-g0000", Failure: 2, Source: "c2-manual", ObservedAt: past})
	if err != nil {
		t.Fatalf("second observation: %v", err)
	}
	if second.ID != "obs-0002" || second.Source != "c2-manual" || !strings.HasSuffix(second.ObservedAt, "Z") {
		t.Fatalf("unexpected second record: %+v", second)
	}
}

func seedStrongCore(t *testing.T, eng *Engine) {
	t.Helper()
	if _, err := eng.Observe(ObservationInput{GenerationID: "evo-g0001", Success: 8, Online: 2, Failure: 1, Source: "simulated"}); err != nil {
		t.Fatal(err)
	}
}

func TestTickThompsonDryRunPlansAndSelectsWithoutActivation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Selector = pureThompsonConfig()
	eng, _, root := newTestEngine(t, cfg)
	mustInit(t, eng)
	seedStrongCore(t, eng) // evo-g0001: Beta(11,2), no data for baseline/new candidate
	plan, err := eng.Tick(nil, TickOptions{Seed: 20270101})
	if err != nil {
		t.Fatalf("Tick: %v", err)
	}
	if plan.Schema != PlanSchema || plan.Mode != "dry-run" || plan.Status != PlanStatusPlanned {
		t.Fatalf("unexpected plan header: %+v", plan)
	}
	if plan.Seed != 20270101 || plan.Selection == nil || plan.SelectedGenotype == nil {
		t.Fatalf("plan lacks selection: %+v", plan)
	}
	if plan.SelectedGenerationID != "evo-g0001" {
		t.Fatalf("strong observed arm should be selected, got %s reason=%s", plan.SelectedGenerationID, plan.Selection.Selector.Reason)
	}
	if plan.Selection.Selector.Reason != ReasonThompson || plan.Selection.PlanOnly != true {
		t.Fatalf("unexpected decision metadata: %+v", plan.Selection)
	}
	if plan.SelectedGenerationState != StatusPlanned {
		t.Fatalf("dry-run selection must not mark the candidate active: %s", plan.SelectedGenerationState)
	}
	if plan.PlannedNewGeneration == nil || plan.PlannedNewGeneration.GenerationID != "evo-g0002" {
		t.Fatalf("tick should plan exactly one new candidate: %+v", plan.PlannedNewGeneration)
	}
	newGen := plan.PlannedNewGeneration
	if newGen.Genotype.BaseVariant != VariantFull || newGen.Genotype.HeartbeatSeconds != 60 || len(newGen.Genotype.BuildTags) != 0 {
		t.Fatalf("unexpected second candidate genotype: %+v", newGen.Genotype)
	}
	if len(newGen.ManifestSHA256) != 64 || newGen.ManifestPath != "generations/evo-g0002/manifest.json" {
		t.Fatalf("unexpected new manifest pointer: %+v", newGen)
	}
	ex := plan.Execution
	if ex.BuildPerformed || ex.EnrollmentProvisioned || ex.AgentsSpawned || ex.TasksSubmitted || ex.ActiveGenerationChanged || ex.Mode != "dry-run" || ex.NextStep == "" {
		t.Fatalf("execution intent must be all-false dry-run: %+v", ex)
	}
	if plan.C2 != nil {
		t.Fatal("no C2 snapshot should appear when not requested")
	}
	state, err := eng.LoadVerifiedState()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Generations) != 3 || state.NextOrdinal != 3 {
		t.Fatalf("want 3 generations next ordinal 3: %d/%d", len(state.Generations), state.NextOrdinal)
	}
	if state.ActiveGenerationID != state.BaselineGenerationID {
		t.Fatalf("dry-run tick changed active pointer to %s", state.ActiveGenerationID)
	}
	if len(state.Decisions) != 1 || state.Decisions[0].ID != "dec-0001" || state.Decisions[0].Seed != 20270101 {
		t.Fatalf("decision was not persisted: %+v", state.Decisions)
	}
	if !state.Decisions[0].PlanOnly || state.Decisions[0].PlannedNewGeneration != "evo-g0002" {
		t.Fatalf("persisted decision lacks dry-run metadata: %+v", state.Decisions[0])
	}
	sel := state.Decisions[0].Selector
	if sel.ArmID != "evo-g0001" || len(sel.Arms) != 3 {
		t.Fatalf("unexpected persisted selection: %+v", sel)
	}
	var g1Eval ArmEvaluation
	for _, a := range sel.Arms {
		if a.ID == "evo-g0001" {
			g1Eval = a
		}
	}
	if g1Eval.PosteriorAlpha != 11 || g1Eval.PosteriorBeta != 2 || g1Eval.Trials != 11 || g1Eval.Successes != 10 {
		t.Fatalf("unexpected g1 evaluation after success+online: %+v", g1Eval)
	}
	if _, err := VerifyManifest(root, newGen.ManifestPath, newGen.ManifestSHA256); err != nil {
		t.Fatalf("new manifest does not verify: %v", err)
	}
	// All three candidate manifests exist; no artifacts or jobs are written.
	for _, id := range []string{"evo-g0000", "evo-g0001", "evo-g0002"} {
		if _, err := os.Stat(filepath.Join(root, "generations", id, "manifest.json")); err != nil {
			t.Fatalf("missing manifest for %s: %v", id, err)
		}
	}
}

func TestTickUCB1DeterministicChoice(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Selector = pureThompsonConfig()
	cfg.Selector.Strategy = StrategyUCB1
	cfg.Selector.UCBExploration = 1
	eng, _, _ := newTestEngine(t, cfg)
	mustInit(t, eng)
	if _, err := eng.Observe(ObservationInput{GenerationID: "evo-g0001", Success: 2, Failure: 1, Source: "simulated"}); err != nil {
		t.Fatal(err)
	}
	p1, err := eng.Tick(nil, TickOptions{Seed: 1})
	if err != nil {
		t.Fatal(err)
	}
	if p1.SelectedGenerationID != "evo-g0001" || p1.Selection.Selector.Reason != ReasonUCB1 {
		t.Fatalf("unexpected UCB result: %+v", p1.Selection.Selector)
	}
	// Next tick adds another no-data arm and has no new observations. UCB1 is
	// deterministic, so a different seed must not alter the result.
	p2, err := eng.Tick(nil, TickOptions{Seed: 999})
	if err != nil {
		t.Fatal(err)
	}
	if p2.Selection.Selector.Reason != ReasonUCB1 || p2.Selection.Selector.ArmID != p1.Selection.Selector.ArmID {
		t.Fatalf("UCB choice should be seed-independent: first=%s second=%s", p1.Selection.Selector.ArmID, p2.Selection.Selector.ArmID)
	}
	for _, a := range p2.Selection.Selector.Arms {
		if mathIsBad(a.Score) {
			t.Fatalf("UCB produced non-finite score: %+v", a)
		}
	}
}

func mathIsBad(v float64) bool { return v != v || v > 1e300 || v < -1e300 }

func TestTickHonorsGenerationBudget(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Policy.MaxGenerations = 3
	cfg.Selector = pureThompsonConfig()
	cfg.Selector.Strategy = StrategyUCB1
	eng, _, root := newTestEngine(t, cfg)
	mustInit(t, eng)
	first, err := eng.Tick(nil, TickOptions{Seed: 1})
	if err != nil {
		t.Fatal(err)
	}
	if first.PlannedNewGeneration == nil || first.PlannedNewGeneration.GenerationID != "evo-g0002" {
		t.Fatalf("first tick should plan ordinal 2: %+v", first.PlannedNewGeneration)
	}
	second, err := eng.Tick(nil, TickOptions{Seed: 1})
	if err != nil {
		t.Fatal(err)
	}
	if second.PlannedNewGeneration != nil {
		t.Fatalf("budget exhausted but planned %+v", second.PlannedNewGeneration)
	}
	if second.Selection == nil || second.Selection.PlannedNewGeneration != "" {
		t.Fatalf("second decision should record no new generation: %+v", second.Selection)
	}
	state, err := eng.LoadVerifiedState()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Generations) != 3 || state.NextOrdinal != 3 || len(state.Decisions) != 2 {
		t.Fatalf("budget violation: generations=%d next=%d decisions=%d", len(state.Generations), state.NextOrdinal, len(state.Decisions))
	}
	if _, err := os.Stat(filepath.Join(root, "generations", "evo-g0003")); !os.IsNotExist(err) {
		t.Fatalf("generation 3 should not exist, stat err=%v", err)
	}
	// With no evidence on any arm, deterministic UCB1 falls back to baseline.
	if second.SelectedGenerationID != "evo-g0000" {
		t.Fatalf("no-data UCB tie should choose baseline, got %s", second.SelectedGenerationID)
	}
}

func TestRollbackLatchesHaltAndResumeKeepsRetiredIneligible(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Selector = pureThompsonConfig()
	eng, _, _ := newTestEngine(t, cfg)
	mustInit(t, eng)
	seedStrongCore(t, eng)
	if _, err := eng.Tick(nil, TickOptions{Seed: 20270101}); err != nil {
		t.Fatal(err)
	}
	before, _ := eng.LoadVerifiedState()
	res, err := eng.Rollback("demo restore baseline")
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if !res.Halted || res.RollbackCount != 1 || res.ActiveGenerationID != "evo-g0000" || res.AlreadyInState {
		t.Fatalf("unexpected rollback result: %+v", res)
	}
	if !reflect.DeepEqual(res.RolledBackGenerations, []string{"evo-g0001", "evo-g0002"}) {
		t.Fatalf("unexpected rolled back set: %v", res.RolledBackGenerations)
	}
	after, err := eng.LoadVerifiedState()
	if err != nil {
		t.Fatal(err)
	}
	if !after.Halted || after.HaltReason != "rollback: demo restore baseline" || after.RollbackCount != 1 {
		t.Fatalf("halt latch not persisted: %+v", after)
	}
	if generationByID(t, after, "evo-g0000").Status != StatusBaseline {
		t.Fatal("baseline status changed on rollback")
	}
	for _, id := range []string{"evo-g0001", "evo-g0002"} {
		if generationByID(t, after, id).Status != StatusRolledBack {
			t.Fatalf("%s was not retired", id)
		}
	}
	if len(after.Observations) != len(before.Observations) || len(after.Decisions) != len(before.Decisions) {
		t.Fatal("rollback must preserve audit history")
	}
	// A halted tick is blocked before any C2 token lookup or manifest write.
	blocked, err := eng.Tick(nil, TickOptions{Seed: 1, FetchC2: true})
	if err != nil {
		t.Fatalf("halted tick should return a plan, not an I/O error: %v", err)
	}
	if blocked.Status != PlanStatusHalted || blocked.Selection != nil || blocked.PlannedNewGeneration != nil || !strings.Contains(blocked.Message, "rollback") {
		t.Fatalf("unexpected halted plan: %+v", blocked)
	}
	still, _ := eng.LoadVerifiedState()
	if len(still.Generations) != len(after.Generations) || len(still.Decisions) != len(after.Decisions) || still.UpdatedAt != after.UpdatedAt {
		t.Fatal("halted tick mutated state")
	}
	again, err := eng.Rollback("again")
	if err != nil {
		t.Fatal(err)
	}
	if !again.AlreadyInState || again.RollbackCount != 1 {
		t.Fatalf("repeat rollback should be idempotent: %+v", again)
	}
	resumed, err := eng.Resume("operator reviewed")
	if err != nil {
		t.Fatal(err)
	}
	if resumed.Halted || resumed.RollbackCount != 1 {
		t.Fatalf("unexpected resume result: %+v", resumed)
	}
	resumedState, _ := eng.LoadVerifiedState()
	if resumedState.Halted || resumedState.HaltReason != "" || resumedState.HaltedAt != "" {
		t.Fatalf("resume did not clear halt latch: %+v", resumedState)
	}
	for _, id := range []string{"evo-g0001", "evo-g0002"} {
		if generationByID(t, resumedState, id).Status != StatusRolledBack {
			t.Fatalf("resume un-retired %s", id)
		}
	}
	// Resume is explicit; only a fresh tick may plan the next ordinal. The
	// rolled-back observed arm must not be selected again.
	afterResume, err := eng.Tick(nil, TickOptions{Seed: 20270101})
	if err != nil {
		t.Fatal(err)
	}
	if afterResume.PlannedNewGeneration == nil || afterResume.PlannedNewGeneration.GenerationID != "evo-g0003" {
		t.Fatalf("resume should allow a new candidate within budget: %+v", afterResume.PlannedNewGeneration)
	}
	if afterResume.SelectedGenerationID == "evo-g0001" || afterResume.SelectedGenerationID == "evo-g0002" {
		t.Fatalf("rolled-back arm was selected: %s", afterResume.SelectedGenerationID)
	}
}

func TestHaltBlocksTickWithoutRetiring(t *testing.T) {
	cfg := DefaultConfig()
	eng, _, _ := newTestEngine(t, cfg)
	mustInit(t, eng)
	res, err := eng.Halt("manual safety pause")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Halted || res.AlreadyInState || len(res.RolledBackGenerations) != 0 {
		t.Fatalf("unexpected halt result: %+v", res)
	}
	state, _ := eng.LoadVerifiedState()
	if !state.Halted || generationByID(t, state, "evo-g0001").Status != StatusPlanned {
		t.Fatalf("halt must keep planned generations but latch safety: %+v", state)
	}
	plan, err := eng.Tick(nil, TickOptions{Seed: 1, FetchC2: true})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Status != PlanStatusHalted || !strings.Contains(plan.Message, "manual safety pause") {
		t.Fatalf("unexpected halt plan: %+v", plan)
	}
	second, err := eng.Halt("different reason")
	if err != nil || !second.AlreadyInState {
		t.Fatalf("halt should be idempotent: %+v err=%v", second, err)
	}
	stateAfter, _ := eng.LoadVerifiedState()
	if stateAfter.HaltReason != state.HaltReason {
		t.Fatal("idempotent halt overwrote original reason")
	}
	if _, err := eng.Resume("reviewed"); err != nil {
		t.Fatal(err)
	}
	plan2, err := eng.Tick(nil, TickOptions{Seed: 1})
	if err != nil || plan2.Status != PlanStatusPlanned {
		t.Fatalf("resumed tick should plan: %+v err=%v", plan2, err)
	}
	if _, err := eng.Halt(""); err != nil {
		t.Fatal("blank reason should use safe default")
	}
	if _, err := eng.Halt(strings.Repeat("x", 201)); err == nil {
		t.Fatal("overlong reason accepted")
	}
	if _, err := eng.Rollback("bad\nreason"); err == nil {
		t.Fatal("control character accepted in reason")
	}
}

func TestStopFileBlocksBeforeAnyMutationOrAPI(t *testing.T) {
	cfg := DefaultConfig()
	eng, _, root := newTestEngine(t, cfg)
	mustInit(t, eng)
	before, _ := eng.LoadVerifiedState()
	stop := filepath.Join(root, "STOP")
	if err := os.WriteFile(stop, []byte("operator stop\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err := eng.Tick(nil, TickOptions{Seed: 55, FetchC2: true})
	if err != nil {
		t.Fatalf("STOP tick should be a blocked plan: %v", err)
	}
	if plan.Status != PlanStatusStopFile || plan.Selection != nil || plan.PlannedNewGeneration != nil || plan.Message == "" {
		t.Fatalf("unexpected STOP plan: %+v", plan)
	}
	after, _ := eng.LoadVerifiedState()
	if !reflect.DeepEqual(before, after) {
		t.Fatal("STOP tick mutated state")
	}
	if err := os.Remove(stop); err != nil {
		t.Fatal(err)
	}
	plan2, err := eng.Tick(nil, TickOptions{Seed: 55})
	if err != nil || plan2.Status != PlanStatusPlanned {
		t.Fatalf("tick after STOP removal should plan: %+v err=%v", plan2, err)
	}
}

func TestManifestTamperFailsClosed(t *testing.T) {
	cfg := DefaultConfig()
	eng, _, root := newTestEngine(t, cfg)
	mustInit(t, eng)
	state, _ := eng.LoadVerifiedState()
	rec := generationByID(t, state, "evo-g0001")
	full := filepath.Join(root, filepath.FromSlash(rec.ManifestPath))
	data, err := os.ReadFile(full)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, 0o644); err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(data), `"heartbeat_seconds":30`, `"heartbeat_seconds":60`, 1)
	if tampered == string(data) {
		t.Fatal("failed to tamper manifest")
	}
	if err := os.WriteFile(full, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.LoadVerifiedState(); err == nil || !strings.Contains(err.Error(), "integrity check") {
		t.Fatalf("tampered manifest should fail integrity check: %v", err)
	}
	if _, err := eng.Tick(nil, TickOptions{Seed: 1}); err == nil {
		t.Fatal("tick must not proceed with tampered manifest")
	}
	if _, err := eng.Observe(ObservationInput{GenerationID: "evo-g0000", Success: 1}); err == nil {
		t.Fatal("observe must not proceed with tampered manifest")
	}
	// Planning and observation fail closed on damaged evidence. Emergency
	// local controls must still work so an operator can latch halt/rollback.
	haltRes, err := eng.Halt("pause with damaged evidence")
	if err != nil || !haltRes.Halted || haltRes.AlreadyInState {
		t.Fatalf("halt must remain available with a tampered manifest: %+v err=%v", haltRes, err)
	}
	res, err := eng.Rollback("emergency after tamper")
	if err != nil {
		t.Fatalf("rollback must remain available with a tampered manifest: %v", err)
	}
	if !res.Halted || res.ActiveGenerationID != "evo-g0000" || len(res.RolledBackGenerations) != 1 {
		t.Fatalf("unexpected emergency rollback result: %+v", res)
	}
	if _, err := eng.LoadVerifiedState(); err == nil {
		t.Fatal("rollback must not repair or hide tampered evidence")
	}
	structural, err := LoadState(root)
	if err != nil {
		t.Fatalf("structural state unavailable after emergency rollback: %v", err)
	}
	if !structural.Halted || generationByID(t, structural, "evo-g0001").Status != StatusRolledBack {
		t.Fatalf("emergency rollback did not persist: %+v", structural)
	}
	if _, err := os.Stat(StatePath(root)); err != nil {
		t.Fatal("tamper test damaged state file")
	}
}

func TestTickReadsOnlyC2MetricsAndAgents(t *testing.T) {
	const token = "test-only-bearer-secret-DO-NOT-PERSIST"
	var mu sync.Mutex
	var methods, paths []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/metrics":
			_, _ = w.Write([]byte(`{
				"collected_at":1800000000,
				"agents":{"total":7,"by_state":{"online":3,"offline":4}},
				"tasks":{"total":5,"by_state":{"done":4,"pending":1}},
				"propagation_jobs":{"total":2,"by_state":{"completed":1,"running":1}},
				"assets":{"total":99,"by_status":{"open":99}},
				"findings":{"total":11},
				"unexpected_future_field":"ignored"
			}`))
		case "/api/v1/agents":
			_, _ = w.Write([]byte(`{
				"agents":[
					{"agent_id":"a1","agent_version":"0.1.0-evo-g0001-core","online":true,"source_ip":"192.0.2.10"},
					{"agent_id":"a2","agent_version":"0.1.0-evo-g0001-core","online":true,"source_ip":"192.0.2.11"},
					{"agent_id":"a3","agent_version":"0.1.0","online":true,"source_ip":"192.0.2.12"},
					{"agent_id":"a4","agent_version":"0.1.0","online":false,"source_ip":"192.0.2.13"}
				],
				"count":4,
				"online_count":3
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	t.Setenv("EVOLUTION_TEST_C2_TOKEN", token)
	cfg := DefaultConfig()
	cfg.Selector = pureThompsonConfig()
	cfg.C2.BaseURL = srv.URL
	cfg.C2.TokenEnv = "EVOLUTION_TEST_C2_TOKEN"
	cfg.C2.TimeoutSeconds = 3
	eng, _, root := newTestEngine(t, cfg)
	mustInit(t, eng)
	seedStrongCore(t, eng)
	plan, err := eng.Tick(nil, TickOptions{Seed: 20270101, FetchC2: true})
	if err != nil {
		t.Fatalf("tick with read-only C2 telemetry: %v", err)
	}
	mu.Lock()
	gotMethods, gotPaths := append([]string(nil), methods...), append([]string(nil), paths...)
	mu.Unlock()
	sort.Strings(gotPaths)
	if !reflect.DeepEqual(gotMethods, []string{"GET", "GET"}) {
		t.Fatalf("expected exactly two GETs, got %v", gotMethods)
	}
	if !reflect.DeepEqual(gotPaths, []string{"/api/v1/agents", "/api/v1/metrics"}) {
		t.Fatalf("unexpected C2 paths: %v", gotPaths)
	}
	if plan.C2 == nil {
		t.Fatal("plan lacks C2 snapshot")
	}
	snap := plan.C2
	if snap.Metrics.AgentsTotal != 7 || snap.Metrics.AgentsByState["online"] != 3 ||
		snap.Metrics.TasksTotal != 5 || snap.Metrics.PropagationJobsTotal != 2 || snap.Metrics.FindingsTotal != 11 {
		t.Fatalf("unexpected metrics summary: %+v", snap.Metrics)
	}
	if snap.Agents.Count != 4 || snap.Agents.OnlineCount != 3 ||
		snap.Agents.OnlineByVersion["0.1.0-evo-g0001-core"] != 2 || snap.Agents.OnlineByVersion["0.1.0"] != 1 {
		t.Fatalf("unexpected agents summary: %+v", snap.Agents)
	}
	if snap.FetchedAt == "" || snap.BaseURL != srv.URL {
		t.Fatalf("unexpected snapshot metadata: %+v", snap)
	}
	state, err := eng.LoadVerifiedState()
	if err != nil {
		t.Fatal(err)
	}
	if state.LastC2 == nil || !reflect.DeepEqual(*state.LastC2, *snap) {
		t.Fatalf("C2 snapshot not persisted: %+v", state.LastC2)
	}
	// Telemetry is not fitted as an arm reward.
	if len(state.Observations) != 1 {
		t.Fatalf("telemetry unexpectedly created observations: %d", len(state.Observations))
	}
	planJSON, _ := json.Marshal(plan)
	stateJSON, _ := os.ReadFile(StatePath(root))
	for name, body := range map[string][]byte{"plan": planJSON, "state": stateJSON} {
		if strings.Contains(string(body), token) {
			t.Fatalf("%s leaked raw token", name)
		}
	}
	for _, forbidden := range []string{"192.0.2.10", "source_ip", "agent_id\":\"a1"} {
		if strings.Contains(string(planJSON), forbidden) || strings.Contains(string(stateJSON), forbidden) {
			t.Fatalf("snapshot persisted raw agent fields (%q)", forbidden)
		}
	}
	manifestBytes, _ := os.ReadFile(filepath.Join(root, "generations", "evo-g0002", "manifest.json"))
	if strings.Contains(string(manifestBytes), token) {
		t.Fatal("manifest leaked raw token")
	}
}

func TestC2FailureDoesNotMutateState(t *testing.T) {
	const token = "test-only-secret-that-must-not-appear-in-errors"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "denied", http.StatusUnauthorized)
	}))
	defer srv.Close()
	t.Setenv("EVOLUTION_TEST_C2_BAD_TOKEN", token)
	cfg := DefaultConfig()
	cfg.C2.BaseURL = srv.URL
	cfg.C2.TokenEnv = "EVOLUTION_TEST_C2_BAD_TOKEN"
	cfg.C2.TimeoutSeconds = 3
	eng, _, root := newTestEngine(t, cfg)
	mustInit(t, eng)
	before, _ := eng.LoadVerifiedState()
	_, err := eng.Tick(nil, TickOptions{Seed: 1, FetchC2: true})
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("expected HTTP 401 error, got %v", err)
	}
	if strings.Contains(err.Error(), token) {
		t.Fatal("error leaked bearer token")
	}
	after, verifyErr := eng.LoadVerifiedState()
	if verifyErr != nil {
		t.Fatal(verifyErr)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatal("failed C2 telemetry mutated state")
	}
	if _, err := os.Stat(filepath.Join(root, "generations", "evo-g0002")); !os.IsNotExist(err) {
		t.Fatalf("failed C2 telemetry still planned a manifest: %v", err)
	}
	// Missing token is also a clean, token-free error before any request.
	cfg2 := cfg
	cfg2.C2.TokenEnv = "EVOLUTION_TEST_MISSING_TOKEN_ENV"
	eng2, _, root2 := newTestEngine(t, cfg2)
	mustInit(t, eng2)
	if _, err := eng2.Tick(nil, TickOptions{Seed: 1, FetchC2: true}); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("expected missing-token error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(root2, "generations", "evo-g0002")); !os.IsNotExist(err) {
		t.Fatalf("missing token still planned a manifest: %v", err)
	}
}

func TestObserveAfterRollbackRemainsAuditOnly(t *testing.T) {
	cfg := DefaultConfig()
	eng, _, _ := newTestEngine(t, cfg)
	mustInit(t, eng)
	if _, err := eng.Rollback("done"); err != nil {
		t.Fatal(err)
	}
	rec, err := eng.Observe(ObservationInput{GenerationID: "evo-g0001", Success: 1, Source: "late"})
	if err != nil {
		t.Fatalf("late evidence should be recordable for audit: %v", err)
	}
	state, _ := eng.LoadVerifiedState()
	if len(state.Observations) != 1 || state.Observations[0].ID != rec.ID || !state.Halted {
		t.Fatal("late observation broke audit/halt state")
	}
	arms, err := eng.buildArms(state)
	if err != nil {
		t.Fatal(err)
	}
	for _, arm := range arms {
		if arm.ID == "evo-g0001" && arm.Enabled {
			t.Fatal("rolled-back arm became selectable")
		}
	}
}
