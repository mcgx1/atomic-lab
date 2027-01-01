// Command evolution is the local, dry-run Evolution Controller prototype.
//
// It never builds an agent, provisions an enrollment, starts a process or
// submits a C2 task. The only optional network I/O is two authenticated GET
// requests for read-only telemetry.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"atomic-lab/internal/evolution"
)

const (
	defaultRoot    = "evolution"
	maxInputBytes  = 64 << 10
	statusSchema   = "atomic.evolution.status/v1"
	commandTimeout = 30 * time.Second
)

func usage(w io.Writer) {
	fmt.Fprintln(w, "evolution - genotype planning prototype with explicit local build factory")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "usage: evolution <command> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "commands:")
	fmt.Fprintln(w, "  init      create the baseline and first planned generation metadata")
	fmt.Fprintln(w, "  status    show persisted local state and per-generation evidence counts")
	fmt.Fprintln(w, "  observe   append an observation JSON (--input FILE or - for stdin)")
	fmt.Fprintln(w, "  tick      plan/select one candidate; dry-run by default, compile selected with --build")
	fmt.Fprintln(w, "  build     REAL local compile of a selected or explicitly requested variant; never deploys")
	fmt.Fprintln(w, "  rollback  retire experimental generations, return active pointer to baseline, halt")
	fmt.Fprintln(w, "  halt      latch the controller halt flag")
	fmt.Fprintln(w, "  resume    clear the halt latch; rolled-back generations remain ineligible")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "common flags: --root DIR (default \"evolution\"); most commands accept --config FILE")
	fmt.Fprintln(w, "tick flags: --seed INT (default current UnixNano), --c2 (read-only metrics/agents GETs), --build (also compile selected candidate)")
	fmt.Fprintln(w, "build flags: --generation auto|ID, --variant full|core|stressonly (explicit variant with auto), --seed INT")
	fmt.Fprintln(w, "build is offline and local; it does not start agents or contact C2. Default tick remains dry-run.")
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func fail(stderr io.Writer, err error) int {
	fmt.Fprintf(stderr, "error: %v\n", err)
	return 1
}

func resolveConfig(fs *flag.FlagSet, root string) (evolution.Config, string, error) {
	path := ""
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			path = f.Value.String()
		}
	})
	if path == "" {
		candidate := filepath.Join(root, "config.json")
		if _, err := os.Stat(candidate); err == nil {
			path = candidate
		} else if os.IsNotExist(err) {
			return evolution.DefaultConfig(), candidate, nil
		} else {
			return evolution.Config{}, candidate, fmt.Errorf("config: inspect %s: %w", candidate, err)
		}
	}
	cfg, err := evolution.LoadConfig(path)
	if err != nil {
		return evolution.Config{}, path, err
	}
	return cfg, path, nil
}

func engineFor(root string, cfg evolution.Config) (*evolution.Engine, error) {
	return evolution.NewEngine(root, cfg)
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", defaultRoot, "evolution state directory")
	fs.String("config", "", "config JSON (default ROOT/config.json when present)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return fail(stderr, errors.New("init: unexpected positional arguments"))
	}
	cfg, _, err := resolveConfig(fs, *root)
	if err != nil {
		return fail(stderr, err)
	}
	eng, err := engineFor(*root, cfg)
	if err != nil {
		return fail(stderr, err)
	}
	state, err := eng.Init()
	if err != nil {
		return fail(stderr, err)
	}
	if err := writeJSON(stdout, struct {
		Action string           `json:"action"`
		State  *evolution.State `json:"state"`
	}{Action: "init", State: state}); err != nil {
		return fail(stderr, err)
	}
	return 0
}

type generationSummary struct {
	GenerationID   string `json:"generation_id"`
	Status         string `json:"status"`
	BaseVariant    string `json:"base_variant"`
	RewardPositive int    `json:"reward_positive"` // success + online
	RewardNegative int    `json:"reward_negative"` // failure
	Censored       int    `json:"censored"`
}

type statusSummary struct {
	GenerationCount  int                       `json:"generation_count"`
	MaxGenerations   int                       `json:"max_generations"`
	BudgetRemaining  int                       `json:"budget_remaining"`
	EligibleByState  []string                  `json:"eligible_by_state"`
	ObservationCount int                       `json:"observation_count"`
	DecisionCount    int                       `json:"decision_count"`
	LastSelection    *evolution.DecisionRecord `json:"last_selection,omitempty"`
	Generations      []generationSummary       `json:"generations"`
}

type statusView struct {
	Schema      string           `json:"schema"`
	Initialized bool             `json:"initialized"`
	Root        string           `json:"root"`
	Guardrails  evolution.Policy `json:"guardrails"`
	Summary     *statusSummary   `json:"summary,omitempty"`
	State       *evolution.State `json:"state,omitempty"`
}

func cmdStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", defaultRoot, "evolution state directory")
	fs.String("config", "", "config JSON (default ROOT/config.json when present)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return fail(stderr, errors.New("status: unexpected positional arguments"))
	}
	cfg, _, err := resolveConfig(fs, *root)
	if err != nil {
		return fail(stderr, err)
	}
	eng, err := engineFor(*root, cfg)
	if err != nil {
		return fail(stderr, err)
	}
	view := statusView{
		Schema: statusSchema, Root: *root,
		Guardrails: cfg.Policy.Normalized(),
	}
	state, err := eng.LoadVerifiedState()
	if errors.Is(err, evolution.ErrNotInitialized) {
		if werr := writeJSON(stdout, view); werr != nil {
			return fail(stderr, werr)
		}
		return 0
	}
	if err != nil {
		return fail(stderr, err)
	}
	view.Initialized = true
	view.State = state
	summary := &statusSummary{
		GenerationCount: len(state.Generations), MaxGenerations: cfg.Policy.MaxGenerations,
		ObservationCount: len(state.Observations), DecisionCount: len(state.Decisions),
		EligibleByState: make([]string, 0), Generations: make([]generationSummary, 0, len(state.Generations)),
	}
	if summary.MaxGenerations > summary.GenerationCount {
		summary.BudgetRemaining = summary.MaxGenerations - summary.GenerationCount
	}
	if len(state.Decisions) > 0 {
		last := state.Decisions[len(state.Decisions)-1]
		summary.LastSelection = &last
	}
	for _, rec := range state.Generations {
		if rec.Status == evolution.StatusBaseline || rec.Status == evolution.StatusPlanned {
			summary.EligibleByState = append(summary.EligibleByState, rec.Genotype.GenerationID)
		}
		gs := generationSummary{
			GenerationID: rec.Genotype.GenerationID, Status: rec.Status, BaseVariant: rec.Genotype.BaseVariant,
		}
		for _, o := range state.Observations {
			if o.GenerationID != rec.Genotype.GenerationID {
				continue
			}
			gs.RewardPositive += o.Success + o.Online
			gs.RewardNegative += o.Failure
			gs.Censored += o.Censored
		}
		summary.Generations = append(summary.Generations, gs)
	}
	view.Summary = summary
	if err := writeJSON(stdout, view); err != nil {
		return fail(stderr, err)
	}
	return 0
}

func readLimited(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxInputBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxInputBytes {
		return nil, fmt.Errorf("input exceeds %d bytes", maxInputBytes)
	}
	return data, nil
}

func cmdObserve(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("observe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", defaultRoot, "evolution state directory")
	fs.String("config", "", "config JSON (default ROOT/config.json when present)")
	input := fs.String("input", "", "observation JSON file, or - for stdin")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return fail(stderr, errors.New("observe: unexpected positional arguments"))
	}
	if strings.TrimSpace(*input) == "" {
		return fail(stderr, errors.New("observe: --input FILE (or --input -) is required"))
	}
	cfg, _, err := resolveConfig(fs, *root)
	if err != nil {
		return fail(stderr, err)
	}
	var data []byte
	if *input == "-" {
		data, err = readLimited(os.Stdin)
	} else {
		var f *os.File
		f, err = os.Open(*input)
		if err == nil {
			data, err = readLimited(f)
			_ = f.Close()
		}
	}
	if err != nil {
		return fail(stderr, fmt.Errorf("observe: read input: %w", err))
	}
	in, err := evolution.DecodeObservationStrict(data)
	if err != nil {
		return fail(stderr, err)
	}
	eng, err := engineFor(*root, cfg)
	if err != nil {
		return fail(stderr, err)
	}
	rec, err := eng.Observe(in)
	if err != nil {
		return fail(stderr, err)
	}
	if err := writeJSON(stdout, struct {
		Action      string                      `json:"action"`
		Observation evolution.ObservationRecord `json:"observation"`
	}{Action: "observe", Observation: rec}); err != nil {
		return fail(stderr, err)
	}
	return 0
}

func cmdTick(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tick", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", defaultRoot, "evolution state directory")
	fs.String("config", "", "config JSON (default ROOT/config.json when present)")
	seed := fs.Int64("seed", 0, "deterministic selector seed (default current UnixNano)")
	withC2 := fs.Bool("c2", false, "read C2 /api/v1/metrics and /api/v1/agents (GET only)")
	doBuild := fs.Bool("build", false, "after selection, really compile the selected non-baseline candidate once")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return fail(stderr, errors.New("tick: unexpected positional arguments"))
	}
	seedSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "seed" {
			seedSet = true
		}
	})
	if !seedSet {
		*seed = time.Now().UnixNano()
	}
	cfg, _, err := resolveConfig(fs, *root)
	if err != nil {
		return fail(stderr, err)
	}
	eng, err := engineFor(*root, cfg)
	if err != nil {
		return fail(stderr, err)
	}
	timeout := commandTimeout
	if *doBuild {
		timeout = time.Duration(cfg.Build.TimeoutSeconds+5) * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if !*doBuild {
		plan, err := eng.Tick(ctx, evolution.TickOptions{Seed: *seed, FetchC2: *withC2})
		if err != nil {
			return fail(stderr, err)
		}
		if err := writeJSON(stdout, plan); err != nil {
			return fail(stderr, err)
		}
		return 0
	}
	plan, outcome, err := eng.TickAndBuild(ctx, evolution.TickOptions{Seed: *seed, FetchC2: *withC2})
	if err != nil {
		if plan.Schema != "" {
			_ = writeJSON(stdout, plan)
		}
		return fail(stderr, err)
	}
	if outcome == nil {
		if err := writeJSON(stdout, plan); err != nil {
			return fail(stderr, err)
		}
		return 0
	}
	if err := writeJSON(stdout, struct {
		Plan  evolution.TickPlan     `json:"plan"`
		Build evolution.BuildOutcome `json:"build"`
	}{Plan: plan, Build: *outcome}); err != nil {
		return fail(stderr, err)
	}
	return 0
}

func cmdBuild(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", defaultRoot, "evolution state directory")
	fs.String("config", "", "config JSON (default ROOT/config.json when present)")
	generation := fs.String("generation", "auto", "auto or an existing planned/built generation id")
	variant := fs.String("variant", "", "with --generation auto: explicitly materialize full, core or stressonly")
	seed := fs.Int64("seed", 0, "selector seed when --generation auto is used without --variant")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return fail(stderr, errors.New("build: unexpected positional arguments"))
	}
	gen := strings.TrimSpace(*generation)
	v := strings.TrimSpace(*variant)
	if gen == "" {
		return fail(stderr, errors.New("build: --generation must be auto or an explicit generation id"))
	}
	if gen != "auto" && v != "" {
		return fail(stderr, errors.New("build: --variant is only valid with --generation auto"))
	}
	cfg, _, err := resolveConfig(fs, *root)
	if err != nil {
		return fail(stderr, err)
	}
	eng, err := engineFor(*root, cfg)
	if err != nil {
		return fail(stderr, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.Build.TimeoutSeconds+5)*time.Second)
	defer cancel()
	if gen == "auto" && v != "" {
		outcome, err := eng.BuildVariant(ctx, v)
		if err != nil {
			return fail(stderr, err)
		}
		if err := writeJSON(stdout, outcome); err != nil {
			return fail(stderr, err)
		}
		return 0
	}
	if gen != "auto" {
		outcome, err := eng.BuildGeneration(ctx, gen)
		if err != nil {
			return fail(stderr, err)
		}
		if err := writeJSON(stdout, outcome); err != nil {
			return fail(stderr, err)
		}
		return 0
	}
	seedSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "seed" {
			seedSet = true
		}
	})
	if !seedSet {
		*seed = time.Now().UnixNano()
	}
	plan, outcome, err := eng.TickAndBuild(ctx, evolution.TickOptions{Seed: *seed, FetchC2: false})
	if err != nil {
		if plan.Schema != "" {
			_ = writeJSON(stdout, plan)
		}
		return fail(stderr, err)
	}
	if outcome == nil {
		if err := writeJSON(stdout, plan); err != nil {
			return fail(stderr, err)
		}
		return 0
	}
	if err := writeJSON(stdout, outcome); err != nil {
		return fail(stderr, err)
	}
	return 0
}

func cmdControl(action string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", defaultRoot, "evolution state directory")
	reason := fs.String("reason", "", "operator reason for the local audit record")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return fail(stderr, fmt.Errorf("%s: unexpected positional arguments", action))
	}
	// Emergency controls deliberately do not load config.json: a malformed
	// experimental config must not be able to block halt or rollback.
	eng, err := evolution.DefaultEngine(*root)
	if err != nil {
		return fail(stderr, err)
	}
	var result evolution.ControlResult
	switch action {
	case "rollback":
		result, err = eng.Rollback(*reason)
	case "halt":
		result, err = eng.Halt(*reason)
	case "resume":
		result, err = eng.Resume(*reason)
	default:
		return fail(stderr, fmt.Errorf("unknown control action %q", action))
	}
	if err != nil {
		return fail(stderr, err)
	}
	if err := writeJSON(stdout, result); err != nil {
		return fail(stderr, err)
	}
	return 0
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	case "init":
		return cmdInit(args[1:], stdout, stderr)
	case "status":
		return cmdStatus(args[1:], stdout, stderr)
	case "observe":
		return cmdObserve(args[1:], stdout, stderr)
	case "tick":
		return cmdTick(args[1:], stdout, stderr)
	case "build":
		return cmdBuild(args[1:], stdout, stderr)
	case "rollback", "halt", "resume":
		return cmdControl(args[0], args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown command %q\n\n", args[0])
		usage(stderr)
		return 2
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
