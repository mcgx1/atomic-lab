package evolution

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPolicyDefaultsAndValidation(t *testing.T) {
	p := DefaultPolicy()
	if err := p.Validate(); err != nil {
		t.Fatalf("default policy: %v", err)
	}
	if p.ExecutionMode != "dry-run" || p.MaxGenerations != 4 || p.MaxAgentsPerGeneration != 2 {
		t.Fatalf("unexpected default policy: %+v", p)
	}
	empty := Policy{}
	if err := empty.Validate(); err == nil {
		t.Fatal("zero-value policy without mode normalization must not validate silently")
	}
	if got := empty.Normalized(); got.ExecutionMode != "dry-run" {
		t.Fatalf("empty mode should normalize to dry-run, got %q", got.ExecutionMode)
	}
	for name, mutate := range map[string]func(*Policy){
		"live execute":       func(p *Policy) { p.ExecutionMode = "execute" },
		"max generations 0":  func(p *Policy) { p.MaxGenerations = 0 },
		"max generations 65": func(p *Policy) { p.MaxGenerations = 65 },
		"max agents 0":       func(p *Policy) { p.MaxAgentsPerGeneration = 0 },
		"max agents 33":      func(p *Policy) { p.MaxAgentsPerGeneration = 33 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := p
			mutate(&bad)
			if err := bad.Validate(); err == nil {
				t.Fatal("expected invalid policy")
			}
			if _, err := NewGovernor(bad); err == nil {
				t.Fatal("NewGovernor accepted invalid policy")
			}
		})
	}
	gov, err := NewGovernor(p)
	if err != nil {
		t.Fatal(err)
	}
	if !gov.DryRun() || gov.Policy() != p {
		t.Fatalf("unexpected governor state: dry=%v policy=%+v", gov.DryRun(), gov.Policy())
	}
}

func TestGovernorGenotypeAllowList(t *testing.T) {
	gov, err := NewGovernor(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	base := BaselineGenotype()
	core, _, _ := CandidateGenotype(1, 2)
	stress, _, _ := CandidateGenotype(4, 2)
	if err := gov.CheckGenotype(base); err != nil {
		t.Fatalf("baseline rejected: %v", err)
	}
	if err := gov.CheckGenotype(core); err != nil {
		t.Fatalf("core candidate rejected: %v", err)
	}
	if err := gov.CheckGenotype(stress); err != nil {
		t.Fatalf("stressonly candidate rejected: %v", err)
	}
	for name, tc := range map[string]struct {
		from   Genotype
		mutate func(*Genotype)
		want   string
	}{
		"windows target": {base, func(g *Genotype) { g.GOOS = "windows" }, "linux/amd64"},
		"arm64 target":   {base, func(g *Genotype) { g.GOARCH = "arm64" }, "linux/amd64"},
		"packed":         {base, func(g *Genotype) { g.Packaging = "alpk2" }, "raw"},
		"unknown variant": {base, func(g *Genotype) {
			g.BaseVariant = "minimal"
		}, "full,core"},
		"race tag":               {core, func(g *Genotype) { g.BuildTags = []string{"atomiccore", "race"} }, "dangerous"},
		"cgo tag":                {base, func(g *Genotype) { g.BuildTags = []string{"cgo"} }, "dangerous"},
		"unsafe tag":             {base, func(g *Genotype) { g.BuildTags = []string{"unsafe"} }, "dangerous"},
		"unknown tag":            {core, func(g *Genotype) { g.BuildTags = []string{"atomiccore", "custom"} }, "not allow-listed"},
		"full core tag":          {base, func(g *Genotype) { g.BuildTags = []string{"atomiccore"} }, "full profile"},
		"core missing tag":       {core, func(g *Genotype) { g.BuildTags = []string{} }, "core profile"},
		"too many agents":        {core, func(g *Genotype) { g.MaxAgents = 3 }, "per-generation cap"},
		"zero agents":            {core, func(g *Genotype) { g.MaxAgents = 0 }, "max_agents"},
		"stressonly as core tag": {stress, func(g *Genotype) { g.BuildTags = []string{"atomiccore"} }, "stressonly profile"},
		"atomiccore plus stressonly": {stress, func(g *Genotype) {
			g.BuildTags = []string{"stressonly", "atomiccore"}
		}, "stressonly profile"},
	} {
		t.Run(name, func(t *testing.T) {
			g := tc.from
			g.BuildTags = append([]string(nil), g.BuildTags...)
			tc.mutate(&g)
			err := gov.CheckGenotype(g)
			if err == nil {
				t.Fatalf("governor accepted: %+v", g)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestGovernorGenerationBudget(t *testing.T) {
	policy := DefaultPolicy()
	policy.MaxGenerations = 3
	policy.MaxAgentsPerGeneration = 2
	gov, err := NewGovernor(policy)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	records := []GenerationRecord{
		{Genotype: BaselineGenotype(), Status: StatusBaseline, Mutation: "baseline", CreatedAt: formatNow(now)},
	}
	g1, m1, _ := CandidateGenotype(1, 2)
	records = append(records, GenerationRecord{Genotype: g1, Mutation: m1, CreatedAt: formatNow(now)})
	g2, m2, _ := CandidateGenotype(2, 2)
	if err := gov.CheckNewGeneration(g2, records); err != nil {
		t.Fatalf("second candidate should fit budget: %v", err)
	}
	records = append(records, GenerationRecord{Genotype: g2, Mutation: m2, CreatedAt: formatNow(now)})
	g3, _, _ := CandidateGenotype(3, 2)
	if err := gov.CheckNewGeneration(g3, records); err == nil || !strings.Contains(err.Error(), "budget exhausted") {
		t.Fatalf("expected budget exhaustion, got %v", err)
	}
	// Raising the budget to four total generations admits ordinal 3.
	wide := policy
	wide.MaxGenerations = 4
	govWide, _ := NewGovernor(wide)
	g3b, _, _ := CandidateGenotype(3, 2)
	if err := govWide.CheckNewGeneration(g3b, records); err != nil {
		t.Fatalf("ordinal 3 should be allowed under max 4: %v", err)
	}
	if err := govWide.CheckNewGeneration(g1, records); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("duplicate generation must fail, got %v", err)
	}
	if err := govWide.CheckGenotype(g1); err != nil {
		t.Fatal(err)
	}
	baseline := BaselineGenotype()
	if err := govWide.CheckNewGeneration(baseline, records); err == nil || !strings.Contains(err.Error(), "reserved for the baseline") {
		t.Fatalf("baseline ordinal must not be allocated as candidate: %v", err)
	}
	orphan, _, _ := CandidateGenotype(6, 2)
	orphan.ParentGenerationID = "evo-g0005"
	wide.MaxGenerations = 8
	govWide, _ = NewGovernor(wide)
	if err := govWide.CheckNewGeneration(orphan, records); err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Fatalf("unregistered parent must fail, got %v", err)
	}
}

func TestGovernorControlState(t *testing.T) {
	gov, err := NewGovernor(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if err := gov.CheckControl(ControlState{}); err != nil {
		t.Fatalf("clean control state rejected: %v", err)
	}
	err = gov.CheckControl(ControlState{Halted: true, HaltReason: "operator halt"})
	if !errors.Is(err, ErrHalted) {
		t.Fatalf("expected ErrHalted, got %v", err)
	}
	err = gov.CheckControl(ControlState{Halted: true, HaltReason: "rollback: test", StopFilePresent: true})
	if !errors.Is(err, ErrStopRequested) {
		t.Fatalf("STOP file must take precedence, got %v", err)
	}
	err = gov.CheckControl(ControlState{Halted: true})
	if !errors.Is(err, ErrHalted) || !strings.Contains(err.Error(), "no reason") {
		t.Fatalf("empty halt reason should still fail closed: %v", err)
	}
}
