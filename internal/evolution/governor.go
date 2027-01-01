package evolution

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// ExecutionModeDryRun is the only implemented and accepted mode. Any
	// request for live execution is rejected rather than silently ignored.
	ExecutionModeDryRun = "dry-run"

	HardMaxGenerations = 64
	HardMaxAgents      = 32
)

var (
	ErrHalted        = errors.New("evolution: controller is halted")
	ErrStopRequested = errors.New("evolution: STOP file is present")
)

// Policy is the small set of resource and scope ceilings enforced before a
// genotype or generation is admitted.
type Policy struct {
	ExecutionMode          string `json:"execution_mode"`
	MaxGenerations         int    `json:"max_generations"`
	MaxAgentsPerGeneration int    `json:"max_agents_per_generation"`
}

func DefaultPolicy() Policy {
	return Policy{
		ExecutionMode:          ExecutionModeDryRun,
		MaxGenerations:         4,
		MaxAgentsPerGeneration: 2,
	}
}

// NormalizedPolicy fills only the safe default for an omitted mode. An
// explicit unsupported mode is rejected by Validate, never defaulted away.
func (p Policy) Normalized() Policy {
	if p.ExecutionMode == "" {
		p.ExecutionMode = ExecutionModeDryRun
	}
	return p
}

func (p Policy) Validate() error {
	if p.ExecutionMode != ExecutionModeDryRun {
		return fmt.Errorf("governor: execution_mode %q is not supported; only %q is permitted", p.ExecutionMode, ExecutionModeDryRun)
	}
	if p.MaxGenerations < 1 || p.MaxGenerations > HardMaxGenerations {
		return fmt.Errorf("governor: max_generations must be in [1,%d]", HardMaxGenerations)
	}
	if p.MaxAgentsPerGeneration < 1 || p.MaxAgentsPerGeneration > HardMaxAgents {
		return fmt.Errorf("governor: max_agents_per_generation must be in [1,%d]", HardMaxAgents)
	}
	return nil
}

// Governor is a pure policy evaluator. It holds no globals and performs no
// I/O; the engine supplies persisted generation and control state.
type Governor struct {
	policy Policy
}

func NewGovernor(p Policy) (Governor, error) {
	p = p.Normalized()
	if err := p.Validate(); err != nil {
		return Governor{}, err
	}
	return Governor{policy: p}, nil
}

func (g Governor) Policy() Policy { return g.policy }

// DryRun is always true: this MVP has no live execution path at all.
func (g Governor) DryRun() bool { return g.policy.ExecutionMode == ExecutionModeDryRun }

// CheckGenotype enforces both the structural allow-list and the configured
// per-generation agent budget. In particular only linux/amd64 full/core raw
// is accepted; full has no tags, core only the derived "atomiccore" tag.
func (g Governor) CheckGenotype(gt Genotype) error {
	if !g.DryRun() {
		return errors.New("governor: live execution is not implemented")
	}
	for _, tag := range gt.BuildTags {
		if _, bad := forbiddenBuildTags[tag]; bad {
			return fmt.Errorf("governor: dangerous build tag %q is forbidden", tag)
		}
		if tag != TagAtomicCore && tag != TagStressOnly {
			return fmt.Errorf("governor: build tag %q is not allow-listed", tag)
		}
	}
	if err := gt.Validate(); err != nil {
		return err
	}
	if gt.GOOS != TargetLinux || gt.GOARCH != TargetAMD64 {
		return errors.New("governor: only linux/amd64 is allowed")
	}
	if gt.BaseVariant != VariantFull && gt.BaseVariant != VariantCore && gt.BaseVariant != VariantStressOnly {
		return errors.New("governor: only full/core/stressonly variants are allowed")
	}
	if gt.Packaging != PackageRaw {
		return errors.New("governor: only raw packaging is allowed")
	}
	if gt.Ordinal > 0 && gt.BaseVariant == VariantFull && len(gt.BuildTags) != 0 {
		return errors.New("governor: full variant must not carry core tags")
	}
	if gt.BaseVariant == VariantCore && (len(gt.BuildTags) != 1 || gt.BuildTags[0] != TagAtomicCore) {
		return errors.New("governor: core variant must carry exactly the atomiccore tag")
	}
	if gt.BaseVariant == VariantStressOnly && (len(gt.BuildTags) != 1 || gt.BuildTags[0] != TagStressOnly) {
		return errors.New("governor: stressonly variant must carry exactly the stressonly tag")
	}
	if gt.MaxAgents < 1 || gt.MaxAgents > g.policy.MaxAgentsPerGeneration {
		return fmt.Errorf("governor: genotype requests %d agents, per-generation cap is %d", gt.MaxAgents, g.policy.MaxAgentsPerGeneration)
	}
	return nil
}

// CheckNewGeneration enforces the generation budget and identity invariants
// before a manifest may be written or a planned generation registered.
func (g Governor) CheckNewGeneration(gt Genotype, existing []GenerationRecord) error {
	if err := g.CheckGenotype(gt); err != nil {
		return err
	}
	if gt.Ordinal == 0 {
		return errors.New("governor: ordinal 0 is reserved for the baseline")
	}
	if len(existing) >= g.policy.MaxGenerations {
		return fmt.Errorf("governor: generation budget exhausted (%d/%d)", len(existing), g.policy.MaxGenerations)
	}
	if gt.Ordinal >= g.policy.MaxGenerations {
		return fmt.Errorf("governor: ordinal %d would exceed max_generations=%d", gt.Ordinal, g.policy.MaxGenerations)
	}
	parentFound := false
	for _, rec := range existing {
		if rec.Genotype.Ordinal == gt.Ordinal || rec.Genotype.GenerationID == gt.GenerationID {
			return fmt.Errorf("governor: generation ordinal %d / id %q already exists", gt.Ordinal, gt.GenerationID)
		}
		if rec.Genotype.GenerationID == gt.ParentGenerationID {
			parentFound = true
		}
	}
	if !parentFound {
		return fmt.Errorf("governor: parent generation %q is not registered", gt.ParentGenerationID)
	}
	return nil
}

// ControlState is the persisted/ambient stop state checked before any tick
// work. A rollback sets Halted, so it is covered by the same gate.
type ControlState struct {
	Halted          bool
	HaltReason      string
	StopFilePresent bool
}

func (g Governor) CheckControl(cs ControlState) error {
	if cs.StopFilePresent {
		return ErrStopRequested
	}
	if cs.Halted {
		reason := strings.TrimSpace(cs.HaltReason)
		if reason == "" {
			reason = "no reason recorded"
		}
		return fmt.Errorf("%w: %s", ErrHalted, reason)
	}
	return nil
}
