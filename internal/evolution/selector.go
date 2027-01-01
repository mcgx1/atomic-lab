package evolution

import (
	"errors"
	"fmt"
	"math"
	"math/rand"
	"sort"
	"time"
)

const (
	StrategyThompson = "thompson"
	StrategyUCB1     = "ucb1"

	ReasonBaselineFloor = "baseline_floor"
	ReasonEpsilon       = "epsilon_explore"
	ReasonThompson      = "thompson"
	ReasonUCB1          = "ucb1"
)

// SelectorConfig controls the pure, local selection policy. Defaults are
// explicit so a config file is reproducible and an invalid value fails
// closed instead of silently becoming zero.
type SelectorConfig struct {
	Strategy            string  `json:"strategy"`
	PriorAlpha          float64 `json:"prior_alpha"`
	PriorBeta           float64 `json:"prior_beta"`
	EpsilonInitial      float64 `json:"epsilon_initial"`
	EpsilonMin          float64 `json:"epsilon_min"`
	EpsilonTau          float64 `json:"epsilon_tau"`
	BaselineProbability float64 `json:"baseline_probability"`
	UCBExploration      float64 `json:"ucb_exploration"`
	WindowSize          int     `json:"window_size"`
	WindowTTLSeconds    int64   `json:"window_ttl_seconds"`
}

func DefaultSelectorConfig() SelectorConfig {
	return SelectorConfig{
		Strategy:            StrategyThompson,
		PriorAlpha:          1,
		PriorBeta:           1,
		EpsilonInitial:      0.10,
		EpsilonMin:          0.02,
		EpsilonTau:          20,
		BaselineProbability: 0.10,
		UCBExploration:      1.0,
		WindowSize:          50,
		WindowTTLSeconds:    7 * 24 * 60 * 60,
	}
}

func finite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func (c SelectorConfig) Validate() error {
	if c.Strategy != StrategyThompson && c.Strategy != StrategyUCB1 {
		return fmt.Errorf("selector: strategy must be %q or %q", StrategyThompson, StrategyUCB1)
	}
	if !finite(c.PriorAlpha) || !finite(c.PriorBeta) || c.PriorAlpha <= 0 || c.PriorBeta <= 0 {
		return errors.New("selector: prior_alpha and prior_beta must be finite and positive")
	}
	for name, v := range map[string]float64{
		"epsilon_initial": c.EpsilonInitial, "epsilon_min": c.EpsilonMin,
		"baseline_probability": c.BaselineProbability,
	} {
		if !finite(v) || v < 0 || v > 1 {
			return fmt.Errorf("selector: %s must be in [0,1]", name)
		}
	}
	if c.EpsilonMin > c.EpsilonInitial {
		return errors.New("selector: epsilon_min must not exceed epsilon_initial")
	}
	if !finite(c.EpsilonTau) || c.EpsilonTau <= 0 {
		return errors.New("selector: epsilon_tau must be finite and positive")
	}
	if !finite(c.UCBExploration) || c.UCBExploration < 0 {
		return errors.New("selector: ucb_exploration must be finite and non-negative")
	}
	if c.WindowSize < 1 {
		return errors.New("selector: window_size must be >= 1")
	}
	if c.WindowTTLSeconds < 0 {
		return errors.New("selector: window_ttl_seconds must be >= 0 (0 disables the age limit)")
	}
	return nil
}

// Sample is one Bernoulli outcome. At is used for the sliding time window;
// Samples are appended in observation order and the count window keeps the
// most recent WindowSize samples.
type Sample struct {
	At      time.Time `json:"at"`
	Success bool      `json:"success"`
}

// Arm is one selectable variant (in this MVP, one generation).
type Arm struct {
	ID         string
	Enabled    bool
	PriorAlpha float64
	PriorBeta  float64
	Samples    []Sample
}

// ArmEvaluation explains one eligible arm at decision time.
type ArmEvaluation struct {
	ID             string  `json:"id"`
	Trials         int     `json:"trials"`
	Successes      int     `json:"successes"`
	Failures       int     `json:"failures"`
	EmpiricalMean  float64 `json:"empirical_mean"`
	PosteriorAlpha float64 `json:"posterior_alpha,omitempty"`
	PosteriorBeta  float64 `json:"posterior_beta,omitempty"`
	Score          float64 `json:"score"`
}

// Decision is the audit record of one selection.
type Decision struct {
	ArmID               string          `json:"arm_id"`
	Strategy            string          `json:"strategy"`
	Reason              string          `json:"reason"`
	Explored            bool            `json:"explored"`
	Epsilon             float64         `json:"epsilon"`
	BaselineProbability float64         `json:"baseline_probability"`
	WindowTrials        int             `json:"window_trials"`
	Score               float64         `json:"score"`
	Arms                []ArmEvaluation `json:"arms"`
}

type Selector struct {
	cfg SelectorConfig
}

func NewSelector(cfg SelectorConfig) (*Selector, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Selector{cfg: cfg}, nil
}

func (s *Selector) Config() SelectorConfig { return s.cfg }

type armStats struct {
	arm       Arm
	alpha     float64
	beta      float64
	trials    int
	successes int
	failures  int
	mean      float64
}

// effectiveStats applies both sliding windows (age, then most recent count)
// and adds the weak prior. Future-dated samples are ignored rather than
// leaking information into an earlier decision.
func (s *Selector) effectiveStats(arm Arm, now time.Time) armStats {
	priorA, priorB := arm.PriorAlpha, arm.PriorBeta
	if priorA == 0 {
		priorA = s.cfg.PriorAlpha
	}
	if priorB == 0 {
		priorB = s.cfg.PriorBeta
	}
	recent := make([]Sample, 0, len(arm.Samples))
	var cutoff time.Time
	if s.cfg.WindowTTLSeconds > 0 {
		cutoff = now.Add(-time.Duration(s.cfg.WindowTTLSeconds) * time.Second)
	}
	for _, sample := range arm.Samples {
		if sample.At.After(now) {
			continue
		}
		if s.cfg.WindowTTLSeconds > 0 && sample.At.Before(cutoff) {
			continue
		}
		recent = append(recent, sample)
	}
	if len(recent) > s.cfg.WindowSize {
		recent = recent[len(recent)-s.cfg.WindowSize:]
	}
	st := armStats{arm: arm, alpha: priorA, beta: priorB}
	for _, sample := range recent {
		st.trials++
		if sample.Success {
			st.successes++
			st.alpha++
		} else {
			st.failures++
			st.beta++
		}
	}
	if st.trials > 0 {
		st.mean = float64(st.successes) / float64(st.trials)
	}
	return st
}

// Choose selects among enabled arms. Random draws are limited to a *rand.Rand
// supplied by the caller; a fixed seed makes the complete decision replayable.
//
// Order of stochastic decisions:
//  1. baseline floor (only when the baseline is eligible and p > 0);
//  2. epsilon exploration (only when epsilon > 0);
//  3. one Beta draw per eligible arm in lexicographic arm-ID order
//     (Thompson only; eligible arms are sorted before evaluation).
//
// UCB1 exploitation is deterministic. Ties prefer the baseline, then the
// lexicographically smallest arm ID.
func (s *Selector) Choose(arms []Arm, baselineID string, now time.Time, rng *rand.Rand) (Decision, error) {
	if rng == nil {
		return Decision{}, errors.New("selector: nil random source")
	}
	seen := make(map[string]struct{}, len(arms))
	eligible := make([]Arm, 0, len(arms))
	for _, arm := range arms {
		if arm.ID == "" {
			return Decision{}, errors.New("selector: arm id must not be empty")
		}
		if _, dup := seen[arm.ID]; dup {
			return Decision{}, fmt.Errorf("selector: duplicate arm %q", arm.ID)
		}
		seen[arm.ID] = struct{}{}
		if arm.PriorAlpha < 0 || arm.PriorBeta < 0 || !finite(arm.PriorAlpha) || !finite(arm.PriorBeta) {
			return Decision{}, fmt.Errorf("selector: arm %q has an invalid prior", arm.ID)
		}
		if arm.Enabled {
			eligible = append(eligible, arm)
		}
	}
	if len(eligible) == 0 {
		return Decision{}, errors.New("selector: no eligible arms")
	}
	sort.SliceStable(eligible, func(i, j int) bool { return eligible[i].ID < eligible[j].ID })

	stats := make([]armStats, len(eligible))
	totalTrials := 0
	baselineIndex := -1
	for i, arm := range eligible {
		stats[i] = s.effectiveStats(arm, now)
		totalTrials += stats[i].trials
		if arm.ID == baselineID {
			baselineIndex = i
		}
	}

	epsilon := s.cfg.EpsilonMin
	if decayed := s.cfg.EpsilonInitial / (1 + float64(totalTrials)/s.cfg.EpsilonTau); decayed > epsilon {
		epsilon = decayed
	}
	if epsilon > 1 {
		epsilon = 1
	}

	evals := make([]ArmEvaluation, len(stats))
	for i, st := range stats {
		evals[i] = ArmEvaluation{
			ID:            st.arm.ID,
			Trials:        st.trials,
			Successes:     st.successes,
			Failures:      st.failures,
			EmpiricalMean: st.mean,
		}
		if s.cfg.Strategy == StrategyThompson {
			evals[i].PosteriorAlpha = st.alpha
			evals[i].PosteriorBeta = st.beta
		}
	}
	decision := Decision{
		Strategy:            s.cfg.Strategy,
		Epsilon:             epsilon,
		BaselineProbability: s.cfg.BaselineProbability,
		WindowTrials:        totalTrials,
		Arms:                evals,
	}
	finish := func(index int, reason string, explored bool) (Decision, error) {
		decision.ArmID = eligible[index].ID
		decision.Reason = reason
		decision.Explored = explored
		decision.Score = evals[index].Score
		return decision, nil
	}

	// 1. Fixed baseline floor. It is a floor on the baseline arm only, not on
	// whichever arm happens to be currently best.
	if baselineIndex >= 0 && s.cfg.BaselineProbability > 0 {
		if draw := rng.Float64(); draw < s.cfg.BaselineProbability {
			if s.cfg.Strategy == StrategyThompson {
				theta, err := sampleBeta(stats[baselineIndex].alpha, stats[baselineIndex].beta, rng)
				if err != nil {
					return Decision{}, err
				}
				evals[baselineIndex].Score = theta
			} else {
				evals[baselineIndex].Score = ucbScore(stats, baselineIndex, totalTrials, s.cfg.UCBExploration)
			}
			return finish(baselineIndex, ReasonBaselineFloor, false)
		}
	}
	// 2. Decaying epsilon exploration. This intentionally selects uniformly
	// among eligible arms, including weaker ones, to keep evaluating them.
	if epsilon > 0 {
		if draw := rng.Float64(); draw < epsilon {
			pick := rng.Intn(len(eligible))
			if s.cfg.Strategy == StrategyThompson {
				theta, err := sampleBeta(stats[pick].alpha, stats[pick].beta, rng)
				if err != nil {
					return Decision{}, err
				}
				evals[pick].Score = theta
			} else {
				evals[pick].Score = ucbScore(stats, pick, totalTrials, s.cfg.UCBExploration)
			}
			return finish(pick, ReasonEpsilon, true)
		}
	}
	// 3. Exploit the posterior draw / UCB index.
	best := -1
	reason := ReasonThompson
	if s.cfg.Strategy == StrategyThompson {
		for i, st := range stats {
			theta, err := sampleBeta(st.alpha, st.beta, rng)
			if err != nil {
				return Decision{}, err
			}
			evals[i].Score = theta
		}
	} else {
		reason = ReasonUCB1
		for i := range stats {
			evals[i].Score = ucbScore(stats, i, totalTrials, s.cfg.UCBExploration)
		}
	}
	for i := range evals {
		evals[i].Score = normalizeScore(evals[i].Score)
	}
	for i := range evals {
		if best == -1 || scoreBetter(evals[i], evals[best], eligible[i].ID == baselineID, best >= 0 && eligible[best].ID == baselineID) {
			best = i
		}
	}
	return finish(best, reason, false)
}

func normalizeScore(v float64) float64 {
	if !finite(v) {
		return 0
	}
	return v
}

func ucbScore(stats []armStats, i, totalTrials int, exploration float64) float64 {
	mean := stats[i].mean
	if stats[i].trials == 0 {
		mean = 0
	}
	bonus := exploration * math.Sqrt(math.Log(float64(totalTrials)+1)/float64(stats[i].trials+1))
	score := mean + bonus
	if !finite(score) {
		return mean
	}
	return score
}

// scoreBetter implements deterministic tie-breaking. A challenger replaces
// the current best only on a strictly higher score, unless the challenger is
// the baseline (which wins exact ties), or neither is the baseline and the
// challenger has the smaller ID. Arms are already sorted by ID, so for a
// non-baseline field the first (smallest-ID) arm remains the winner.
func scoreBetter(challenger, incumbent ArmEvaluation, challengerIsBaseline, incumbentIsBaseline bool) bool {
	if challenger.Score > incumbent.Score {
		return true
	}
	if challenger.Score < incumbent.Score {
		return false
	}
	if challengerIsBaseline {
		return true
	}
	if incumbentIsBaseline {
		return false
	}
	return challenger.ID < incumbent.ID
}

// sampleBeta draws from Beta(alpha,beta) with the Marsaglia-Tsang gamma
// sampler. The implementation is intentionally local (standard library only)
// and consumes randomness only from rng, so tests and audits are repeatable.
func sampleBeta(alpha, beta float64, rng *rand.Rand) (float64, error) {
	if !finite(alpha) || !finite(beta) || alpha <= 0 || beta <= 0 {
		return 0, errors.New("selector: beta parameters must be finite and positive")
	}
	x := sampleGamma(alpha, rng)
	y := sampleGamma(beta, rng)
	sum := x + y
	if sum <= 0 || !finite(sum) {
		v := alpha / (alpha + beta)
		if !finite(v) {
			return 0, errors.New("selector: beta sample is not finite")
		}
		return v, nil
	}
	v := x / sum
	if v < 0 {
		v = 0
	} else if v > 1 {
		v = 1
	}
	return v, nil
}

// SampleBeta is exported for tests and statistical diagnostics.
func SampleBeta(alpha, beta float64, rng *rand.Rand) (float64, error) {
	if rng == nil {
		return 0, errors.New("selector: nil random source")
	}
	return sampleBeta(alpha, beta, rng)
}

func sampleGamma(shape float64, rng *rand.Rand) float64 {
	if shape < 1 {
		u := rng.Float64()
		for u == 0 {
			u = rng.Float64()
		}
		return sampleGamma(shape+1, rng) * math.Pow(u, 1/shape)
	}
	d := shape - 1.0/3.0
	c := 1.0 / math.Sqrt(9*d)
	for {
		x := rng.NormFloat64()
		v := 1 + c*x
		if v <= 0 {
			continue
		}
		v = v * v * v
		u := rng.Float64()
		if u < 1-0.0331*x*x*x*x {
			return d * v
		}
		if u == 0 {
			continue
		}
		if math.Log(u) < 0.5*x*x+d*(1-v+math.Log(v)) {
			return d * v
		}
	}
}
