package evolution

import (
	"math"
	"math/rand"
	"reflect"
	"testing"
	"time"
)

func pureThompsonConfig() SelectorConfig {
	cfg := DefaultSelectorConfig()
	cfg.BaselineProbability = 0
	cfg.EpsilonInitial = 0
	cfg.EpsilonMin = 0
	return cfg
}

func samplesAt(at time.Time, successes, failures int) []Sample {
	out := make([]Sample, 0, successes+failures)
	for i := 0; i < successes; i++ {
		out = append(out, Sample{At: at, Success: true})
	}
	for i := 0; i < failures; i++ {
		out = append(out, Sample{At: at, Success: false})
	}
	return out
}

func TestSelectorConfigValidation(t *testing.T) {
	valid := DefaultSelectorConfig()
	if err := valid.Validate(); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
	ucb := valid
	ucb.Strategy = StrategyUCB1
	if err := ucb.Validate(); err != nil {
		t.Fatalf("ucb config invalid: %v", err)
	}
	for name, mutate := range map[string]func(*SelectorConfig){
		"strategy":                  func(c *SelectorConfig) { c.Strategy = "greedy" },
		"prior alpha":               func(c *SelectorConfig) { c.PriorAlpha = 0 },
		"prior beta nan":            func(c *SelectorConfig) { c.PriorBeta = math.NaN() },
		"epsilon high":              func(c *SelectorConfig) { c.EpsilonInitial = 1.1 },
		"epsilon negative":          func(c *SelectorConfig) { c.EpsilonInitial = -0.1 },
		"epsilon min above initial": func(c *SelectorConfig) { c.EpsilonInitial = 0.01; c.EpsilonMin = 0.1 },
		"tau zero":                  func(c *SelectorConfig) { c.EpsilonTau = 0 },
		"baseline high":             func(c *SelectorConfig) { c.BaselineProbability = 2 },
		"ucb negative":              func(c *SelectorConfig) { c.UCBExploration = -1 },
		"window zero":               func(c *SelectorConfig) { c.WindowSize = 0 },
		"ttl negative":              func(c *SelectorConfig) { c.WindowTTLSeconds = -1 },
	} {
		t.Run(name, func(t *testing.T) {
			c := valid
			mutate(&c)
			if err := c.Validate(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestThompsonDeterministicAndExploitsObservedSuccess(t *testing.T) {
	cfg := pureThompsonConfig()
	sel, err := NewSelector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	arms := []Arm{
		{ID: "evo-g0000", Enabled: true},
		{ID: "evo-g0001", Enabled: true, Samples: samplesAt(now, 20, 1)},
	}
	d1, err := sel.Choose(arms, "evo-g0000", now, rand.New(rand.NewSource(20270101)))
	if err != nil {
		t.Fatal(err)
	}
	d2, err := sel.Choose(arms, "evo-g0000", now, rand.New(rand.NewSource(20270101)))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(d1, d2) {
		t.Fatal("same seed must replay the same decision")
	}
	if d1.ArmID != "evo-g0001" || d1.Reason != ReasonThompson || d1.Explored {
		t.Fatalf("unexpected strong-arm decision: %+v", d1)
	}
	if len(d1.Arms) != 2 {
		t.Fatalf("want 2 evaluated arms, got %d", len(d1.Arms))
	}
	strong := d1.Arms[1]
	if strong.ID != "evo-g0001" || strong.Trials != 21 || strong.Successes != 20 || strong.Failures != 1 {
		t.Fatalf("unexpected window counts: %+v", strong)
	}
	if strong.PosteriorAlpha != 21 || strong.PosteriorBeta != 2 {
		t.Fatalf("want Beta(21,2), got Beta(%v,%v)", strong.PosteriorAlpha, strong.PosteriorBeta)
	}
	if !(strong.Score >= 0 && strong.Score <= 1) || d1.Score != strong.Score {
		t.Fatalf("invalid sampled score: %+v", d1)
	}
	// The weak baseline should not win systematically under this strong signal.
	wins := 0
	for seed := int64(1); seed <= 200; seed++ {
		d, err := sel.Choose(arms, "evo-g0000", now, rand.New(rand.NewSource(seed)))
		if err != nil {
			t.Fatal(err)
		}
		if d.ArmID == "evo-g0001" {
			wins++
		}
	}
	if wins < 160 {
		t.Fatalf("strong arm won only %d/200 independent seeded draws", wins)
	}
}

func TestBaselineFloorWinsEvenWhenWeaker(t *testing.T) {
	cfg := DefaultSelectorConfig()
	cfg.BaselineProbability = 1
	sel, err := NewSelector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	arms := []Arm{
		{ID: "evo-g0000", Enabled: true, Samples: samplesAt(now, 0, 30)},
		{ID: "evo-g0001", Enabled: true, Samples: samplesAt(now, 30, 0)},
	}
	d, err := sel.Choose(arms, "evo-g0000", now, rand.New(rand.NewSource(9)))
	if err != nil {
		t.Fatal(err)
	}
	if d.ArmID != "evo-g0000" || d.Reason != ReasonBaselineFloor || d.Explored {
		t.Fatalf("baseline floor not honored: %+v", d)
	}
	if d.Arms[0].Score <= 0 || d.Arms[0].Score >= 1 {
		t.Fatalf("baseline floor should report a sampled Beta score, got %v", d.Arms[0].Score)
	}
}

func TestEpsilonForcedExploration(t *testing.T) {
	cfg := pureThompsonConfig()
	cfg.EpsilonInitial = 1
	cfg.EpsilonMin = 1
	sel, err := NewSelector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	arms := []Arm{
		{ID: "evo-g0000", Enabled: true},
		{ID: "a-very-good-arm", Enabled: true, Samples: samplesAt(now, 100, 0)},
		{ID: "z-weak-arm", Enabled: true, Samples: samplesAt(now, 0, 100)},
	}
	for seed := int64(1); seed <= 20; seed++ {
		d, err := sel.Choose(arms, "evo-g0000", now, rand.New(rand.NewSource(seed)))
		if err != nil {
			t.Fatal(err)
		}
		if d.Reason != ReasonEpsilon || !d.Explored {
			t.Fatalf("seed %d: expected epsilon exploration, got %+v", seed, d)
		}
	}
}

func TestSlidingWindowByCountAndAge(t *testing.T) {
	cfg := pureThompsonConfig()
	cfg.PriorAlpha = 2
	cfg.PriorBeta = 3
	cfg.WindowSize = 3
	cfg.WindowTTLSeconds = 24 * 60 * 60
	sel, err := NewSelector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	var samples []Sample
	samples = append(samples, Sample{At: now.Add(-48 * time.Hour), Success: false}) // outside TTL
	samples = append(samples, Sample{At: now.Add(time.Minute), Success: false})     // future, ignored
	samples = append(samples,
		Sample{At: now.Add(-2 * time.Hour), Success: false},
		Sample{At: now.Add(-90 * time.Minute), Success: false},
		Sample{At: now.Add(-60 * time.Minute), Success: true},
		Sample{At: now.Add(-30 * time.Minute), Success: true},
		Sample{At: now.Add(-time.Minute), Success: true},
	)
	arms := []Arm{{ID: "evo-g0001", Enabled: true, Samples: samples}}
	d, err := sel.Choose(arms, "evo-g0000", now, rand.New(rand.NewSource(3)))
	if err != nil {
		t.Fatal(err)
	}
	got := d.Arms[0]
	if got.Trials != 3 || got.Successes != 3 || got.Failures != 0 {
		t.Fatalf("window should hold only 3 recent successes: %+v", got)
	}
	if got.PosteriorAlpha != 5 || got.PosteriorBeta != 3 {
		t.Fatalf("want Beta(2+3,3+0), got Beta(%v,%v)", got.PosteriorAlpha, got.PosteriorBeta)
	}
	if got.EmpiricalMean != 1 {
		t.Fatalf("want empirical mean 1, got %v", got.EmpiricalMean)
	}
}

func TestUCB1DeterministicSelection(t *testing.T) {
	cfg := pureThompsonConfig()
	cfg.Strategy = StrategyUCB1
	cfg.UCBExploration = 1
	sel, err := NewSelector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	arms := []Arm{
		{ID: "evo-g0000", Enabled: true},
		{ID: "evo-g0001", Enabled: true, Samples: samplesAt(now, 2, 1)},
	}
	d1, err := sel.Choose(arms, "evo-g0000", now, rand.New(rand.NewSource(1)))
	if err != nil {
		t.Fatal(err)
	}
	d2, err := sel.Choose(arms, "evo-g0000", now, rand.New(rand.NewSource(999)))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(d1, d2) {
		t.Fatal("UCB1 exploitation must not depend on RNG")
	}
	want := 2.0/3.0 + math.Sqrt(math.Log(4)/4)
	if d1.ArmID != "evo-g0001" || d1.Reason != ReasonUCB1 || math.Abs(d1.Score-want) > 1e-12 {
		t.Fatalf("unexpected UCB choice: %+v, want score %v", d1, want)
	}
	if d1.Arms[0].Score != math.Sqrt(math.Log(4)) {
		t.Fatalf("unexpected baseline UCB score: %v", d1.Arms[0].Score)
	}
	// With no data every index is zero; the baseline wins the tie.
	tieArms := []Arm{{ID: "evo-g0000", Enabled: true}, {ID: "evo-g0001", Enabled: true}}
	tie, err := sel.Choose(tieArms, "evo-g0000", now, rand.New(rand.NewSource(1)))
	if err != nil {
		t.Fatal(err)
	}
	if tie.ArmID != "evo-g0000" || tie.Reason != ReasonUCB1 || tie.Score != 0 {
		t.Fatalf("UCB no-data tie should prefer baseline: %+v", tie)
	}
}

func TestEpsilonDecaysWithWindowTrials(t *testing.T) {
	cfg := pureThompsonConfig()
	cfg.EpsilonInitial = 0.10
	cfg.EpsilonMin = 0.02
	cfg.EpsilonTau = 20
	sel, err := NewSelector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	arms := []Arm{{ID: "evo-g0001", Enabled: true, Samples: samplesAt(now, 30, 20)}}
	d, err := sel.Choose(arms, "evo-g0000", now, rand.New(rand.NewSource(1)))
	if err != nil {
		t.Fatal(err)
	}
	want := 0.10 / (1 + 50.0/20.0)
	if math.Abs(d.Epsilon-want) > 1e-12 || d.WindowTrials != 50 {
		t.Fatalf("epsilon=%v window=%d, want %v and 50", d.Epsilon, d.WindowTrials, want)
	}
}

func TestSelectorEligibilityAndErrors(t *testing.T) {
	sel, err := NewSelector(pureThompsonConfig())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := sel.Choose(nil, "g0", now, rand.New(rand.NewSource(1))); err == nil {
		t.Fatal("expected error with no arms")
	}
	disabled := []Arm{{ID: "g0", Enabled: false}, {ID: "g1", Enabled: true}}
	d, err := sel.Choose(disabled, "g0", now, rand.New(rand.NewSource(1)))
	if err != nil {
		t.Fatal(err)
	}
	if d.ArmID != "g1" || len(d.Arms) != 1 {
		t.Fatalf("disabled arm must be excluded: %+v", d)
	}
	if _, err := sel.Choose(disabled, "g0", now, nil); err == nil {
		t.Fatal("expected nil RNG error")
	}
	dups := []Arm{{ID: "g0", Enabled: true}, {ID: "g0", Enabled: false}}
	if _, err := sel.Choose(dups, "g0", now, rand.New(rand.NewSource(1))); err == nil {
		t.Fatal("expected duplicate arm error")
	}
	negative := []Arm{{ID: "g0", Enabled: false, PriorAlpha: -1}}
	if _, err := sel.Choose(negative, "g0", now, rand.New(rand.NewSource(1))); err == nil {
		t.Fatal("expected invalid prior error")
	}
}

func TestSampleBetaStatisticallySane(t *testing.T) {
	rng := rand.New(rand.NewSource(77))
	const n = 20000
	var sum float64
	for i := 0; i < n; i++ {
		v, err := SampleBeta(2, 5, rng)
		if err != nil {
			t.Fatal(err)
		}
		if math.IsNaN(v) || v < 0 || v > 1 {
			t.Fatalf("beta sample out of range: %v", v)
		}
		sum += v
	}
	mean := sum / n
	if math.Abs(mean-2.0/7.0) > 0.01 {
		t.Fatalf("Beta(2,5) mean %v is not close to %v", mean, 2.0/7.0)
	}
	// Shape < 1 exercises the gamma boost branch and must stay in [0,1].
	for i := 0; i < 1000; i++ {
		v, err := SampleBeta(0.4, 0.7, rng)
		if err != nil {
			t.Fatal(err)
		}
		if math.IsNaN(v) || v < 0 || v > 1 {
			t.Fatalf("small-shape beta sample out of range: %v", v)
		}
	}
	if _, err := SampleBeta(0, 1, rng); err == nil {
		t.Fatal("alpha=0 must be rejected")
	}
	if _, err := SampleBeta(1, math.NaN(), rng); err == nil {
		t.Fatal("NaN beta must be rejected")
	}
}
