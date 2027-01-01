package evolution

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestBaselineAndCandidateGenotypes(t *testing.T) {
	base := BaselineGenotype()
	if err := base.Validate(); err != nil {
		t.Fatalf("baseline invalid: %v", err)
	}
	if base.BaseVariant != VariantFull || len(base.BuildTags) != 0 || base.Packaging != PackageRaw {
		t.Fatalf("unexpected baseline profile: %+v", base)
	}
	if base.GOOS != "linux" || base.GOARCH != "amd64" || base.MaxAgents != 1 {
		t.Fatalf("unexpected baseline target/budget: %+v", base)
	}
	for ordinal := 1; ordinal <= 9; ordinal++ {
		gt, mutation, err := CandidateGenotype(ordinal, 2)
		if err != nil {
			t.Fatalf("ordinal %d: %v", ordinal, err)
		}
		if gt.Ordinal != ordinal || gt.ParentGenerationID != "evo-g0000" || gt.MaxAgents != 2 {
			t.Fatalf("ordinal %d has wrong lineage/budget: %+v", ordinal, gt)
		}
		if !strings.Contains(gt.AgentIDPrefix, gt.GenerationID) || !strings.Contains(gt.VersionSuffix, gt.GenerationID) {
			t.Fatalf("ordinal %d lacks attribution identity: %+v", ordinal, gt)
		}
		if mutation == "" {
			t.Fatalf("ordinal %d has no mutation audit note", ordinal)
		}
		switch gt.BaseVariant {
		case VariantFull:
			if len(gt.BuildTags) != 0 {
				t.Fatalf("full candidate has tags: %v", gt.BuildTags)
			}
		case VariantCore:
			if !reflect.DeepEqual(gt.BuildTags, []string{TagAtomicCore}) {
				t.Fatalf("core candidate tags = %v", gt.BuildTags)
			}
		case VariantStressOnly:
			if !reflect.DeepEqual(gt.BuildTags, []string{TagStressOnly}) {
				t.Fatalf("stressonly candidate tags = %v", gt.BuildTags)
			}
		default:
			t.Fatalf("unexpected variant %q", gt.BaseVariant)
		}
	}
	first, _, _ := CandidateGenotype(1, 2)
	second, _, _ := CandidateGenotype(2, 2)
	third, _, _ := CandidateGenotype(3, 2)
	fourth, _, _ := CandidateGenotype(4, 2)
	if first.BaseVariant != "core" || first.BuildTags[0] != "atomiccore" {
		t.Fatalf("ordinal 1 should be the profile mutation: %+v", first)
	}
	if second.BaseVariant != "full" || second.HeartbeatSeconds != 60 || second.LogLevel != "info" {
		t.Fatalf("ordinal 2 should vary only heartbeat: %+v", second)
	}
	if third.BaseVariant != "full" || third.HeartbeatSeconds != 30 || third.LogLevel != "warn" {
		t.Fatalf("ordinal 3 should vary only log level: %+v", third)
	}
	if fourth.BaseVariant != VariantStressOnly || fourth.BuildTags[0] != TagStressOnly || fourth.BuildTag != "" {
		t.Fatalf("ordinal 4 should be the planned stressonly profile: %+v", fourth)
	}
	if _, _, err := CandidateGenotype(0, 2); err == nil {
		t.Fatal("ordinal 0 must not be generated as a candidate")
	}
	if _, _, err := CandidateGenotype(1, 0); err == nil {
		t.Fatal("non-positive agent budget must fail")
	}
}

func TestGenotypeRejectsOutOfPolicyValues(t *testing.T) {
	core, _, err := CandidateGenotype(1, 2)
	if err != nil {
		t.Fatal(err)
	}
	stress, _, _ := CandidateGenotype(4, 2)
	base := BaselineGenotype()
	for name, tc := range map[string]struct {
		from   Genotype
		mutate func(*Genotype)
	}{
		"wrong schema":            {base, func(g *Genotype) { g.Schema = "other/v1" }},
		"bad generation id":       {base, func(g *Genotype) { g.GenerationID = "../evo-g0000" }},
		"ordinal mismatch":        {base, func(g *Genotype) { g.Ordinal = 1 }},
		"baseline has parent":     {base, func(g *Genotype) { g.ParentGenerationID = "evo-g0001" }},
		"nonbaseline no parent":   {core, func(g *Genotype) { g.ParentGenerationID = "" }},
		"parent not earlier":      {core, func(g *Genotype) { g.ParentGenerationID = "evo-g0009" }},
		"parent self":             {core, func(g *Genotype) { g.ParentGenerationID = g.GenerationID }},
		"unknown variant":         {base, func(g *Genotype) { g.BaseVariant = "minimal" }},
		"full with core tag":      {base, func(g *Genotype) { g.BuildTags = []string{"atomiccore"} }},
		"core without tag":        {core, func(g *Genotype) { g.BuildTags = []string{} }},
		"core wrong derived tag":  {core, func(g *Genotype) { g.BuildTags = []string{"other"} }},
		"core extra race tag":     {core, func(g *Genotype) { g.BuildTags = []string{"atomiccore", "race"} }},
		"core extra unknown tag":  {core, func(g *Genotype) { g.BuildTags = []string{"atomiccore", "anything"} }},
		"tag injection":           {core, func(g *Genotype) { g.BuildTags = []string{"atomiccore -ldflags=-w"} }},
		"windows os":              {base, func(g *Genotype) { g.GOOS = "windows" }},
		"arm64 arch":              {base, func(g *Genotype) { g.GOARCH = "arm64" }},
		"packed packaging":        {base, func(g *Genotype) { g.Packaging = "alpk2" }},
		"heartbeat too small":     {base, func(g *Genotype) { g.HeartbeatSeconds = 1 }},
		"heartbeat not allowlist": {base, func(g *Genotype) { g.HeartbeatSeconds = 45 }},
		"unknown log level":       {base, func(g *Genotype) { g.LogLevel = "trace" }},
		"prefix uppercase":        {base, func(g *Genotype) { g.AgentIDPrefix = "EVO-G0000-full-" }},
		"prefix no generation":    {base, func(g *Genotype) { g.AgentIDPrefix = "agent-" }},
		"prefix injection":        {base, func(g *Genotype) { g.AgentIDPrefix = "evo-g0000;rm-" }},
		"suffix no generation":    {base, func(g *Genotype) { g.VersionSuffix = "-other-version" }},
		"suffix with newline":     {base, func(g *Genotype) { g.VersionSuffix = "-evo-g0000-full\n" }},
		"http enrollment secret":  {base, func(g *Genotype) { g.EnrollmentRef = "https://user:pass@example.test/x" }},
		"plain enrollment token":  {base, func(g *Genotype) { g.EnrollmentRef = "enr_plain_token_value" }},
		"password named ref":      {base, func(g *Genotype) { g.EnrollmentRef = "secret-store://atomic-lab/enrollment/password" }},
		"bearer named ref":        {base, func(g *Genotype) { g.EnrollmentRef = "secret-store://atomic-lab/enrollment/bearer" }},
		"zero max agents":         {base, func(g *Genotype) { g.MaxAgents = 0 }},
		"stressonly without tag":  {stress, func(g *Genotype) { g.BuildTags = []string{} }},
		"stressonly wrong tag":    {stress, func(g *Genotype) { g.BuildTags = []string{"atomiccore"} }},
		"full stressonly tag":     {base, func(g *Genotype) { g.BuildTags = []string{"stressonly"} }},
		"core stressonly tag":     {core, func(g *Genotype) { g.BuildTags = []string{"stressonly"} }},
		"uppercase build tag":     {base, func(g *Genotype) { g.BuildTag = "Evo-Build" }},
		"spaced build tag":        {base, func(g *Genotype) { g.BuildTag = "evo build -X" }},
		"overlong build tag":      {base, func(g *Genotype) { g.BuildTag = strings.Repeat("a", 65) }},
	} {
		t.Run(name, func(t *testing.T) {
			g := tc.from
			g.BuildTags = append([]string(nil), g.BuildTags...)
			tc.mutate(&g)
			if err := g.Validate(); err == nil {
				t.Fatalf("expected rejection for %+v", g)
			}
		})
	}
}

func TestDecodeGenotypeStrict(t *testing.T) {
	core, _, _ := CandidateGenotype(1, 2)
	data, err := json.Marshal(core)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeGenotypeStrict(data)
	if err != nil {
		t.Fatalf("valid roundtrip: %v", err)
	}
	if !reflect.DeepEqual(got, core.Normalize()) {
		t.Fatalf("roundtrip mismatch:\n got %+v\nwant %+v", got, core)
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		t.Fatal(err)
	}
	obj["token"] = "must-never-be-accepted"
	withUnknown, _ := json.Marshal(obj)
	if _, err := DecodeGenotypeStrict(withUnknown); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unknown token field must be rejected, got %v", err)
	}
	obj = map[string]any{}
	_ = json.Unmarshal(data, &obj)
	obj["build_tags"] = []string{"atomiccore", "race"}
	badTags, _ := json.Marshal(obj)
	if _, err := DecodeGenotypeStrict(badTags); err == nil {
		t.Fatal("dangerous tag accepted through JSON decoder")
	}
	if _, err := DecodeGenotypeStrict(append(append([]byte{}, data...), []byte(` {}`)...)); err == nil {
		t.Fatal("trailing JSON accepted")
	}
	// A full-profile genotype may omit build_tags; decode normalizes it to [].
	full := `{"schema":"` + GenotypeSchema + `","generation_id":"evo-g0000","ordinal":0,"parent_generation_id":"","base_variant":"full","goos":"linux","goarch":"amd64","packaging":"raw","heartbeat_seconds":30,"log_level":"info","agent_id_prefix":"evo-g0000-full-","version_suffix":"-evo-g0000-full","enrollment_ref":"secret-store://atomic-lab/enrollment/evo-g0000","max_agents":1}`
	decoded, err := DecodeGenotypeStrict([]byte(full))
	if err != nil {
		t.Fatalf("omitted full tags should normalize: %v", err)
	}
	if decoded.BuildTags == nil || len(decoded.BuildTags) != 0 {
		t.Fatalf("normalized tags should be an empty non-nil slice: %#v", decoded.BuildTags)
	}
}

func TestGenotypeCanonicalHash(t *testing.T) {
	core, _, _ := CandidateGenotype(1, 2)
	a, err := core.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := core.CanonicalJSON()
	if !reflect.DeepEqual(a, b) {
		t.Fatal("canonical JSON is not deterministic")
	}
	if strings.Contains(string(a), "null") {
		t.Fatalf("canonical JSON contains null: %s", a)
	}
	h1, err := core.SHA256Hex()
	if err != nil {
		t.Fatal(err)
	}
	h2, _ := core.SHA256Hex()
	if len(h1) != 64 || h1 != h2 {
		t.Fatalf("bad genotype digest %q / %q", h1, h2)
	}
	mutated := core
	mutated.HeartbeatSeconds = 60
	h3, _ := mutated.SHA256Hex()
	if h3 == h1 {
		t.Fatal("changing a genotype gene must change its digest")
	}
}
