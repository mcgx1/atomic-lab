// Package evolution implements a small, fail-closed controller prototype for
// configuration/build-level variants. It never builds or submits anything:
// all generated plans are dry-run metadata.
package evolution

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
)

const (
	GenotypeSchema = "atomic.evolution.genotype/v1"

	VariantFull = "full"
	VariantCore = "core"
	// VariantStressOnly compiles only the attack/stress surface
	// (-tags stressonly); it is still a raw Linux amd64 agent build.
	VariantStressOnly = "stressonly"

	TargetLinux = "linux"
	TargetAMD64 = "amd64"
	PackageRaw  = "raw"

	TagAtomicCore = "atomiccore"
	TagStressOnly = "stressonly"
)

var (
	// Planned generations use evo-gNNNN. Genotypes materialized by the real
	// build factory use evo-build-gNNNN so their provenance is visible in the
	// generation id, version and artifact directory.
	generationIDPattern = regexp.MustCompile(`^(evo-g|evo-build-g)([0-9]{4,6})$`)
	agentPrefixPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,30}-$`)
	versionSuffixRegexp = regexp.MustCompile(`^-[a-z0-9][a-z0-9.-]{2,47}$`)
	enrollmentRefRegexp = regexp.MustCompile(`^secret-store://[a-z0-9][a-z0-9.-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)+$`)
	buildTagPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,63}$`)
)

var allowedHeartbeats = map[int]struct{}{
	15: {}, 30: {}, 60: {}, 120: {}, 300: {},
}

var allowedLogLevels = map[string]struct{}{
	"debug": {}, "info": {}, "warn": {}, "error": {},
}

// forbiddenBuildTags are rejected explicitly, in addition to the exact
// full/core tag derivation below. Unknown tags are never accepted.
var forbiddenBuildTags = map[string]struct{}{
	"race": {}, "msan": {}, "asan": {}, "cgo": {}, "debug": {},
	"unsafe": {}, "netgo": {}, "sqlite": {}, "pcap": {}, "test": {},
	"evolve": {}, "nethttpomithttp2": {},
}

// Genotype is the complete, audited description of one generation. It is a
// deliberately closed set of fields: DecodeGenotypeStrict rejects unknown
// keys. No token, password, URL credential, ldflag or source patch is a gene.
type Genotype struct {
	Schema             string   `json:"schema"`
	GenerationID       string   `json:"generation_id"`
	Ordinal            int      `json:"ordinal"`
	ParentGenerationID string   `json:"parent_generation_id"`
	BaseVariant        string   `json:"base_variant"`
	GOOS               string   `json:"goos"`
	GOARCH             string   `json:"goarch"`
	Packaging          string   `json:"packaging"`
	BuildTags          []string `json:"build_tags"`
	HeartbeatSeconds   int      `json:"heartbeat_seconds"`
	LogLevel           string   `json:"log_level"`
	AgentIDPrefix      string   `json:"agent_id_prefix"`
	VersionSuffix      string   `json:"version_suffix"`
	EnrollmentRef      string   `json:"enrollment_ref"`
	MaxAgents          int      `json:"max_agents"`
	// BuildTag is an optional non-functional marker injected into real
	// builds. It is empty for dry-run planned genotypes and omitted from
	// their canonical JSON, preserving the original v1 digest format.
	BuildTag string `json:"build_tag,omitempty"`
}

// Normalize returns a copy with an explicit empty build-tag slice so the
// canonical JSON is always [] rather than null for the full profile.
func (g Genotype) Normalize() Genotype {
	if len(g.BuildTags) == 0 {
		g.BuildTags = make([]string, 0)
	} else {
		g.BuildTags = append([]string(nil), g.BuildTags...)
	}
	return g
}

func generationOrdinal(id string) (int, bool) {
	m := generationIDPattern.FindStringSubmatch(id)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[2])
	if err != nil {
		return 0, false
	}
	return n, true
}

// Validate applies the structural allow-list. Resource ceilings (for example
// MaxAgentsPerGeneration and MaxGenerations) are enforced by the Governor.
func (g Genotype) Validate() error {
	if g.Schema != GenotypeSchema {
		return fmt.Errorf("genotype: schema must be %q", GenotypeSchema)
	}
	ordinal, ok := generationOrdinal(g.GenerationID)
	if !ok {
		return errors.New("genotype: generation_id must look like evo-g0001")
	}
	if g.Ordinal < 0 || g.Ordinal != ordinal {
		return fmt.Errorf("genotype: ordinal %d does not match generation_id %q", g.Ordinal, g.GenerationID)
	}
	if g.Ordinal == 0 {
		if g.ParentGenerationID != "" {
			return errors.New("genotype: baseline (ordinal 0) must not have a parent")
		}
	} else {
		parentOrdinal, ok := generationOrdinal(g.ParentGenerationID)
		if !ok || parentOrdinal >= g.Ordinal || g.ParentGenerationID == g.GenerationID {
			return errors.New("genotype: parent_generation_id must be an earlier evo-gNNNN generation")
		}
	}
	switch g.BaseVariant {
	case VariantFull:
		if len(g.BuildTags) != 0 {
			return errors.New("genotype: full profile must not carry build tags")
		}
	case VariantCore:
		if len(g.BuildTags) != 1 || g.BuildTags[0] != TagAtomicCore {
			return errors.New(`genotype: core profile requires exactly the derived tag "atomiccore"`)
		}
	case VariantStressOnly:
		if len(g.BuildTags) != 1 || g.BuildTags[0] != TagStressOnly {
			return errors.New(`genotype: stressonly profile requires exactly the derived tag "stressonly"`)
		}
	default:
		return fmt.Errorf("genotype: base_variant %q is not in {full,core,stressonly}", g.BaseVariant)
	}
	for _, tag := range g.BuildTags {
		if _, bad := forbiddenBuildTags[tag]; bad || (tag != TagAtomicCore && tag != TagStressOnly) {
			return fmt.Errorf("genotype: build tag %q is forbidden", tag)
		}
	}
	if g.GOOS != TargetLinux || g.GOARCH != TargetAMD64 {
		return fmt.Errorf("genotype: target %s/%s is not allowed; only linux/amd64 is approved", g.GOOS, g.GOARCH)
	}
	if g.Packaging != PackageRaw {
		return fmt.Errorf("genotype: packaging %q is not allowed; only raw is approved", g.Packaging)
	}
	if _, ok := allowedHeartbeats[g.HeartbeatSeconds]; !ok {
		return fmt.Errorf("genotype: heartbeat_seconds %d is not in the approved set", g.HeartbeatSeconds)
	}
	if _, ok := allowedLogLevels[g.LogLevel]; !ok {
		return fmt.Errorf("genotype: log_level %q is not in {debug,info,warn,error}", g.LogLevel)
	}
	if len(g.AgentIDPrefix) == 0 || len(g.AgentIDPrefix) > 32 || !agentPrefixPattern.MatchString(g.AgentIDPrefix) {
		return errors.New("genotype: agent_id_prefix is not a safe lowercase attribution prefix")
	}
	if !bytes.Contains([]byte(g.AgentIDPrefix), []byte(g.GenerationID)) {
		return errors.New("genotype: agent_id_prefix must contain generation_id for attribution")
	}
	if !versionSuffixRegexp.MatchString(g.VersionSuffix) || !bytes.Contains([]byte(g.VersionSuffix), []byte(g.GenerationID)) {
		return errors.New("genotype: version_suffix must be a safe suffix containing generation_id")
	}
	if len(g.EnrollmentRef) > 160 || !enrollmentRefRegexp.MatchString(g.EnrollmentRef) {
		return errors.New("genotype: enrollment_ref must be an opaque secret-store:// URI, never a token or password")
	}
	lowerRef := stringsLowerASCII(g.EnrollmentRef)
	for _, banned := range []string{"token=", "token:", "password", "passwd", "bearer", "apikey", "api_key"} {
		if bytes.Contains([]byte(lowerRef), []byte(banned)) {
			return errors.New("genotype: enrollment_ref looks like credential material; only a secret-store reference is allowed")
		}
	}
	if g.MaxAgents < 1 {
		return errors.New("genotype: max_agents must be positive")
	}
	if g.BuildTag != "" && !buildTagPattern.MatchString(g.BuildTag) {
		return errors.New("genotype: build_tag must be a safe lowercase non-functional marker")
	}
	return nil
}

// EffectiveBuildTag returns the value injected as main.buildTag. Planned
// genotypes without a random marker fall back to their unique generation id.
func (g Genotype) EffectiveBuildTag() string {
	if g.BuildTag != "" {
		return g.BuildTag
	}
	return g.GenerationID
}

func stringsLowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// DecodeGenotypeStrict rejects unknown fields and trailing JSON. It is used
// for externally supplied genotypes as well as state-file parsing.
func DecodeGenotypeStrict(data []byte) (Genotype, error) {
	var g Genotype
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		return Genotype{}, fmt.Errorf("genotype: decode: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return Genotype{}, errors.New("genotype: trailing JSON value")
		}
		return Genotype{}, fmt.Errorf("genotype: trailing data: %w", err)
	}
	g = g.Normalize()
	if err := g.Validate(); err != nil {
		return Genotype{}, err
	}
	return g, nil
}

// CanonicalJSON returns deterministic JSON for hashing. encoding/json emits
// struct fields in declaration order and escapes strings deterministically.
func (g Genotype) CanonicalJSON() ([]byte, error) {
	n := g.Normalize()
	if err := n.Validate(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(n)
	if err != nil {
		return nil, fmt.Errorf("genotype: canonical json: %w", err)
	}
	return b, nil
}

func (g Genotype) SHA256Hex() (string, error) {
	b, err := g.CanonicalJSON()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// BaselineGenotype describes the control arm. The running lab already has
// baseline agents; this metadata record does not build or launch them.
func BaselineGenotype() Genotype {
	return Genotype{
		Schema:             GenotypeSchema,
		GenerationID:       "evo-g0000",
		Ordinal:            0,
		ParentGenerationID: "",
		BaseVariant:        VariantFull,
		GOOS:               TargetLinux,
		GOARCH:             TargetAMD64,
		Packaging:          PackageRaw,
		BuildTags:          make([]string, 0),
		HeartbeatSeconds:   30,
		LogLevel:           "info",
		AgentIDPrefix:      "evo-g0000-full-",
		VersionSuffix:      "-evo-g0000-full",
		EnrollmentRef:      "secret-store://atomic-lab/enrollment/evo-g0000",
		MaxAgents:          1,
	}
}

type mutationTemplate struct {
	variant   string
	heartbeat int
	logLevel  string
	change    string
}

// candidateMutations are single-gene changes relative to the baseline.
// Identity fields are derived per generation and are not free-form genes.
var candidateMutations = []mutationTemplate{
	{variant: VariantCore, heartbeat: 30, logLevel: "info", change: "base_variant full -> core (build_tags: [] -> [atomiccore])"},
	{variant: VariantFull, heartbeat: 60, logLevel: "info", change: "heartbeat_seconds 30 -> 60"},
	{variant: VariantFull, heartbeat: 30, logLevel: "warn", change: "log_level info -> warn"},
	{variant: VariantStressOnly, heartbeat: 30, logLevel: "info", change: "base_variant full -> stressonly (build_tags: [] -> [stressonly])"},
}

// CandidateGenotype deterministically produces the experimental genotype for
// an ordinal. Every approved gene is derived here; callers cannot supply raw
// tags, flags, source changes or credentials.
func CandidateGenotype(ordinal, maxAgents int) (Genotype, string, error) {
	if ordinal < 1 {
		return Genotype{}, "", errors.New("genotype: candidate ordinal must be >= 1")
	}
	if maxAgents < 1 {
		return Genotype{}, "", errors.New("genotype: maxAgents must be positive")
	}
	t := candidateMutations[(ordinal-1)%len(candidateMutations)]
	id := fmt.Sprintf("evo-g%04d", ordinal)
	tags := make([]string, 0, 1)
	switch t.variant {
	case VariantCore:
		tags = append(tags, TagAtomicCore)
	case VariantStressOnly:
		tags = append(tags, TagStressOnly)
	}
	g := Genotype{
		Schema:             GenotypeSchema,
		GenerationID:       id,
		Ordinal:            ordinal,
		ParentGenerationID: "evo-g0000",
		BaseVariant:        t.variant,
		GOOS:               TargetLinux,
		GOARCH:             TargetAMD64,
		Packaging:          PackageRaw,
		BuildTags:          tags,
		HeartbeatSeconds:   t.heartbeat,
		LogLevel:           t.logLevel,
		AgentIDPrefix:      id + "-" + t.variant + "-",
		VersionSuffix:      "-" + id + "-" + t.variant,
		EnrollmentRef:      "secret-store://atomic-lab/enrollment/" + id,
		MaxAgents:          maxAgents,
	}
	if err := g.Validate(); err != nil {
		return Genotype{}, "", err
	}
	return g, t.change, nil
}

// BuildGenotype materializes a new generation for the real local build
// factory. Unlike CandidateGenotype (dry-run planning identities evo-gNNNN),
// build generations are named evo-build-gNNNN and carry an audited,
// non-functional build tag. variant is an explicit operator choice among the
// three approved build profiles; all other genes stay at the audited defaults.
func BuildGenotype(ordinal int, variant string, maxAgents int, nonce string) (Genotype, string, error) {
	if ordinal < 1 {
		return Genotype{}, "", errors.New("genotype: build ordinal must be >= 1")
	}
	if maxAgents < 1 {
		return Genotype{}, "", errors.New("genotype: maxAgents must be positive")
	}
	if nonce != "" && !buildTagPattern.MatchString(nonce) {
		return Genotype{}, "", errors.New("genotype: nonce is not a safe build marker")
	}
	id := fmt.Sprintf("evo-build-g%04d", ordinal)
	tags := make([]string, 0, 1)
	switch variant {
	case VariantFull:
	case VariantCore:
		tags = append(tags, TagAtomicCore)
	case VariantStressOnly:
		tags = append(tags, TagStressOnly)
	default:
		return Genotype{}, "", fmt.Errorf("genotype: build variant %q is not in {full,core,stressonly}", variant)
	}
	buildTag := nonce
	if buildTag == "" {
		buildTag = id
	}
	g := Genotype{
		Schema:             GenotypeSchema,
		GenerationID:       id,
		Ordinal:            ordinal,
		ParentGenerationID: "evo-g0000",
		BaseVariant:        variant,
		GOOS:               TargetLinux,
		GOARCH:             TargetAMD64,
		Packaging:          PackageRaw,
		BuildTags:          tags,
		HeartbeatSeconds:   30,
		LogLevel:           "info",
		AgentIDPrefix:      id + "-" + variant + "-",
		VersionSuffix:      "-" + id + "-" + variant,
		EnrollmentRef:      "secret-store://atomic-lab/enrollment/" + id,
		MaxAgents:          maxAgents,
		BuildTag:           buildTag,
	}
	if err := g.Validate(); err != nil {
		return Genotype{}, "", err
	}
	return g, "build variant=" + variant + " (single-gene profile selection; unique non-functional build marker)", nil
}
