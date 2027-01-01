package evolution

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestBuildConfigAndBuildGenotypeExtensions(t *testing.T) {
	cfg := DefaultBuildConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default build config invalid: %v", err)
	}
	if cfg.GoBinary == "" || cfg.TargetPackage != "./cmd/agent" || cfg.BaseVersion != "0.1.0" || cfg.TimeoutSeconds != 180 {
		t.Fatalf("unexpected default build config: %+v", cfg)
	}
	if dc := DefaultConfig(); dc.Build.TargetPackage != "./cmd/agent" {
		t.Fatal("DefaultConfig did not include build defaults")
	}
	for name, mutate := range map[string]func(*BuildConfig){
		"empty go":          func(c *BuildConfig) { c.GoBinary = "" },
		"empty source":      func(c *BuildConfig) { c.SourceRoot = "" },
		"empty credentials": func(c *BuildConfig) { c.CredentialsFile = "" },
		"http c2":           func(c *BuildConfig) { c.C2Address = "10.0.2.2:1995;rm" },
		"c2 whitespace":     func(c *BuildConfig) { c.C2Address = "10.0.2.2 1995" },
		"bad base version":  func(c *BuildConfig) { c.BaseVersion = "0.1.0 -X evil" },
		"absolute package":  func(c *BuildConfig) { c.TargetPackage = "Y:\\evil" },
		"parent package":    func(c *BuildConfig) { c.TargetPackage = "./cmd/../evil" },
		"flag package":      func(c *BuildConfig) { c.TargetPackage = "-exec=evil" },
		"short timeout":     func(c *BuildConfig) { c.TimeoutSeconds = 9 },
		"long timeout":      func(c *BuildConfig) { c.TimeoutSeconds = 601 },
		"newline goroot":    func(c *BuildConfig) { c.GOROOT = "bad\ngoroot" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := cfg
			mutate(&bad)
			if err := bad.Validate(); err == nil {
				t.Fatal("invalid build config accepted")
			}
		})
	}
	for _, variant := range []string{VariantFull, VariantCore, VariantStressOnly} {
		gt, _, err := BuildGenotype(2, variant, 2, "evo-build-g0002-abc123")
		if err != nil {
			t.Fatalf("BuildGenotype(%s): %v", variant, err)
		}
		if gt.GenerationID != "evo-build-g0002" || gt.Ordinal != 2 || gt.ParentGenerationID != "evo-g0000" {
			t.Fatalf("unexpected build identity: %+v", gt)
		}
		if gt.BaseVariant != variant || gt.GOOS != "linux" || gt.GOARCH != "amd64" || gt.Packaging != "raw" {
			t.Fatalf("unexpected build genotype: %+v", gt)
		}
		if gt.BuildTag != "evo-build-g0002-abc123" || gt.EffectiveBuildTag() != gt.BuildTag {
			t.Fatalf("build tag not preserved: %+v", gt)
		}
		if !strings.Contains(gt.AgentIDPrefix, gt.GenerationID) || !strings.Contains(gt.VersionSuffix, gt.GenerationID) {
			t.Fatalf("build identity lacks generation attribution: %+v", gt)
		}
		switch variant {
		case VariantFull:
			if len(gt.BuildTags) != 0 {
				t.Fatalf("full build tags=%v", gt.BuildTags)
			}
		case VariantCore:
			if len(gt.BuildTags) != 1 || gt.BuildTags[0] != TagAtomicCore {
				t.Fatalf("core build tags=%v", gt.BuildTags)
			}
		case VariantStressOnly:
			if len(gt.BuildTags) != 1 || gt.BuildTags[0] != TagStressOnly {
				t.Fatalf("stressonly build tags=%v", gt.BuildTags)
			}
		}
		canonical, err := gt.CanonicalJSON()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(canonical, []byte(`"build_tag":"evo-build-g0002-abc123"`)) {
			t.Fatalf("build_tag missing from canonical genotype: %s", canonical)
		}
		if gt.EffectiveBuildTag() != "evo-build-g0002-abc123" {
			t.Fatal("effective build tag mismatch")
		}
	}
	plain, _, err := BuildGenotype(2, VariantFull, 2, "")
	if err != nil || plain.EffectiveBuildTag() != plain.GenerationID {
		t.Fatalf("empty nonce should fall back to generation id: %+v err=%v", plain, err)
	}
	for _, tc := range []struct {
		name    string
		ordinal int
		variant string
		agents  int
		nonce   string
	}{
		{"zero ordinal", 0, VariantFull, 2, "ok"},
		{"zero agents", 2, VariantFull, 0, "ok"},
		{"unknown variant", 2, "packed", 2, "ok"},
		{"unsafe nonce", 2, VariantFull, 2, "bad nonce"},
		{"uppercase nonce", 2, VariantFull, 2, "BadNonce"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := BuildGenotype(tc.ordinal, tc.variant, tc.agents, tc.nonce); err == nil {
				t.Fatal("invalid build genotype accepted")
			}
		})
	}
}

func TestCredentialParsingAndBuildOutputRedaction(t *testing.T) {
	dir := t.TempDir()
	const dummyID = "enr_test_persist_fixture_123"
	const dummyToken = "dummy_persist_token_0123456789abcdefghijklmnop"
	const dummyPin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	path := filepath.Join(dir, "lab-credentials.txt")
	content := "# fixture only\n" +
		"enrollment.id=enr_decoy_should_not_be_selected\n" +
		"enrollment.token=decoy_token_should_not_be_selected_123\n" +
		"enrollment.persist.id=" + dummyID + "\n" +
		"enrollment.persist.token=" + dummyToken + "\n" +
		"agent.server_pin_spki_sha256=" + dummyPin + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	creds, err := loadAgentBuildCredentials(path)
	if err != nil {
		t.Fatalf("fixture credentials should parse: %v", err)
	}
	if creds.enrollID != dummyID || creds.enrollToken != dummyToken || creds.pin != dummyPin {
		t.Fatal("loader did not select the enrollment.persist.* / pin values")
	}
	// Errors must identify the malformed key without echoing its value.
	for name, mutation := range map[string]func(string) string{
		"malformed token": func(s string) string { return strings.Replace(s, dummyToken, "bad token WITH-SECRET", 1) },
		"malformed pin":   func(s string) string { return strings.Replace(s, dummyPin, "PIN-SECRET-NOT-HEX", 1) },
		"missing id":      func(s string) string { return strings.Replace(s, "enrollment.persist.id="+dummyID, "", 1) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := filepath.Join(dir, "bad-"+strings.ReplaceAll(name, " ", "-")+".txt")
			if err := os.WriteFile(bad, []byte(mutation(content)), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := loadAgentBuildCredentials(bad)
			if err == nil {
				t.Fatal("malformed credentials accepted")
			}
			for _, sensitive := range []string{"WITH-SECRET", "PIN-SECRET", dummyToken, dummyPin, dummyID} {
				if strings.Contains(err.Error(), sensitive) {
					t.Fatalf("credential error echoed sensitive value/key material: %v", err)
				}
			}
		})
	}
	if _, err := loadAgentBuildCredentials(filepath.Join(dir, "missing.txt")); err == nil {
		t.Fatal("missing credentials file should fail")
	}
	ldflags := "-s -w -X main.defaultEnrollToken=" + dummyToken + " -X main.defaultPin=" + dummyPin
	raw := "linker: " + dummyToken + " id=" + dummyID + " pin=" + dummyPin + " args=" + ldflags
	redacted := redactBuildOutput([]byte(raw), []string{dummyToken, dummyID, dummyPin, ldflags})
	for _, sensitive := range []string{dummyToken, dummyID, dummyPin} {
		if strings.Contains(redacted, sensitive) {
			t.Fatalf("redaction leaked value in %q", redacted)
		}
	}
	if !strings.Contains(redacted, "[REDACTED]") || !strings.Contains(redacted, "linker:") {
		t.Fatalf("redaction lost diagnostic shape: %q", redacted)
	}
	if out := redactBuildOutput(bytes.Repeat([]byte("x"), 10000), nil); len(out) > 4096 {
		t.Fatalf("build output was not bounded: %d bytes", len(out))
	}
}

func testGoBinary(t *testing.T) string {
	t.Helper()
	name := "go"
	if runtime.GOOS == "windows" {
		name = "go.exe"
	}
	bin := filepath.Join(runtime.GOROOT(), "bin", name)
	if _, err := os.Stat(bin); err != nil {
		if looked, lookErr := exec.LookPath(name); lookErr == nil {
			return looked
		}
		t.Fatalf("go toolchain binary not found at %s: %v", bin, err)
	}
	return bin
}

const buildFixtureGoMod = "module example.test/evobuildfixture\n\ngo 1.27.5\n"

const buildFixtureMain = `package main

import "fmt"

var defaultC2 string
var defaultEnrollID string
var defaultEnrollToken string
var defaultPin string
var buildTag string
var defaultVersion string
var defaultAgentIDPrefix string
var defaultHeartbeat string
var defaultLogLevel string

func main() {
	fmt.Print(defaultC2, defaultEnrollID, defaultEnrollToken, defaultPin, buildTag, defaultVersion, defaultAgentIDPrefix, defaultHeartbeat, defaultLogLevel)
}
`

// newBuildFixture creates a tiny offline Go module plus synthetic credentials.
// It is only a build target for tests, not the real lab agent.
func newBuildFixture(t *testing.T) (sourceRoot, credentialPath, dummyToken string) {
	t.Helper()
	sourceRoot = t.TempDir()
	if err := os.WriteFile(filepath.Join(sourceRoot, "go.mod"), []byte(buildFixtureGoMod), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sourceRoot, "main.go"), []byte(buildFixtureMain), 0o600); err != nil {
		t.Fatal(err)
	}
	dummyToken = "unit_test_embedded_token_abcdefghijklmnopqrstuvwxyz"
	credentialPath = filepath.Join(sourceRoot, "fixture-credentials.txt")
	body := "enrollment.persist.id=enr_unit_test_persist_fixture\n" +
		"enrollment.persist.token=" + dummyToken + "\n" +
		"agent.server_pin_spki_sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
	if err := os.WriteFile(credentialPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return sourceRoot, credentialPath, dummyToken
}

func newBuildTestConfig(t *testing.T, sourceRoot string) Config {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Selector = pureThompsonConfig()
	cfg.Build = BuildConfig{
		GoBinary: testGoBinary(t), GOROOT: runtime.GOROOT(), SourceRoot: sourceRoot,
		CredentialsFile: "fixture-credentials.txt", C2Address: LabC2AddressDefault,
		BaseVersion: AgentBaseVersionDefault, TargetPackage: ".", TimeoutSeconds: 60,
	}
	return cfg
}

func TestExecuteGoBuildRealStaticELFFixtureAndUniqueMarker(t *testing.T) {
	src, _, _ := newBuildFixture(t)
	goBin := testGoBinary(t)
	outDir := t.TempDir()
	build := func(tag, output string) artifactInspection {
		t.Helper()
		spec := goBuildSpec{
			GoBinary: goBin, GOROOT: runtime.GOROOT(), SourceRoot: src, Target: ".",
			Output: output, LDFlags: "-s -w -X main.buildTag=" + tag,
			Secrets: []string{tag},
		}
		if err := executeGoBuild(context.Background(), spec); err != nil {
			t.Fatalf("real fixture build failed: %v", err)
		}
		info, err := inspectArtifact(output)
		if err != nil {
			t.Fatalf("inspect built fixture: %v", err)
		}
		if info.Format != "ELF64" || !info.Static || info.GOOS != "linux" || info.GOARCH != "amd64" || info.Size <= 0 || len(info.SHA256) != 64 {
			t.Fatalf("unexpected fixture artifact metadata: %+v", info)
		}
		return info
	}
	a := build("generation-one", filepath.Join(outDir, "one"))
	b := build("generation-two", filepath.Join(outDir, "two"))
	if a.SHA256 == b.SHA256 {
		t.Fatal("different -X main.buildTag values produced identical binary SHA-256")
	}
	// The no-op marker is retained in the stripped binary.
	binBytes, err := os.ReadFile(filepath.Join(outDir, "two"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(binBytes, []byte("generation-two")) || !bytes.Contains(binBytes, []byte("generation-one")) {
		// Only the second value must be present; the first check documents
		// that -s -w still leaves the referenced marker in the image.
		if !bytes.Contains(binBytes, []byte("generation-two")) {
			t.Fatal("buildTag marker was not retained in the compiled binary")
		}
	}
	bad := goBuildSpec{GoBinary: goBin, SourceRoot: src, Target: ".", Output: filepath.Join(outDir, "bad"), Tags: "race", LDFlags: "-s -w"}
	if err := executeGoBuild(context.Background(), bad); err == nil {
		t.Fatal("executeGoBuild accepted a non-approved tag")
	}
}

func TestBuildVariantCompilesRealFixtureAndNeverLeaksSecrets(t *testing.T) {
	src, _, dummyToken := newBuildFixture(t)
	cfg := newBuildTestConfig(t, src)
	eng, clock, root := newTestEngine(t, cfg)
	mustInit(t, eng)
	full, err := eng.BuildVariant(context.Background(), VariantFull)
	if err != nil {
		t.Fatalf("BuildVariant(full): %v", err)
	}
	if full.Status != BuildStatusBuilt || !full.BuildPerformed || full.Deployed || full.GenerationID != "evo-build-g0002" || full.Variant != VariantFull {
		t.Fatalf("unexpected full build outcome: %+v", full)
	}
	if full.Artifact.Format != "ELF64" || !full.Artifact.Static || full.Artifact.Size <= 0 || len(full.Artifact.SHA256) != 64 {
		t.Fatalf("unexpected full artifact metadata: %+v", full.Artifact)
	}
	if !strings.HasPrefix(full.Artifact.Filename, "agent-evo-build-g0002-full-") ||
		full.Artifact.Path != "builds/evo-build-g0002/"+full.Artifact.Filename {
		t.Fatalf("unexpected artifact naming: %+v", full.Artifact)
	}
	if full.EffectiveVersion != "0.1.0-evo-build-g0002-full" || !strings.HasPrefix(full.EffectiveBuildTag, "evo-build-g0002-") {
		t.Fatalf("unexpected effective identity: %+v", full)
	}
	if full.BuildManifestPath != "builds/evo-build-g0002/manifest.json" || len(full.BuildManifestSHA256) != 64 {
		t.Fatalf("unexpected build manifest pointer: %+v", full)
	}
	artifactAbs := filepath.Join(root, filepath.FromSlash(full.Artifact.Path))
	artifactBytes, err := os.ReadFile(artifactAbs)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(artifactBytes)) != full.Artifact.Size {
		t.Fatalf("artifact size mismatch: bytes=%d record=%d", len(artifactBytes), full.Artifact.Size)
	}
	// Credentials are deliberately embedded by the real compile. This asserts
	// injection worked without ever printing the value.
	if !bytes.Contains(artifactBytes, []byte(dummyToken)) {
		t.Fatal("compiled binary does not contain the injected fixture enrollment token")
	}
	state, err := eng.LoadVerifiedState()
	if err != nil {
		t.Fatalf("verify state after real build: %v", err)
	}
	rec := generationByID(t, state, "evo-build-g0002")
	if rec.Status != StatusBuilt || rec.Build == nil || rec.Build.Artifact != full.Artifact {
		t.Fatalf("built generation not persisted: %+v", rec)
	}
	if state.ActiveGenerationID != state.BaselineGenerationID || state.Halted || len(state.Observations) != 0 {
		t.Fatalf("local build unexpectedly changed control/evidence state: %+v", state)
	}
	if len(state.Decisions) != 0 {
		t.Fatal("explicit factory build unexpectedly created a selector decision")
	}
	stateText, _ := os.ReadFile(StatePath(root))
	buildManifestText, err := os.ReadFile(filepath.Join(root, "builds", "evo-build-g0002", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	sidecar, err := os.ReadFile(filepath.Join(root, "builds", "evo-build-g0002", "manifest.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"state": stateText, "build manifest": buildManifestText, "sidecar": sidecar} {
		if bytes.Contains(data, []byte(dummyToken)) || bytes.Contains(data, []byte("defaultEnrollToken")) || bytes.Contains(data, []byte("ldflags")) {
			t.Fatalf("%s leaked credential or ldflags material", name)
		}
	}
	if string(sidecar) != full.BuildManifestSHA256+"  manifest.json\n" {
		t.Fatalf("unexpected build checksum sidecar")
	}
	// The plan manifest and the immutable build manifest both remain present.
	for _, rel := range []string{"generations/evo-build-g0002/manifest.json", "builds/evo-build-g0002/manifest.json"} {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("missing %s: %v", rel, err)
		}
	}
	// Idempotent: the same built generation is never recompiled.
	again, err := eng.BuildGeneration(context.Background(), "evo-build-g0002")
	if err != nil {
		t.Fatal(err)
	}
	if again.Status != BuildStatusAlreadyBuilt || again.BuildPerformed || again.Artifact != full.Artifact {
		t.Fatalf("repeat build should return existing artifact: %+v", again)
	}
	// A second variant compiles with different identity/marker and gets a
	// different SHA-256 even though the source tree is identical.
	clock.Advance(time.Second)
	stress, err := eng.BuildVariant(context.Background(), VariantStressOnly)
	if err != nil {
		t.Fatalf("BuildVariant(stressonly): %v", err)
	}
	if stress.GenerationID != "evo-build-g0003" || stress.Variant != VariantStressOnly || !stress.BuildPerformed ||
		stress.Status != BuildStatusBuilt || stress.Artifact.SHA256 == full.Artifact.SHA256 {
		t.Fatalf("unexpected stressonly outcome: %+v", stress)
	}
	if !strings.HasPrefix(stress.Artifact.Filename, "agent-evo-build-g0003-stressonly-") ||
		stress.EffectiveVersion != "0.1.0-evo-build-g0003-stressonly" {
		t.Fatalf("unexpected stressonly identity: %+v", stress)
	}
	state, err = eng.LoadVerifiedState()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Generations) != 4 || state.NextOrdinal != 4 {
		t.Fatalf("unexpected post-build budget counters: generations=%d next=%d", len(state.Generations), state.NextOrdinal)
	}
	if generationByID(t, state, "evo-g0001").Status != StatusPlanned {
		t.Fatal("explicit build should leave the original planned dry-run candidate untouched")
	}
	// Tampered artifact bytes are detected by the normal verified load.
	if err := os.WriteFile(artifactAbs, append(artifactBytes, byte(0)), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.LoadVerifiedState(); err == nil || !strings.Contains(err.Error(), "build integrity") {
		t.Fatalf("tampered artifact should fail build integrity check: %v", err)
	}
	// Emergency rollback still works on structurally valid state and retires
	// built generations (their evidence remains, but tamper detection stays).
	res, err := eng.Rollback("after build tamper simulation")
	if err != nil {
		t.Fatalf("emergency rollback with tampered artifact: %v", err)
	}
	if !res.Halted || res.RollbackCount != 1 || len(res.RolledBackGenerations) != 3 {
		t.Fatalf("unexpected post-build rollback result: %+v", res)
	}
	structural, err := LoadState(root)
	if err != nil {
		t.Fatal(err)
	}
	if generationByID(t, structural, "evo-build-g0002").Status != StatusRolledBack || generationByID(t, structural, "evo-build-g0002").Build == nil {
		t.Fatal("rollback should retire but retain build record")
	}
}

func TestTickAndBuildCompilesSelectorChosenGeneration(t *testing.T) {
	src, _, _ := newBuildFixture(t)
	cfg := newBuildTestConfig(t, src)
	eng, _, root := newTestEngine(t, cfg)
	mustInit(t, eng)
	if _, err := eng.Observe(ObservationInput{GenerationID: "evo-g0001", Success: 8, Online: 2, Failure: 1, Source: "simulated"}); err != nil {
		t.Fatal(err)
	}
	plan, outcome, err := eng.TickAndBuild(context.Background(), TickOptions{Seed: 20270101})
	if err != nil {
		t.Fatalf("TickAndBuild: %v", err)
	}
	if plan.Status != PlanStatusPlanned || plan.SelectedGenerationID != "evo-g0001" || outcome == nil {
		t.Fatalf("selector did not choose a buildable candidate: plan=%+v outcome=%+v", plan, outcome)
	}
	if outcome.GenerationID != "evo-g0001" || outcome.Variant != VariantCore || outcome.Status != BuildStatusBuilt || !outcome.BuildPerformed || outcome.Deployed {
		t.Fatalf("unexpected tick-selected build outcome: %+v", outcome)
	}
	if outcome.Selection == nil || outcome.Selection.ID != "dec-0001" || outcome.Selection.Selector.ArmID != "evo-g0001" {
		t.Fatalf("build outcome lacks selector attribution: %+v", outcome.Selection)
	}
	if !strings.HasPrefix(outcome.Artifact.Filename, "agent-evo-build-g0001-core-") || outcome.Artifact.Path != "builds/evo-g0001/"+outcome.Artifact.Filename {
		t.Fatalf("unexpected selected candidate artifact: %+v", outcome.Artifact)
	}
	if outcome.EffectiveBuildTag != "evo-g0001" || outcome.EffectiveVersion != "0.1.0-evo-g0001-core" {
		t.Fatalf("planned genotype without random marker should use generation id: %+v", outcome)
	}
	if outcome.Artifact.Static != true || outcome.Artifact.Format != "ELF64" || outcome.Artifact.Size <= 0 {
		t.Fatalf("unexpected artifact metadata: %+v", outcome.Artifact)
	}
	state, err := eng.LoadVerifiedState()
	if err != nil {
		t.Fatalf("verified load after TickAndBuild: %v", err)
	}
	if generationByID(t, state, "evo-g0001").Status != StatusBuilt || len(state.Decisions) != 1 {
		t.Fatalf("built selected generation not persisted: %+v", state)
	}
	if state.ActiveGenerationID != "evo-g0000" || state.Halted {
		t.Fatal("real local build must not deploy or change active pointer")
	}
	// A second TickAndBuild may plan another candidate and select differently,
	// but it must never recompile evo-g0001.
	resultBytes, _ := json.Marshal(outcome)
	if strings.Contains(string(resultBytes), "unit_test_embedded_token") {
		t.Fatal("build outcome leaked embedded token")
	}
	again, err := eng.BuildGeneration(context.Background(), "evo-g0001")
	if err != nil || again.Status != BuildStatusAlreadyBuilt || again.BuildPerformed {
		t.Fatalf("already built selected candidate should not compile again: %+v err=%v", again, err)
	}
	if _, err := os.Stat(filepath.Join(root, "STOP")); !os.IsNotExist(err) {
		t.Fatal("unexpected STOP file in test root")
	}
}

func TestBuildFailureLeavesPlannedGenerationRetryable(t *testing.T) {
	src, _, _ := newBuildFixture(t)
	cfg := newBuildTestConfig(t, src)
	eng, _, root := newTestEngine(t, cfg)
	mustInit(t, eng)
	called := 0
	eng.goRunner = func(_ context.Context, spec goBuildSpec) error {
		called++
		if _, err := os.Stat(spec.Output); !os.IsNotExist(err) {
			return errors.New("staging output unexpectedly pre-exists")
		}
		return errors.New("simulated compiler failure")
	}
	if _, err := eng.BuildVariant(context.Background(), VariantStressOnly); err == nil || !strings.Contains(err.Error(), "planned but not built") {
		t.Fatalf("expected planned-but-failed error, got %v", err)
	}
	if called != 1 {
		t.Fatalf("expected one runner invocation, got %d", called)
	}
	state, err := eng.LoadVerifiedState()
	if err != nil {
		t.Fatalf("failed build left invalid state: %v", err)
	}
	rec := generationByID(t, state, "evo-build-g0002")
	if rec.Status != StatusPlanned || rec.Build != nil || state.NextOrdinal != 3 {
		t.Fatalf("failed build should leave only planned metadata: %+v", rec)
	}
	if _, err := os.Stat(filepath.Join(root, "builds", "evo-build-g0002", "manifest.json")); !os.IsNotExist(err) {
		t.Fatalf("failed build wrote a build manifest: %v", err)
	}
	entries, _ := os.ReadDir(filepath.Join(root, "builds", "evo-build-g0002"))
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "agent-") {
			t.Fatalf("failed build left an artifact: %s", entry.Name())
		}
	}
	// The same planned generation can be retried with the real runner.
	eng.goRunner = nil
	out, err := eng.BuildGeneration(context.Background(), "evo-build-g0002")
	if err != nil {
		t.Fatalf("retry after failure: %v", err)
	}
	if out.Status != BuildStatusBuilt || !out.BuildPerformed || out.Variant != VariantStressOnly {
		t.Fatalf("unexpected retry outcome: %+v", out)
	}
}

func TestBuildBlockedByHaltStopAndBudgetBeforeCompilation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Selector = pureThompsonConfig()
	cfg.Build.SourceRoot = t.TempDir() // intentionally no source/credentials: must not be reached
	cfg.Build.CredentialsFile = "missing-credentials.txt"
	eng, _, root := newTestEngine(t, cfg)
	mustInit(t, eng)
	called := false
	eng.goRunner = func(context.Context, goBuildSpec) error {
		called = true
		return errors.New("must not run")
	}
	if _, err := eng.Halt("test pause"); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.BuildVariant(context.Background(), VariantFull); !errors.Is(err, ErrHalted) {
		t.Fatalf("halted build should fail with ErrHalted, got %v", err)
	}
	if _, err := eng.BuildGeneration(context.Background(), "evo-g0001"); !errors.Is(err, ErrHalted) {
		t.Fatalf("halted specific build should fail with ErrHalted, got %v", err)
	}
	if _, err := eng.Resume("test resume"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "STOP"), []byte("stop"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.BuildVariant(context.Background(), VariantStressOnly); !errors.Is(err, ErrStopRequested) {
		t.Fatalf("STOP should block build with ErrStopRequested, got %v", err)
	}
	if err := os.Remove(filepath.Join(root, "STOP")); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("blocked build invoked compiler runner")
	}
	// Budget: default init already created baseline + ordinal 1. Add one more
	// planned generation via Tick, reaching cap 4, then refuse BuildVariant.
	cfg2 := DefaultConfig()
	cfg2.Policy.MaxGenerations = 2
	cfg2.Selector = pureThompsonConfig()
	cfg2.Build.SourceRoot = cfg.Build.SourceRoot
	cfg2.Build.CredentialsFile = "missing-credentials.txt"
	eng2, _, _ := newTestEngine(t, cfg2)
	mustInit(t, eng2)
	if _, err := eng2.BuildVariant(context.Background(), VariantFull); err == nil || !strings.Contains(err.Error(), "budget exhausted") {
		t.Fatalf("build should honor generation budget, got %v", err)
	}
	// A build-generation identifier must use the ordinal-independent pattern
	// and remain subject to lineage validation.
	gt, _, err := BuildGenotype(2, VariantStressOnly, 2, "evo-build-g0002-tag")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeGenotypeStrict(mustJSON(t, gt)); err != nil {
		t.Fatalf("build genotype does not round-trip strict JSON: %v", err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBuildManifestCanonicalValidationAndTamper(t *testing.T) {
	gt, _, err := BuildGenotype(2, VariantStressOnly, 2, "evo-build-g0002-abc123")
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultBuildConfig()
	now := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	artifact := ArtifactInfo{
		Filename: "agent-evo-build-g0002-stressonly-deadbeef", Path: "builds/evo-build-g0002/agent-evo-build-g0002-stressonly-deadbeef",
		SHA256: strings.Repeat("a", 64), Size: 123456, GOOS: "linux", GOARCH: "amd64", Format: "ELF64", Static: true,
	}
	m, data, digest, err := newBuildManifest(gt, cfg, "go1.27.5", artifact, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(digest) != 64 || m.EffectiveVersion != "0.1.0-evo-build-g0002-stressonly" || m.EffectiveBuildTag != gt.BuildTag || m.Mode != BuildModeRealLocal {
		t.Fatalf("unexpected manifest: %+v", m)
	}
	lower := strings.ToLower(string(data))
	for _, forbidden := range []string{"ldflags", "defaultenrolltoken", "enrollment.persist.token", "password", "authorization"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("build manifest contains forbidden secret-bearing text %q", forbidden)
		}
	}
	_, data2, digest2, err := newBuildManifest(gt, cfg, "go1.27.5", artifact, now)
	if err != nil || !bytes.Equal(data, data2) || digest != digest2 {
		t.Fatalf("build manifest is not deterministic: %v", err)
	}
	if _, err := decodeBuildManifestStrict(data); err != nil {
		t.Fatalf("valid build manifest decode failed: %v", err)
	}
	mut := m
	mut.Artifact.SHA256 = strings.Repeat("b", 64)
	if _, mutDigest, err := mut.canonicalBytes(); err != nil || mutDigest == digest {
		t.Fatalf("changing artifact sha256 must change the externally recorded manifest digest: err=%v", err)
	}
	// Recomputing outer canonical bytes is not enough: cross-field checks
	// still reject inconsistent artifact/genotype identity.
	badArtifact := m
	badArtifact.Artifact.Static = false
	if err := badArtifact.Validate(); err == nil {
		t.Fatal("dynamic artifact accepted in build manifest")
	}
	badVersion := m
	badVersion.EffectiveVersion = "9.9.9-other"
	if err := badVersion.Validate(); err == nil {
		t.Fatal("effective version mismatch accepted")
	}
	badTag := m
	badTag.EffectiveBuildTag = "other-tag"
	if err := badTag.Validate(); err == nil {
		t.Fatal("effective build tag mismatch accepted")
	}
	root := t.TempDir()
	stored, created, err := writeBuildManifest(root, m)
	if err != nil || !created || stored.SHA256 != digest || stored.Path != "builds/evo-build-g0002/manifest.json" {
		t.Fatalf("write build manifest: %+v created=%v err=%v", stored, created, err)
	}
	verified, err := verifyBuildManifest(root, stored.Path, digest)
	if err != nil || verified.GenerationID != gt.GenerationID {
		t.Fatalf("verify written build manifest: %+v err=%v", verified, err)
	}
	// Second write of same bytes is idempotent.
	_, createdAgain, err := writeBuildManifest(root, m)
	if err != nil || createdAgain {
		t.Fatalf("identical build manifest rewrite should be idempotent: created=%v err=%v", createdAgain, err)
	}
	full := filepath.Join(root, filepath.FromSlash(stored.Path))
	if err := os.Chmod(full, 0o644); err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(data, []byte(`"size":123456`), []byte(`"size":123457`), 1)
	if bytes.Equal(tampered, data) {
		t.Fatal("test failed to alter build manifest")
	}
	if err := os.WriteFile(full, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyBuildManifest(root, stored.Path, digest); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("tampered build manifest not detected: %v", err)
	}
	// Unknown fields in a build manifest are rejected by strict decode.
	unknown := bytes.Replace(data, []byte(`"mode":"real-build-local"`), []byte(`"mode":"real-build-local","ldflags":"leak"`), 1)
	if _, err := decodeBuildManifestStrict(unknown); err == nil {
		t.Fatal("unknown build manifest field accepted")
	}
}
