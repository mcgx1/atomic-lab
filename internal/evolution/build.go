package evolution

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

const (
	BuildManifestSchema = "atomic.evolution.build.manifest/v1"
	BuildModeRealLocal  = "real-build-local"
	BuildSchemaResult   = "atomic.evolution.build.result/v1"

	BuildStatusBuilt        = "built"
	BuildStatusAlreadyBuilt = "already_built"

	AgentBaseVersionDefault = "0.1.0"
	LabC2AddressDefault     = "10.0.2.2:1995"
	maxBuildOutputBytes     = 64 << 10
	maxArtifactBytes        = 128 << 20
)

var (
	safeCredentialValue = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]+$`)
	safePinValue        = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	safeC2Address       = regexp.MustCompile(`^[A-Za-z0-9.:\[\]-]+$`)
	safeBaseVersion     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,31}$`)
	safeVersionValue    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
	safeSHA256Hex       = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// BuildConfig controls the explicit local variant factory. It contains no
// secret values: credentials are read from CredentialsFile only inside the
// build call. Paths may be absolute or relative to the process cwd.
type BuildConfig struct {
	GoBinary        string `json:"go_binary"`
	GOROOT          string `json:"goroot,omitempty"`
	SourceRoot      string `json:"source_root"`
	CredentialsFile string `json:"credentials_file"`
	C2Address       string `json:"c2_address"`
	BaseVersion     string `json:"base_version"`
	TargetPackage   string `json:"target_package"`
	TimeoutSeconds  int    `json:"timeout_seconds"`
}

func DefaultBuildConfig() BuildConfig {
	return BuildConfig{
		GoBinary:        `Y:\do\.tools\go\bin\go.exe`,
		SourceRoot:      ".",
		CredentialsFile: "lab-credentials.txt",
		C2Address:       LabC2AddressDefault,
		BaseVersion:     AgentBaseVersionDefault,
		TargetPackage:   "./cmd/agent",
		TimeoutSeconds:  180,
	}
}

func cleanPathText(s string) bool {
	if s == "" || len(s) > 512 || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func (c BuildConfig) Validate() error {
	if !cleanPathText(c.GoBinary) {
		return errors.New("build: go_binary must be a non-empty path without control characters")
	}
	if c.GOROOT != "" && !cleanPathText(c.GOROOT) {
		return errors.New("build: goroot is invalid")
	}
	if !cleanPathText(c.SourceRoot) || !cleanPathText(c.CredentialsFile) {
		return errors.New("build: source_root and credentials_file are required")
	}
	if !safeC2Address.MatchString(c.C2Address) {
		return errors.New("build: c2_address contains unsafe characters")
	}
	if !safeBaseVersion.MatchString(c.BaseVersion) {
		return errors.New("build: base_version contains unsafe characters")
	}
	tp := c.TargetPackage
	if tp != "." && !strings.HasPrefix(tp, "./") && !strings.HasPrefix(tp, "atomic-lab/") {
		return errors.New("build: target_package must be . or a relative ./ package")
	}
	if strings.Contains(tp, "..") || strings.ContainsAny(tp, " \t\r\n\\") || strings.HasPrefix(tp, "-") {
		return errors.New("build: target_package is unsafe")
	}
	if c.TimeoutSeconds < 10 || c.TimeoutSeconds > 600 {
		return errors.New("build: timeout_seconds must be in [10,600]")
	}
	return nil
}

// agentBuildCredentials is deliberately unexported and has no formatter.
// Values are read from lab-credentials.txt only for ldflags injection and are
// never written to manifests, state, command output, or error text.
type agentBuildCredentials struct {
	enrollID    string
	enrollToken string
	pin         string
}

func parseCredentialValues(data []byte) map[string]string {
	values := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		values[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return values
}

// loadAgentBuildCredentials selects only the long-lived lab enrollment
// (enrollment.persist.*) and the gateway SPKI pin. Errors name missing or
// malformed keys, never their values.
func loadAgentBuildCredentials(path string) (agentBuildCredentials, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return agentBuildCredentials{}, fmt.Errorf("build: read credentials_file: %w", err)
	}
	values := parseCredentialValues(data)
	id := values["enrollment.persist.id"]
	token := values["enrollment.persist.token"]
	pin := values["agent.server_pin_spki_sha256"]
	if !safeCredentialValue.MatchString(id) || !strings.HasPrefix(id, "enr_") || len(id) < 8 || len(id) > 128 {
		return agentBuildCredentials{}, errors.New("build: credential key enrollment.persist.id is missing or malformed")
	}
	if !safeCredentialValue.MatchString(token) || len(token) < 16 || len(token) > 512 {
		return agentBuildCredentials{}, errors.New("build: credential key enrollment.persist.token is missing or malformed")
	}
	if !safePinValue.MatchString(pin) {
		return agentBuildCredentials{}, errors.New("build: credential key agent.server_pin_spki_sha256 is missing or malformed")
	}
	return agentBuildCredentials{enrollID: id, enrollToken: token, pin: pin}, nil
}

// ArtifactInfo is recorded in the build manifest and state. It contains only
// public metadata about a binary, never embedded credentials or ldflags.
type ArtifactInfo struct {
	Filename string `json:"filename"`
	Path     string `json:"path"` // slash-separated, relative to evolution root
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	GOOS     string `json:"goos"`
	GOARCH   string `json:"goarch"`
	Format   string `json:"format"`
	Static   bool   `json:"static"`
}

func (a ArtifactInfo) validateFor(gt Genotype) error {
	if a.Filename == "" || len(a.Filename) > 160 || filepath.Base(a.Filename) != a.Filename || strings.ContainsAny(a.Filename, `/\`) {
		return errors.New("build manifest: unsafe artifact filename")
	}
	if !strings.HasPrefix(a.Filename, "agent-evo-build-") {
		return errors.New("build manifest: artifact filename must start with agent-evo-build-")
	}
	wantPath := filepath.ToSlash(filepath.Join("builds", gt.GenerationID, a.Filename))
	if a.Path != wantPath {
		return errors.New("build manifest: artifact path does not match generation/filename")
	}
	if len(a.SHA256) != 64 || !safeSHA256Hex.MatchString(a.SHA256) {
		return errors.New("build manifest: invalid artifact sha256")
	}
	if a.Size <= 0 || a.Size > maxArtifactBytes {
		return errors.New("build manifest: artifact size out of range")
	}
	if a.GOOS != gt.GOOS || a.GOARCH != gt.GOARCH {
		return errors.New("build manifest: artifact target disagrees with genotype")
	}
	if a.Format != "ELF64" || !a.Static {
		return errors.New("build manifest: artifact must be a static ELF64")
	}
	return nil
}

// BuildRecord is attached to a generation after a successful real local
// build. Its artifact and manifest paths are relative to the evolution root.
type BuildRecord struct {
	Artifact            ArtifactInfo `json:"artifact"`
	EffectiveBuildTag   string       `json:"effective_build_tag"`
	EffectiveVersion    string       `json:"effective_version"`
	BaseVersion         string       `json:"base_version"`
	BuildManifestPath   string       `json:"build_manifest_path"`
	BuildManifestSHA256 string       `json:"build_manifest_sha256"`
	Toolchain           string       `json:"toolchain"`
	BuiltAt             string       `json:"built_at"`
}

func validateBuildRecord(gt Genotype, b *BuildRecord) error {
	gt = gt.Normalize()
	if b == nil {
		return errors.New("build record is nil")
	}
	if err := b.Artifact.validateFor(gt); err != nil {
		return err
	}
	wantRel, err := buildManifestRelativePath(gt.GenerationID)
	if err != nil {
		return err
	}
	if b.BuildManifestPath != wantRel || !safeSHA256Hex.MatchString(b.BuildManifestSHA256) {
		return errors.New("build record has invalid build manifest reference")
	}
	if !safeBaseVersion.MatchString(b.BaseVersion) {
		return errors.New("build record has invalid base_version")
	}
	if b.EffectiveVersion != b.BaseVersion+gt.VersionSuffix || !safeVersionValue.MatchString(b.EffectiveVersion) || len(b.EffectiveVersion) > 128 {
		return errors.New("build record has invalid effective_version")
	}
	if b.EffectiveBuildTag != gt.EffectiveBuildTag() || !buildTagPattern.MatchString(b.EffectiveBuildTag) {
		return errors.New("build record has invalid effective_build_tag")
	}
	if !cleanShortText(b.Toolchain, 128, false) {
		return errors.New("build record has invalid toolchain")
	}
	if _, err := time.Parse(time.RFC3339Nano, b.BuiltAt); err != nil {
		return errors.New("build record has invalid built_at")
	}
	return nil
}

// BuildManifest is the immutable record written after a local build. It
// deliberately omits ldflags and all credential values; those remain only in
// the binary and the build process memory. The plan manifest under
// generations/ stays untouched as historical intent.
type BuildManifest struct {
	Schema            string       `json:"schema"`
	GenerationID      string       `json:"generation_id"`
	Ordinal           int          `json:"ordinal"`
	Genotype          Genotype     `json:"genotype"`
	GenotypeSHA256    string       `json:"genotype_sha256"`
	Mode              string       `json:"mode"`
	SourcePackage     string       `json:"source_package"`
	Toolchain         string       `json:"toolchain"`
	BaseVersion       string       `json:"base_version"`
	EffectiveVersion  string       `json:"effective_version"`
	EffectiveBuildTag string       `json:"effective_build_tag"`
	BuiltAt           string       `json:"built_at"`
	Artifact          ArtifactInfo `json:"artifact"`
}

type StoredBuildManifest struct {
	GenerationID string
	Path         string
	SHA256       string
	Manifest     BuildManifest
}

func buildManifestRelativePath(generationID string) (string, error) {
	if _, ok := generationOrdinal(generationID); !ok {
		return "", errors.New("build manifest: unsafe generation id")
	}
	return filepath.ToSlash(filepath.Join("builds", generationID, "manifest.json")), nil
}

func newBuildManifest(gt Genotype, cfg BuildConfig, toolchain string, artifact ArtifactInfo, builtAt time.Time) (BuildManifest, []byte, string, error) {
	gt = gt.Normalize()
	if err := gt.Validate(); err != nil {
		return BuildManifest{}, nil, "", err
	}
	if artifact.GOOS != TargetLinux || artifact.GOARCH != TargetAMD64 {
		return BuildManifest{}, nil, "", errors.New("build manifest: only linux/amd64 artifacts are supported")
	}
	if gt.GOOS != TargetLinux || gt.GOARCH != TargetAMD64 {
		return BuildManifest{}, nil, "", errors.New("build manifest: only linux/amd64 genotypes are supported")
	}
	genotypeSHA, err := gt.SHA256Hex()
	if err != nil {
		return BuildManifest{}, nil, "", err
	}
	m := BuildManifest{
		Schema: BuildManifestSchema, GenerationID: gt.GenerationID, Ordinal: gt.Ordinal,
		Genotype: gt, GenotypeSHA256: genotypeSHA, Mode: BuildModeRealLocal,
		SourcePackage: cfg.TargetPackage, Toolchain: toolchain, BaseVersion: cfg.BaseVersion,
		EffectiveVersion: cfg.BaseVersion + gt.VersionSuffix, EffectiveBuildTag: gt.EffectiveBuildTag(),
		BuiltAt: builtAt.UTC().Format(time.RFC3339Nano), Artifact: artifact,
	}
	data, digest, err := m.canonicalBytes()
	if err != nil {
		return BuildManifest{}, nil, "", err
	}
	return m, data, digest, nil
}

func (m BuildManifest) normalized() BuildManifest {
	m.Genotype = m.Genotype.Normalize()
	return m
}

func (m BuildManifest) Validate() error {
	m = m.normalized()
	if m.Schema != BuildManifestSchema {
		return fmt.Errorf("build manifest: unsupported schema %q", m.Schema)
	}
	if err := m.Genotype.Validate(); err != nil {
		return fmt.Errorf("build manifest: %w", err)
	}
	if m.GenerationID != m.Genotype.GenerationID || m.Ordinal != m.Genotype.Ordinal {
		return errors.New("build manifest: identity disagrees with genotype")
	}
	genotypeSHA, err := m.Genotype.SHA256Hex()
	if err != nil {
		return err
	}
	if m.GenotypeSHA256 != genotypeSHA {
		return errors.New("build manifest: genotype_sha256 mismatch")
	}
	if m.Mode != BuildModeRealLocal {
		return fmt.Errorf("build manifest: mode must be %q", BuildModeRealLocal)
	}
	if m.Genotype.GOOS != TargetLinux || m.Genotype.GOARCH != TargetAMD64 {
		return errors.New("build manifest: only linux/amd64 is supported")
	}
	if !safeBaseVersion.MatchString(m.BaseVersion) {
		return errors.New("build manifest: invalid base_version")
	}
	if m.EffectiveVersion != m.BaseVersion+m.Genotype.VersionSuffix || !safeVersionValue.MatchString(m.EffectiveVersion) || len(m.EffectiveVersion) > 128 {
		return errors.New("build manifest: invalid effective_version")
	}
	if m.EffectiveBuildTag != m.Genotype.EffectiveBuildTag() || !buildTagPattern.MatchString(m.EffectiveBuildTag) {
		return errors.New("build manifest: invalid effective_build_tag")
	}
	if !cleanPathText(m.SourcePackage) {
		return errors.New("build manifest: invalid source_package")
	}
	if !cleanShortText(m.Toolchain, 128, false) {
		return errors.New("build manifest: invalid toolchain")
	}
	if _, err := time.Parse(time.RFC3339Nano, m.BuiltAt); err != nil {
		return errors.New("build manifest: invalid built_at")
	}
	if err := m.Artifact.validateFor(m.Genotype); err != nil {
		return err
	}
	return nil
}

func (m BuildManifest) canonicalBytes() ([]byte, string, error) {
	m = m.normalized()
	if err := m.Validate(); err != nil {
		return nil, "", err
	}
	data, err := json.Marshal(m)
	if err != nil {
		return nil, "", fmt.Errorf("build manifest: canonical json: %w", err)
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), nil
}

func decodeBuildManifestStrict(data []byte) (BuildManifest, error) {
	var m BuildManifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return BuildManifest{}, fmt.Errorf("build manifest: decode: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return BuildManifest{}, errors.New("build manifest: trailing JSON value")
		}
		return BuildManifest{}, fmt.Errorf("build manifest: trailing data: %w", err)
	}
	m = m.normalized()
	if err := m.Validate(); err != nil {
		return BuildManifest{}, err
	}
	return m, nil
}

func writeReadOnlyExclusive(path string, data []byte) (bool, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o444)
	if err != nil {
		if os.IsExist(err) {
			existing, rerr := os.ReadFile(path)
			if rerr != nil {
				return false, rerr
			}
			if !bytes.Equal(existing, data) {
				return false, fmt.Errorf("immutability violation for %s", filepath.Base(path))
			}
			return false, nil
		}
		return false, err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Chmod(path, 0o644)
		_ = os.Remove(path)
		return false, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Chmod(path, 0o644)
		_ = os.Remove(path)
		return false, err
	}
	if err := f.Close(); err != nil {
		_ = os.Chmod(path, 0o644)
		_ = os.Remove(path)
		return false, err
	}
	return true, nil
}

func writeBuildManifest(root string, m BuildManifest) (StoredBuildManifest, bool, error) {
	m = m.normalized()
	data, digest, err := m.canonicalBytes()
	if err != nil {
		return StoredBuildManifest{}, false, err
	}
	rel, err := buildManifestRelativePath(m.GenerationID)
	if err != nil {
		return StoredBuildManifest{}, false, err
	}
	full := filepath.Join(root, filepath.FromSlash(rel))
	dir := filepath.Dir(full)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return StoredBuildManifest{}, false, fmt.Errorf("build manifest: create directory: %w", err)
	}
	created, err := writeReadOnlyExclusive(full, data)
	if err != nil {
		return StoredBuildManifest{}, false, fmt.Errorf("build manifest: %w", err)
	}
	checksumPath := filepath.Join(dir, "manifest.sha256")
	want := checksumBytes(digest)
	createdSidecar, err := writeReadOnlyExclusive(checksumPath, want)
	if err != nil {
		if created {
			_ = os.Chmod(full, 0o644)
			_ = os.Remove(full)
		}
		return StoredBuildManifest{}, false, fmt.Errorf("build manifest checksum: %w", err)
	}
	if created && !createdSidecar {
		// A pre-existing identical sidecar is acceptable; a different one
		// would already have failed inside writeReadOnlyExclusive.
	}
	return StoredBuildManifest{GenerationID: m.GenerationID, Path: rel, SHA256: digest, Manifest: m}, created, nil
}

func verifyBuildManifest(root, relPath, expectedSHA string) (BuildManifest, error) {
	if relPath == "" || filepath.IsAbs(relPath) {
		return BuildManifest{}, errors.New("build manifest: path must be relative")
	}
	clean := filepath.Clean(filepath.FromSlash(relPath))
	if clean == ".." || (len(clean) >= 3 && clean[:3] == ".."+string(filepath.Separator)) {
		return BuildManifest{}, errors.New("build manifest: path escapes evolution root")
	}
	full := filepath.Join(root, clean)
	data, err := os.ReadFile(full)
	if err != nil {
		return BuildManifest{}, fmt.Errorf("build manifest: read %s: %w", relPath, err)
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	if expectedSHA == "" || digest != expectedSHA {
		return BuildManifest{}, fmt.Errorf("build manifest: sha256 mismatch for %s", relPath)
	}
	m, err := decodeBuildManifestStrict(data)
	if err != nil {
		return BuildManifest{}, err
	}
	canonical, canonicalDigest, err := m.canonicalBytes()
	if err != nil {
		return BuildManifest{}, err
	}
	if canonicalDigest != digest || !bytes.Equal(canonical, data) {
		return BuildManifest{}, fmt.Errorf("build manifest: %s is not canonical JSON", relPath)
	}
	wantRel, err := buildManifestRelativePath(m.GenerationID)
	if err != nil {
		return BuildManifest{}, err
	}
	if wantRel != relPath {
		return BuildManifest{}, fmt.Errorf("build manifest: path %s does not match generation %s", relPath, m.GenerationID)
	}
	sidecar, err := os.ReadFile(filepath.Join(filepath.Dir(full), "manifest.sha256"))
	if err != nil {
		return BuildManifest{}, fmt.Errorf("build manifest: read checksum sidecar: %w", err)
	}
	if !bytes.Equal(sidecar, checksumBytes(digest)) {
		return BuildManifest{}, fmt.Errorf("build manifest: checksum sidecar mismatch for %s", relPath)
	}
	return m, nil
}

// goBuildSpec is internal and contains the only in-memory copy of ldflags.
type goBuildSpec struct {
	GoBinary   string
	GOROOT     string
	SourceRoot string
	Target     string
	Output     string
	Tags       string
	LDFlags    string
	Secrets    []string
}

func (s goBuildSpec) args() []string {
	// Go flags must precede the package pattern. Values are validated by
	// BuildConfig/Genotype/credentials before reaching this point.
	args := []string{"build", "-trimpath"}
	if s.Tags != "" {
		args = append(args, "-tags", s.Tags)
	}
	args = append(args, "-ldflags", s.LDFlags, "-o", s.Output, s.Target)
	return args
}

type limitedCapture struct {
	buf bytes.Buffer
	max int
}

func (l *limitedCapture) Write(p []byte) (int, error) {
	if l.buf.Len() < l.max {
		remain := l.max - l.buf.Len()
		if len(p) > remain {
			l.buf.Write(p[:remain])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

func mergeBuildEnv(base []string, overrides map[string]string, remove map[string]bool) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if _, replaced := overrides[k]; replaced || remove[k] {
			continue
		}
		out = append(out, kv)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

func deriveGOROOT(goBinary string) string {
	clean := filepath.Clean(goBinary)
	if strings.EqualFold(filepath.Base(filepath.Dir(clean)), "bin") {
		return filepath.Dir(filepath.Dir(clean))
	}
	return ""
}

// executeGoBuild invokes the configured real Go toolchain. It forces
// CGO_ENABLED=0, the requested GOOS/GOARCH and an offline module resolver.
// Captured diagnostics are redacted before being returned in an error.
func executeGoBuild(ctx context.Context, spec goBuildSpec) error {
	env := map[string]string{
		"GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0",
		"GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off",
	}
	// Only linux/amd64 is admitted by BuildConfig/Governor and the spec is
	// built from a validated Genotype; keep the environment authoritative.
	if spec.Tags == "" || spec.Tags == TagAtomicCore || spec.Tags == TagStressOnly {
		// approved derived tag or none
	} else {
		return errors.New("build: unsupported tag set")
	}
	goroot := spec.GOROOT
	if goroot == "" {
		goroot = deriveGOROOT(spec.GoBinary)
	}
	if goroot != "" {
		env["GOROOT"] = goroot
	}
	remove := map[string]bool{"GOARM": true, "GOMIPS": true, "GOAMD64": true}
	cmd := exec.CommandContext(ctx, spec.GoBinary, spec.args()...)
	cmd.Dir = spec.SourceRoot
	cmd.Env = mergeBuildEnv(os.Environ(), env, remove)
	stdout := &limitedCapture{max: maxBuildOutputBytes}
	stderr := &limitedCapture{max: maxBuildOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if err == nil {
		return nil
	}
	raw := append(append([]byte{}, stdout.buf.Bytes()...), stderr.buf.Bytes()...)
	detail := redactBuildOutput(raw, spec.Secrets)
	if detail != "" {
		return fmt.Errorf("go build failed: %s", detail)
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return errors.New("go build timed out")
	}
	// cmd.Run's error is normally only "exit status N" or an exec lookup
	// error. Redact defensively in case it includes more context.
	return fmt.Errorf("go build failed: %s", redactBuildOutput([]byte(err.Error()), spec.Secrets))
}

// redactBuildOutput removes known credential/flags values before limited
// compiler diagnostics are returned. It never logs the original text.
func redactBuildOutput(raw []byte, secrets []string) string {
	text := string(raw)
	values := append([]string(nil), secrets...)
	sort.Slice(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
	for _, secret := range values {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "[REDACTED]")
		}
	}
	if len(text) > 4096 {
		text = text[len(text)-4096:]
	}
	text = strings.TrimSpace(strings.ToValidUTF8(text, "?"))
	return text
}

func randomHex(nBytes int) (string, error) {
	if nBytes < 1 || nBytes > 32 {
		return "", errors.New("build: invalid random size")
	}
	b := make([]byte, nBytes)
	if _, err := cryptorand.Read(b); err != nil {
		return "", fmt.Errorf("build: random marker: %w", err)
	}
	return hex.EncodeToString(b), nil
}

type artifactInspection struct {
	SHA256 string
	Size   int64
	Format string
	Static bool
	GOOS   string
	GOARCH string
}

// inspectArtifact hashes the output and parses its ELF headers. Static is
// true only when neither PT_INTERP nor PT_DYNAMIC is present.
func inspectArtifact(path string) (artifactInspection, error) {
	f, err := os.Open(path)
	if err != nil {
		return artifactInspection{}, fmt.Errorf("artifact: open: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return artifactInspection{}, fmt.Errorf("artifact: stat: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxArtifactBytes {
		_ = f.Close()
		return artifactInspection{}, errors.New("artifact: output is empty, non-regular or too large")
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		_ = f.Close()
		return artifactInspection{}, fmt.Errorf("artifact: hash: %w", err)
	}
	_ = f.Close()
	ef, err := elf.Open(path)
	if err != nil {
		return artifactInspection{}, errors.New("artifact: output is not a valid ELF executable")
	}
	defer ef.Close()
	if ef.Class != elf.ELFCLASS64 || ef.Machine != elf.EM_X86_64 {
		return artifactInspection{}, errors.New("artifact: expected ELF64 x86-64 output")
	}
	static := true
	for _, p := range ef.Progs {
		if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
			static = false
			break
		}
	}
	return artifactInspection{
		SHA256: hex.EncodeToString(h.Sum(nil)), Size: info.Size(),
		Format: "ELF64", Static: static, GOOS: TargetLinux, GOARCH: TargetAMD64,
	}, nil
}

// BuildOutcome is returned by a real local build invocation. A build is never
// deployed: no Agent is started and no network API is contacted.
type BuildOutcome struct {
	Schema              string          `json:"schema"`
	Action              string          `json:"action"`
	Status              string          `json:"status"`
	GenerationID        string          `json:"generation_id"`
	Variant             string          `json:"variant"`
	GenerationStatus    string          `json:"generation_status"`
	EffectiveBuildTag   string          `json:"effective_build_tag"`
	EffectiveVersion    string          `json:"effective_version"`
	Artifact            ArtifactInfo    `json:"artifact"`
	BuildManifestPath   string          `json:"build_manifest_path"`
	BuildManifestSHA256 string          `json:"build_manifest_sha256"`
	BuiltAt             string          `json:"built_at"`
	BuildPerformed      bool            `json:"build_performed"`
	Deployed            bool            `json:"deployed"`
	Selection           *DecisionRecord `json:"selection,omitempty"`
	Note                string          `json:"note"`
}

func buildNote() string {
	return "local build only: the artifact embeds lab enrollment material and was not deployed, started, registered or submitted to C2"
}

func outcomeFromRecord(rec GenerationRecord, performed bool, selection *DecisionRecord) (BuildOutcome, error) {
	if rec.Build == nil {
		return BuildOutcome{}, fmt.Errorf("evolution: generation %s has no build record", rec.Genotype.GenerationID)
	}
	status := BuildStatusAlreadyBuilt
	if performed {
		status = BuildStatusBuilt
	}
	return BuildOutcome{
		Schema: BuildSchemaResult, Action: "build", Status: status,
		GenerationID: rec.Genotype.GenerationID, Variant: rec.Genotype.BaseVariant,
		GenerationStatus: rec.Status, EffectiveBuildTag: rec.Build.EffectiveBuildTag,
		EffectiveVersion: rec.Build.EffectiveVersion, Artifact: rec.Build.Artifact,
		BuildManifestPath: rec.Build.BuildManifestPath, BuildManifestSHA256: rec.Build.BuildManifestSHA256,
		BuiltAt: rec.Build.BuiltAt, BuildPerformed: performed, Deployed: false,
		Selection: selection, Note: buildNote(),
	}, nil
}

// BuildGeneration performs one real local build for a planned generation.
// Re-invoking on an already built generation is idempotent and does not
// compile again. It never calls C2 and never starts the resulting binary.
func (e *Engine) BuildGeneration(ctx context.Context, generationID string) (BuildOutcome, error) {
	if generationID == "" {
		return BuildOutcome{}, errors.New("build: generation id is required")
	}
	s, err := e.LoadVerifiedState()
	if err != nil {
		return BuildOutcome{}, err
	}
	stop, err := e.stopPresent()
	if err != nil {
		return BuildOutcome{}, err
	}
	if err := e.governor.CheckControl(ControlState{Halted: s.Halted, HaltReason: s.HaltReason, StopFilePresent: stop}); err != nil {
		return BuildOutcome{}, err
	}
	idx := -1
	for i := range s.Generations {
		if s.Generations[i].Genotype.GenerationID == generationID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return BuildOutcome{}, fmt.Errorf("build: unknown generation %q", generationID)
	}
	rec := s.Generations[idx]
	if rec.Build != nil {
		return outcomeFromRecord(rec, false, nil)
	}
	if rec.Status == StatusBaseline {
		return BuildOutcome{}, errors.New("build: baseline is the control descriptor, not a buildable generation")
	}
	if rec.Status != StatusPlanned {
		return BuildOutcome{}, fmt.Errorf("build: generation %s is %s and cannot be built", generationID, rec.Status)
	}
	gt := rec.Genotype.Normalize()
	if err := e.governor.CheckGenotype(gt); err != nil {
		return BuildOutcome{}, err
	}
	if gt.BaseVariant == VariantFull && len(gt.BuildTags) != 0 {
		return BuildOutcome{}, errors.New("build: full variant must not carry tags")
	}
	tags := ""
	switch gt.BaseVariant {
	case VariantCore:
		tags = TagAtomicCore
	case VariantStressOnly:
		tags = TagStressOnly
	}
	now := e.now().UTC()
	ctx2, cancel := context.WithTimeout(ctxOrBackground(ctx), time.Duration(e.cfg.Build.TimeoutSeconds)*time.Second)
	defer cancel()
	built, err := e.compileGeneration(ctx2, s, idx, tags, now)
	if err != nil {
		return BuildOutcome{}, err
	}
	out, err := outcomeFromRecord(built, true, nil)
	if err != nil {
		return BuildOutcome{}, err
	}
	return out, nil
}

func ctxOrBackground(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func (e *Engine) compileGeneration(ctx context.Context, s *State, idx int, tags string, now time.Time) (GenerationRecord, error) {
	rec := s.Generations[idx]
	gt := rec.Genotype.Normalize()
	if e.cfg.Build.Validate() != nil {
		return GenerationRecord{}, e.cfg.Build.Validate()
	}
	sourceRoot := e.cfg.Build.SourceRoot
	if abs, err := filepath.Abs(sourceRoot); err == nil {
		sourceRoot = abs
	}
	credPath := e.cfg.Build.CredentialsFile
	if !filepath.IsAbs(credPath) {
		credPath = filepath.Join(sourceRoot, credPath)
	}
	creds, err := loadAgentBuildCredentials(credPath)
	if err != nil {
		return GenerationRecord{}, err
	}
	nonce, err := randomHex(6)
	if err != nil {
		return GenerationRecord{}, err
	}
	seq, err := randomHex(4)
	if err != nil {
		return GenerationRecord{}, err
	}
	buildTag := gt.EffectiveBuildTag()
	effectiveVersion := e.cfg.Build.BaseVersion + gt.VersionSuffix
	if !safeVersionValue.MatchString(effectiveVersion) || len(effectiveVersion) > 128 {
		return GenerationRecord{}, errors.New("build: effective version is unsafe")
	}
	if !buildTagPattern.MatchString(buildTag) {
		return GenerationRecord{}, errors.New("build: effective build tag is unsafe")
	}
	if gt.HeartbeatSeconds <= 0 {
		return GenerationRecord{}, errors.New("build: invalid heartbeat")
	}
	rootAbs, err := filepath.Abs(e.root)
	if err != nil {
		return GenerationRecord{}, fmt.Errorf("build: resolve root: %w", err)
	}
	buildDir := filepath.Join(rootAbs, "builds", gt.GenerationID)
	if err := os.MkdirAll(buildDir, 0o755); err != nil {
		return GenerationRecord{}, fmt.Errorf("build: create output directory: %w", err)
	}
	artifactName := fmt.Sprintf("agent-%s-%s-%s", buildArtifactLabel(gt.GenerationID), gt.BaseVariant, nonce)
	finalPath := filepath.Join(buildDir, artifactName)
	stagingPath := filepath.Join(buildDir, ".staging-"+seq)
	if _, err := os.Lstat(finalPath); err == nil {
		return GenerationRecord{}, errors.New("build: artifact output already exists")
	} else if !os.IsNotExist(err) {
		return GenerationRecord{}, fmt.Errorf("build: inspect output: %w", err)
	}
	// The ldflags string exists only in memory and in the Go child process.
	ldflags := fmt.Sprintf("-s -w -X main.defaultC2=%s -X main.defaultEnrollID=%s -X main.defaultEnrollToken=%s -X main.defaultPin=%s -X main.buildTag=%s -X main.defaultVersion=%s -X main.defaultAgentIDPrefix=%s -X main.defaultHeartbeat=%ds -X main.defaultLogLevel=%s",
		e.cfg.Build.C2Address, creds.enrollID, creds.enrollToken, creds.pin, buildTag, effectiveVersion, gt.AgentIDPrefix, gt.HeartbeatSeconds, gt.LogLevel)
	spec := goBuildSpec{
		GoBinary: e.cfg.Build.GoBinary, GOROOT: e.cfg.Build.GOROOT, SourceRoot: sourceRoot,
		Target: e.cfg.Build.TargetPackage, Output: stagingPath, Tags: tags, LDFlags: ldflags,
		Secrets: []string{creds.enrollToken, creds.enrollID, creds.pin, ldflags},
	}
	cleanupStaging := func() { _ = os.Remove(stagingPath) }
	if err := e.runBuild(ctx, spec); err != nil {
		cleanupStaging()
		return GenerationRecord{}, err
	}
	inspected, err := inspectArtifact(stagingPath)
	if err != nil {
		cleanupStaging()
		return GenerationRecord{}, err
	}
	if !inspected.Static {
		cleanupStaging()
		return GenerationRecord{}, errors.New("build: artifact is not static (PT_INTERP or PT_DYNAMIC present); refusing to record")
	}
	if err := os.Rename(stagingPath, finalPath); err != nil {
		cleanupStaging()
		return GenerationRecord{}, fmt.Errorf("build: finalize artifact: %w", err)
	}
	artifact := ArtifactInfo{
		Filename: artifactName, Path: filepath.ToSlash(filepath.Join("builds", gt.GenerationID, artifactName)),
		SHA256: inspected.SHA256, Size: inspected.Size, GOOS: inspected.GOOS, GOARCH: inspected.GOARCH,
		Format: inspected.Format, Static: inspected.Static,
	}
	m, _, _, err := newBuildManifest(gt, e.cfg.Build, runtime.Version(), artifact, now)
	if err != nil {
		_ = os.Remove(finalPath)
		return GenerationRecord{}, err
	}
	stored, _, err := writeBuildManifest(rootAbs, m)
	if err != nil {
		_ = os.Remove(finalPath)
		return GenerationRecord{}, err
	}
	rec.Status = StatusBuilt
	rec.Build = &BuildRecord{
		Artifact: artifact, EffectiveBuildTag: m.EffectiveBuildTag, EffectiveVersion: m.EffectiveVersion,
		BaseVersion: m.BaseVersion, BuildManifestPath: stored.Path, BuildManifestSHA256: stored.SHA256,
		Toolchain: m.Toolchain, BuiltAt: m.BuiltAt,
	}
	s.Generations[idx] = rec
	s.UpdatedAt = formatNow(now)
	if err := SaveState(e.root, s); err != nil {
		return GenerationRecord{}, err
	}
	return rec, nil
}

// runGoBuild is an Engine field injected by tests; the zero value is nil and
// resolves to the real executeGoBuild function.
func (e *Engine) runBuild(ctx context.Context, spec goBuildSpec) error {
	if e.goRunner != nil {
		return e.goRunner(ctx, spec)
	}
	return executeGoBuild(ctx, spec)
}

// verifyBuildRecords re-hashes every recorded artifact and build manifest and
// checks that the plan genotype, build manifest and state all agree. It is
// called by LoadVerifiedState (normal planning paths), not by the emergency
// local controls.
func (e *Engine) verifyBuildRecords(s *State) error {
	for _, rec := range s.Generations {
		if rec.Build == nil {
			continue
		}
		gt := rec.Genotype.Normalize()
		b := rec.Build
		if err := validateBuildRecord(gt, b); err != nil {
			return fmt.Errorf("evolution: build integrity for %s: %w", gt.GenerationID, err)
		}
		bm, err := verifyBuildManifest(e.root, b.BuildManifestPath, b.BuildManifestSHA256)
		if err != nil {
			return fmt.Errorf("evolution: build integrity for %s: %w", gt.GenerationID, err)
		}
		if bm.GenerationID != gt.GenerationID || bm.Ordinal != gt.Ordinal || bm.Mode != BuildModeRealLocal ||
			bm.EffectiveBuildTag != b.EffectiveBuildTag || bm.EffectiveVersion != b.EffectiveVersion ||
			bm.BaseVersion != b.BaseVersion || bm.Toolchain != b.Toolchain || bm.BuiltAt != b.BuiltAt ||
			bm.Artifact != b.Artifact {
			return fmt.Errorf("evolution: build integrity for %s: state and build manifest disagree", gt.GenerationID)
		}
		stateGenotype, err := gt.CanonicalJSON()
		if err != nil {
			return err
		}
		manifestGenotype, err := bm.Genotype.CanonicalJSON()
		if err != nil {
			return err
		}
		if !bytes.Equal(stateGenotype, manifestGenotype) {
			return fmt.Errorf("evolution: build integrity for %s: genotype mismatch", gt.GenerationID)
		}
		artifactPath := filepath.Join(e.root, filepath.FromSlash(b.Artifact.Path))
		inspected, err := inspectArtifact(artifactPath)
		if err != nil {
			return fmt.Errorf("evolution: build integrity for %s: %w", gt.GenerationID, err)
		}
		if inspected.SHA256 != b.Artifact.SHA256 || inspected.Size != b.Artifact.Size ||
			inspected.Format != b.Artifact.Format || inspected.Static != b.Artifact.Static ||
			inspected.GOOS != b.Artifact.GOOS || inspected.GOARCH != b.Artifact.GOARCH {
			return fmt.Errorf("evolution: build integrity for %s: artifact bytes disagree with state", gt.GenerationID)
		}
	}
	return nil
}

// BuildVariant is the explicit factory path: it materializes a fresh
// evo-build-gNNNN genotype of the requested approved variant, writes its
// immutable plan manifest, then compiles it once locally. It does not invoke
// the selector and never contacts C2. Use TickAndBuild for selector-driven
// manufacturing.
func (e *Engine) BuildVariant(ctx context.Context, variant string) (BuildOutcome, error) {
	if variant != VariantFull && variant != VariantCore && variant != VariantStressOnly {
		return BuildOutcome{}, fmt.Errorf("build: variant %q is not in {full,core,stressonly}", variant)
	}
	s, err := e.LoadVerifiedState()
	if err != nil {
		return BuildOutcome{}, err
	}
	stop, err := e.stopPresent()
	if err != nil {
		return BuildOutcome{}, err
	}
	if err := e.governor.CheckControl(ControlState{Halted: s.Halted, HaltReason: s.HaltReason, StopFilePresent: stop}); err != nil {
		return BuildOutcome{}, err
	}
	if len(s.Generations) >= e.cfg.Policy.MaxGenerations {
		return BuildOutcome{}, fmt.Errorf("governor: generation budget exhausted (%d/%d)", len(s.Generations), e.cfg.Policy.MaxGenerations)
	}
	now := e.now().UTC()
	ordinal := s.NextOrdinal
	suffix, err := randomHex(4)
	if err != nil {
		return BuildOutcome{}, err
	}
	marker := fmt.Sprintf("evo-build-g%04d-%s", ordinal, suffix)
	gt, mutation, err := BuildGenotype(ordinal, variant, e.cfg.Policy.MaxAgentsPerGeneration, marker)
	if err != nil {
		return BuildOutcome{}, err
	}
	if err := e.governor.CheckNewGeneration(gt, s.Generations); err != nil {
		return BuildOutcome{}, err
	}
	m, _, _, err := NewManifest(gt, mutation, now)
	if err != nil {
		return BuildOutcome{}, err
	}
	stored, err := WriteImmutableManifest(e.root, m)
	if err != nil {
		return BuildOutcome{}, err
	}
	s.Generations = append(s.Generations, newGenerationRecord(gt, StatusPlanned, mutation, stored, now))
	idx := len(s.Generations) - 1
	s.NextOrdinal = ordinal + 1
	s.UpdatedAt = formatNow(now)
	if err := SaveState(e.root, s); err != nil {
		return BuildOutcome{}, err
	}
	tags := ""
	switch variant {
	case VariantCore:
		tags = TagAtomicCore
	case VariantStressOnly:
		tags = TagStressOnly
	}
	ctx2, cancel := context.WithTimeout(ctxOrBackground(ctx), time.Duration(e.cfg.Build.TimeoutSeconds)*time.Second)
	defer cancel()
	built, err := e.compileGeneration(ctx2, s, idx, tags, now)
	if err != nil {
		return BuildOutcome{}, fmt.Errorf("build: generation %s planned but not built: %w", gt.GenerationID, err)
	}
	return outcomeFromRecord(built, true, nil)
}

// TickAndBuild runs the ordinary selector tick and, if it produced a planned
// recommendation other than the baseline, compiles that selected generation
// exactly once. A halted/STOP-blocked tick returns its plan with no build.
func (e *Engine) TickAndBuild(ctx context.Context, opts TickOptions) (TickPlan, *BuildOutcome, error) {
	plan, err := e.Tick(ctx, opts)
	if err != nil {
		return TickPlan{}, nil, err
	}
	if plan.Status != PlanStatusPlanned {
		return plan, nil, nil
	}
	if plan.SelectedGenerationID == "" || plan.SelectedGenerationID == "evo-g0000" {
		return plan, nil, errors.New("build: selector chose the baseline control descriptor; nothing to compile")
	}
	outcome, err := e.BuildGeneration(ctx, plan.SelectedGenerationID)
	if err != nil {
		return plan, nil, err
	}
	if plan.Selection != nil {
		sel := *plan.Selection
		outcome.Selection = &sel
	}
	return plan, &outcome, nil
}

func buildArtifactLabel(generationID string) string {
	if strings.HasPrefix(generationID, "evo-build-") {
		return generationID
	}
	return "evo-build-" + strings.TrimPrefix(generationID, "evo-")
}
