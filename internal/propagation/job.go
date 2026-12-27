package propagation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"sync"
	"time"
)

// JobSpec describes one lab propagation run.
type JobSpec struct {
	JobID            string
	Targets          []Target
	CIDRs            []string
	Ports            []int
	Protocol         string // used with CIDRs when Target.Protocol is empty
	Credentials      []Credential
	Artifact         *Artifact // nil = login only (no upload/start)
	RemotePath       string    // empty = random /tmp/.atomic-<hex> per target
	Concurrency      int
	PerTargetTimeout time.Duration
	// CredentialPolicy bounds and paces credential attempts per target. The
	// zero value preserves the historical try-all-in-order behaviour. When it
	// is zero, RunJob falls back to Propagator.CredentialPolicy.
	CredentialPolicy CredentialPolicy
	OnlineCheck      func(ctx context.Context, t Target) bool
}

// TargetResult is the outcome for one target.
type TargetResult struct {
	Target       Target `json:"target"`
	Status       string `json:"status"` // login_ok, delivered, online, auth_failed, locked_out, unreachable, timeout, out_of_scope, unsupported, delivery_failed, error
	Protocol     string `json:"protocol,omitempty"`
	CredentialID string `json:"credential_id,omitempty"`
	RemotePath   string `json:"remote_path,omitempty"`
	Error        string `json:"error,omitempty"`
	ElapsedMs    int64  `json:"elapsed_ms"`
}

// JobReport is the aggregate result of a job.
type JobReport struct {
	JobID      string         `json:"job_id"`
	StartedAt  time.Time      `json:"started_at"`
	FinishedAt time.Time      `json:"finished_at"`
	Total      int            `json:"total"`
	Counts     map[string]int `json:"counts"`
	Results    []TargetResult `json:"results"`
}

// ExpandTargets expands IPv4 CIDRs into targets within scope. Network and
// broadcast addresses are skipped for prefixes shorter than /31.
func ExpandTargets(cidrs []string, ports []int, protocol string, scope *Scope, maxTargets int) ([]Target, error) {
	if maxTargets <= 0 {
		maxTargets = 4096
	}
	if len(cidrs) == 0 {
		return nil, errors.New("propagation: no CIDRs supplied")
	}
	if len(ports) == 0 {
		p := DefaultPort(protocol)
		if p == 0 {
			return nil, errors.New("propagation: no ports supplied")
		}
		ports = []int{p}
	}
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("propagation: invalid port %d", p)
		}
	}
	seen := make(map[string]bool)
	var out []Target
	for _, raw := range cidrs {
		ip, ipnet, err := net.ParseCIDR(raw)
		if err != nil || ip.To4() == nil {
			return nil, fmt.Errorf("propagation: invalid IPv4 CIDR %q", raw)
		}
		baseIP := ipnet.IP.To4()
		base := uint32(baseIP[0])<<24 | uint32(baseIP[1])<<16 | uint32(baseIP[2])<<8 | uint32(baseIP[3])
		ones, bits := ipnet.Mask.Size()
		if bits != 32 {
			return nil, fmt.Errorf("propagation: only IPv4 CIDR supported: %q", raw)
		}
		count := uint64(1) << uint(32-ones)
		if count*uint64(len(ports)) > uint64(maxTargets) {
			return nil, fmt.Errorf("propagation: CIDR %q expands to %d targets (max %d)", raw, count*uint64(len(ports)), maxTargets)
		}
		for i := uint64(0); i < count; i++ {
			if ones < 31 && (i == 0 || i == count-1) {
				continue // network / broadcast
			}
			v := base + uint32(i)
			addr := net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).String()
			if scope != nil && !scope.Contains(net.ParseIP(addr)) {
				continue
			}
			for _, port := range ports {
				key := net.JoinHostPort(addr, fmt.Sprint(port))
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, Target{Address: addr, Port: port, Protocol: protocol})
				if len(out) > maxTargets {
					return nil, fmt.Errorf("propagation: target list exceeds max %d", maxTargets)
				}
			}
		}
	}
	return out, nil
}

// Propagator runs propagation jobs.
type Propagator struct {
	Scope  *Scope
	Engine *Engine
	Logger *slog.Logger
	// CredentialPolicy is the default policy for jobs whose JobSpec carries
	// the zero policy. Workers set it from their startup flags so job modes
	// that build their own JobSpec (e.g. auto) still honour worker defaults.
	CredentialPolicy CredentialPolicy
}

// NewPropagator builds a propagator; Engine is initialized from scope when nil.
func NewPropagator(scope *Scope, engine *Engine, logger *slog.Logger) *Propagator {
	if logger == nil {
		logger = slog.Default()
	}
	if engine == nil {
		engine = NewEngine(scope, logger)
	}
	return &Propagator{Scope: scope, Engine: engine, Logger: logger}
}

func statusForError(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrOutOfScope):
		return "out_of_scope"
	case errors.Is(err, ErrTargetLocked):
		return "locked_out"
	case errors.Is(err, ErrAuthFailed):
		return "auth_failed"
	case errors.Is(err, ErrTimeout):
		return "timeout"
	case errors.Is(err, ErrUnreachable):
		return "unreachable"
	case errors.Is(err, ErrUnsupportedProtocol):
		return "unsupported"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		return "error"
	}
}

func (p *Propagator) processTarget(parent context.Context, spec JobSpec, target Target) TargetResult {
	start := time.Now()
	res := TargetResult{Target: target, Protocol: InferProtocol(target)}
	if res.Protocol != "" && target.Protocol == "" {
		res.Target.Protocol = res.Protocol
	}
	timeout := spec.PerTargetTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	if p.Scope != nil {
		if err := p.Scope.Check(target); err != nil {
			res.Status = "out_of_scope"
			res.Error = err.Error()
			res.ElapsedMs = time.Since(start).Milliseconds()
			return res
		}
	}
	policy := spec.CredentialPolicy
	if policy.IsZero() {
		policy = p.CredentialPolicy
	}
	outcome, err := p.Engine.TryCredentialsWithPolicy(ctx, target, spec.Credentials, policy)
	if err != nil {
		res.Status = statusForError(err)
		res.Error = err.Error()
		res.ElapsedMs = time.Since(start).Milliseconds()
		return res
	}
	defer outcome.Close()
	res.Protocol = outcome.Protocol
	res.CredentialID = outcome.Credential.ID
	if spec.Artifact == nil {
		res.Status = "login_ok"
		res.ElapsedMs = time.Since(start).Milliseconds()
		return res
	}
	dr, derr := Deliver(ctx, outcome.Executor, *spec.Artifact, spec.RemotePath, 0o700)
	if derr != nil {
		res.Status = "delivery_failed"
		res.Error = derr.Error()
		res.ElapsedMs = time.Since(start).Milliseconds()
		return res
	}
	res.RemotePath = dr.Path
	status := "delivered"
	if spec.OnlineCheck != nil {
		if spec.OnlineCheck(ctx, target) {
			status = "online"
		} else {
			status = "delivered_no_callback"
		}
	}
	res.Status = status
	res.ElapsedMs = time.Since(start).Milliseconds()
	return res
}

// RunJob executes targets with a bounded worker pool and returns a report.
// It never logs or reports credential passwords.
func (p *Propagator) RunJob(ctx context.Context, spec JobSpec) *JobReport {
	started := time.Now()
	report := &JobReport{JobID: spec.JobID, StartedAt: started, Counts: make(map[string]int)}
	targets := append([]Target(nil), spec.Targets...)
	if len(targets) == 0 && len(spec.CIDRs) > 0 {
		expanded, err := ExpandTargets(spec.CIDRs, spec.Ports, spec.Protocol, p.Scope, 4096)
		if err != nil {
			report.FinishedAt = time.Now()
			report.Counts["error"] = 1
			report.Results = append(report.Results, TargetResult{Status: "error", Error: err.Error()})
			return report
		}
		targets = expanded
	}
	report.Total = len(targets)
	if len(targets) == 0 {
		report.FinishedAt = time.Now()
		return report
	}
	conc := spec.Concurrency
	if conc <= 0 {
		conc = 4
	}
	if conc > len(targets) {
		conc = len(targets)
	}
	jobs := make(chan Target)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				if ctx.Err() != nil {
					// Account for targets that were queued but not started so
					// report.Total equals the sum of status counts even on cancel.
					mu.Lock()
					report.Results = append(report.Results, TargetResult{
						Target: target, Protocol: InferProtocol(target), Status: "timeout",
						Error: "job cancelled before target started: " + ctx.Err().Error(),
					})
					report.Counts["timeout"]++
					mu.Unlock()
					continue
				}
				r := p.processTarget(ctx, spec, target)
				mu.Lock()
				report.Results = append(report.Results, r)
				report.Counts[r.Status]++
				mu.Unlock()
			}
		}()
	}
	for _, t := range targets {
		jobs <- t
	}
	close(jobs)
	wg.Wait()
	sort.Slice(report.Results, func(i, j int) bool {
		if report.Results[i].Target.Address != report.Results[j].Target.Address {
			return report.Results[i].Target.Address < report.Results[j].Target.Address
		}
		return report.Results[i].Target.Port < report.Results[j].Target.Port
	})
	report.FinishedAt = time.Now()
	return report
}
