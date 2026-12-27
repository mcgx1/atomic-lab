package main

import (
	"context"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"atomic-lab/internal/propagation"
	"atomic-lab/internal/propagatorrpc"
)

var autoDefaultPorts = []int{21, 22, 23, 80, 443, 8009, 9999, 10000, 6379, 2375, 8080, 8443, 8888, 2222}

func protocolForPort(port int) string {
	switch port {
	case 21:
		return "ftp"
	case 22, 2222:
		return "ssh"
	case 23:
		return "telnet"
	case 443, 8443, 10000:
		return "https"
	case 8009:
		return "ajp"
	case 9999, 6379:
		return "tcp"
	default:
		return "http"
	}
}

type autoCandidate struct {
	target propagatorrpc.TargetDTO
}

// probeLiveTargets performs bounded TCP connect probes within the worker's
// lab scope and returns reachable targets with a protocol inferred from port.
func probeLiveTargets(ctx context.Context, scope *propagation.Scope, job *propagatorrpc.Job, conc int, timeout time.Duration) (live []propagatorrpc.TargetDTO, probed int, err error) {
	if conc <= 0 {
		conc = 16
	}
	if timeout <= 0 {
		timeout = 400 * time.Millisecond
	}
	var candidates []propagatorrpc.TargetDTO
	if len(job.Targets) > 0 {
		for _, t := range job.Targets {
			proto := t.Protocol
			if proto == "" || proto == "tcp" {
				proto = protocolForPort(t.Port)
			}
			pt := propagation.Target{Address: t.Address, Port: t.Port, Protocol: proto}
			if scope != nil {
				if err := scope.Check(pt); err != nil {
					continue
				}
			}
			candidates = append(candidates, propagatorrpc.TargetDTO{Address: t.Address, Port: t.Port, Protocol: proto})
		}
	} else if len(job.CIDRs) > 0 {
		ports := job.Ports
		if len(ports) == 0 {
			ports = autoDefaultPorts
		}
		expanded, err := propagation.ExpandTargets(job.CIDRs, ports, "tcp", scope, 8192)
		if err != nil {
			return nil, 0, err
		}
		for _, t := range expanded {
			candidates = append(candidates, propagatorrpc.TargetDTO{Address: t.Address, Port: t.Port, Protocol: protocolForPort(t.Port)})
		}
	}
	probed = len(candidates)
	if len(candidates) == 0 {
		return nil, 0, nil
	}
	sem := make(chan struct{}, conc)
	var mu sync.Mutex
	var wg sync.WaitGroup
	d := net.Dialer{Timeout: timeout}
	for _, c := range candidates {
		c := c
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			addr := net.JoinHostPort(c.Address, strconv.Itoa(c.Port))
			conn, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				return
			}
			_ = conn.Close()
			mu.Lock()
			live = append(live, c)
			mu.Unlock()
		}()
	}
	wg.Wait()
	sort.Slice(live, func(i, j int) bool {
		if live[i].Address != live[j].Address {
			return live[i].Address < live[j].Address
		}
		return live[i].Port < live[j].Port
	})
	return live, probed, nil
}

// runAutoJob is the lab autopilot: TCP probe -> exploit plugin enumeration
// (all plugins unless plugin_ids given) -> optional credential propagation.
// Exploitation still requires job.CheckOnly=false; the default remains safe.
func runAutoJob(ctx context.Context, prop *propagation.Propagator, job *propagatorrpc.Job, creds []propagation.Credential, artifact *propagation.Artifact, conc int, timeout time.Duration) ([]propagatorrpc.TargetResult, []propagatorrpc.FindingReport, map[string]int) {
	stats := map[string]int{}
	probeConc := conc
	if probeConc <= 0 {
		probeConc = 16
	}
	live, probed, probeErr := probeLiveTargets(ctx, prop.Scope, job, probeConc, 400*time.Millisecond)
	stats["auto_probed"] = probed
	if probeErr != nil {
		stats["error"] = 1
		stats["expand_error"] = 1
		return nil, nil, stats
	}
	stats["open_ports"] = len(live)
	if len(live) == 0 {
		stats["no_open_ports"] = 1
		return nil, nil, stats
	}
	liveJob := *job
	liveJob.Targets = live
	liveJob.Protocol = ""
	results, findings, expStats := runExploitJob(ctx, prop.Scope, &liveJob, artifact, conc, timeout)
	for k, v := range expStats {
		stats[k] += v
	}
	// Credential propagation is an active login attempt that may upload and
	// execute an artifact. CheckOnly jobs must never reach this stage: the
	// default "probe + verify" mode is strictly read-only. Only an explicit
	// CheckOnly=false job may attempt credentials/delivery.
	if len(creds) > 0 && !job.CheckOnly {
		var credTargets []propagation.Target
		for _, t := range live {
			proto := t.Protocol
			if proto == "" || strings.EqualFold(proto, "tcp") {
				proto = protocolForPort(t.Port)
			}
			if strings.EqualFold(proto, "ssh") || strings.EqualFold(proto, "telnet") {
				credTargets = append(credTargets, propagation.Target{Address: t.Address, Port: t.Port, Protocol: proto})
			}
		}
		if len(credTargets) > 0 {
			rep := prop.RunJob(ctx, propagation.JobSpec{
				JobID: job.ID, Targets: credTargets, Credentials: creds, Artifact: artifact,
				RemotePath: job.RemotePath, Concurrency: conc, PerTargetTimeout: timeout,
			})
			for k, v := range rep.Counts {
				stats[k] += v
			}
			for _, r := range rep.Results {
				if r.Target.Address == "" {
					continue
				}
				results = append(results, propagatorrpc.TargetResult{
					Address: r.Target.Address, Port: r.Target.Port, Protocol: r.Protocol, Status: r.Status,
					CredentialID: r.CredentialID, RemotePath: r.RemotePath, Error: r.Error, ElapsedMs: r.ElapsedMs,
				})
			}
		}
	}
	return results, findings, stats
}
