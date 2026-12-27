// Command propagator runs one isolated-lab propagation job using the
// SSH/Telnet weak-credential connectors. This is the standalone precursor to
// the C2-connected propagator worker (lease/heartbeat/report integration).
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"atomic-lab/internal/propagation"
	"atomic-lab/internal/vault"
)

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func main() {
	targetsFlag := flag.String("targets", "", "comma-separated host:port targets")
	cidrFlag := flag.String("cidr", "", "comma-separated IPv4 CIDRs (lab only)")
	portsFlag := flag.String("ports", "", "comma-separated ports for -cidr (default: protocol default)")
	protocol := flag.String("protocol", "ssh", "protocol for -cidr or bare targets: ssh or telnet")
	allowedFlag := flag.String("allowed-cidrs", "", "REQUIRED allow-list of CIDRs (fail closed if empty)")
	protectedFlag := flag.String("protected-ips", "", "comma-separated protected IPs to exclude")
	username := flag.String("username", "", "lab username")
	password := flag.String("password", os.Getenv("ATOMIC_LAB_PASSWORD"), "lab password (or env ATOMIC_LAB_PASSWORD)")
	profileFile := flag.String("profile", "", "optional encrypted credential profile JSON (requires -vault-key or ATOMIC_VAULT_KEY)")
	vaultKey := flag.String("vault-key", "secrets/vault.key", "vault master key file when -profile is used")
	artifactPath := flag.String("artifact", "", "optional artifact file to upload/verify/start")
	remotePath := flag.String("remote-path", "", "optional remote path (default random /tmp/.atomic-<hex>)")
	jobID := flag.String("job-id", "lab-job", "job identifier")
	concurrency := flag.Int("concurrency", 4, "concurrent targets")
	perTargetTimeout := flag.Duration("per-target-timeout", 30*time.Second, "timeout per target")
	flag.Parse()

	if strings.TrimSpace(*allowedFlag) == "" {
		fmt.Fprintln(os.Stderr, "error: -allowed-cidrs is required (fail-closed, lab use only)")
		os.Exit(2)
	}
	scope, err := propagation.NewScope(splitCSV(*allowedFlag), splitCSV(*protectedFlag))
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	var targets []propagation.Target
	for _, raw := range splitCSV(*targetsFlag) {
		if host, portStr, err := net.SplitHostPort(raw); err == nil {
			p, err := strconv.Atoi(portStr)
			if err != nil || p < 1 || p > 65535 {
				fmt.Fprintf(os.Stderr, "invalid target %q\n", raw)
				os.Exit(2)
			}
			targets = append(targets, propagation.Target{Address: host, Port: p, Protocol: *protocol})
		} else {
			p := propagation.DefaultPort(*protocol)
			if p == 0 {
				fmt.Fprintf(os.Stderr, "invalid target %q (expected host:port)\n", raw)
				os.Exit(2)
			}
			targets = append(targets, propagation.Target{Address: raw, Port: p, Protocol: *protocol})
		}
	}
	var ports []int
	for _, raw := range splitCSV(*portsFlag) {
		p, err := strconv.Atoi(raw)
		if err != nil || p < 1 || p > 65535 {
			fmt.Fprintf(os.Stderr, "invalid port %q\n", raw)
			os.Exit(2)
		}
		ports = append(ports, p)
	}
	var artifact *propagation.Artifact
	if strings.TrimSpace(*artifactPath) != "" {
		a, err := propagation.LoadArtifact(*artifactPath, "lab-artifact", "", "linux", "")
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
		artifact = &a
	}
	engine := propagation.NewEngine(scope, nil)
	prop := propagation.NewPropagator(scope, engine, nil)
	var credentials []propagation.Credential
	if strings.TrimSpace(*profileFile) != "" {
		v, err := vault.LoadFromEnvOrFile("ATOMIC_VAULT_KEY", *vaultKey)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
		credentials, err = propagation.LoadCredentialProfile(v, *profileFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
	} else {
		if *username == "" || *password == "" {
			fmt.Fprintln(os.Stderr, "error: provide -profile or -username and -password (or ATOMIC_LAB_PASSWORD)")
			os.Exit(2)
		}
		credentials = []propagation.Credential{{ID: "lab-cred", Profile: "lab", Username: *username, Password: *password}}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(len(targets)+len(ports)+1)*(*perTargetTimeout))
	defer cancel()
	report := prop.RunJob(ctx, propagation.JobSpec{
		JobID:   *jobID,
		Targets: targets, CIDRs: splitCSV(*cidrFlag), Ports: ports, Protocol: *protocol,
		Credentials: credentials,
		Artifact:    artifact, RemotePath: *remotePath, Concurrency: *concurrency, PerTargetTimeout: *perTargetTimeout,
	})
	for _, r := range report.Results {
		fmt.Printf("target=%s:%d protocol=%s status=%s cred=%s elapsed_ms=%d", r.Target.Address, r.Target.Port, r.Protocol, r.Status, r.CredentialID, r.ElapsedMs)
		if r.RemotePath != "" {
			fmt.Printf(" remote_path=%s", r.RemotePath)
		}
		if r.Error != "" {
			fmt.Printf(" error=%q", r.Error)
		}
		fmt.Println()
	}
	fmt.Printf("summary: total=%d counts=%v elapsed=%s\n", report.Total, report.Counts, report.FinishedAt.Sub(report.StartedAt).Round(time.Millisecond))
}
