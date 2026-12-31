// Command stress is the Atomic-Lab multi-vector load generator CLI. It refuses
// to run without an explicit allowed-CIDR scope and is intended only for
// isolated lab targets.
//
//	stress -vector udp -targets 127.0.0.1:9000 -allowed-cidrs 127.0.0.0/8 -concurrency 8 -duration 5s -max-requests 5000
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"atomic-lab/internal/propagation"
	"atomic-lab/internal/stress"
)

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func main() {
	vector := flag.String("vector", "http", "http|udp|tcp|syn|slowloris|slowpost|dnsq|teamspeak|raknet|raknet-handshake|openvpn|vse")
	targets := flag.String("targets", "", "comma-separated ip:port targets (all non-http vectors)")
	urls := flag.String("urls", "", "comma-separated http(s) URLs (http)")
	allowed := flag.String("allowed-cidrs", "", "comma-separated allowed CIDRs (required; fail closed)")
	protected := flag.String("protected-ips", "", "comma-separated protected IPs to exclude")
	concurrency := flag.Int("concurrency", 16, "workers/connections (1..256)")
	duration := flag.Duration("duration", 10*time.Second, "run duration (max 5m)")
	maxReq := flag.Int64("max-requests", 100000, "max attempts (packets/connections/requests)")
	payloadSize := flag.Int("payload-size", 512, "UDP/TCP payload bytes or HTTP body bytes; slowpost uses 1..256 as the dribble chunk; protocol vectors use a fixed wire shape and only accept 0 or 1472 at most")
	method := flag.String("method", "GET", "HTTP method for http vector")
	randomize := flag.Bool("randomize", true, "randomize HTTP headers")
	rate := flag.Int("rate", 0, "total attempts per second (0 = unlimited)")
	timeout := flag.Duration("timeout", 3*time.Second, "per-operation timeout")
	keepAlive := flag.Bool("keep-alive", false, "HTTP: request keep-alive and drain bodies to reuse connections")
	noCache := flag.Bool("no-cache", false, "HTTP: send Cache-Control/Pragma no-cache headers")
	validateResponse := flag.Bool("validate-response", false, "protocol vectors: send one probe first and require a matching protocol response")
	responseTimeout := flag.Duration("response-timeout", 0, "protocol response validation timeout (0 = use -timeout)")
	flag.Parse()

	scope, err := propagation.NewScope(splitList(*allowed), splitList(*protected))
	if err != nil {
		fmt.Fprintln(os.Stderr, "stress:", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	stats, err := stress.RunVector(ctx, stress.VectorConfig{
		Vector: *vector, Targets: splitList(*targets), URLs: splitList(*urls), Scope: scope,
		Concurrency: *concurrency, Duration: *duration, MaxRequests: *maxReq, Timeout: *timeout,
		PayloadSize: *payloadSize, Method: *method, Randomize: *randomize, RateLimit: *rate,
		KeepAlive: *keepAlive, NoCache: *noCache, ValidateResponse: *validateResponse, ResponseTimeout: *responseTimeout,
	})
	out, _ := json.MarshalIndent(stats, "", "  ")
	fmt.Println(string(out))
	if err != nil {
		fmt.Fprintln(os.Stderr, "stress:", err)
		os.Exit(1)
	}
}
