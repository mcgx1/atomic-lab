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
	vector := flag.String("vector", "http", "http|http2|h2-rapid-reset|h2-continuation|h2-settings|h2-ping|h2-empty-data|udp|tcp|syn|ack|slowloris|slowpost|slowpost-chunked|slowread|dnsq|tls-handshake|teamspeak|raknet|raknet-handshake|openvpn|vse")
	targets := flag.String("targets", "", "comma-separated ip:port targets (all non-URL vectors)")
	urls := flag.String("urls", "", "comma-separated URLs (http; http:// URLs for slowread; http2/h2-* per h2-mode)")
	allowed := flag.String("allowed-cidrs", "", "comma-separated allowed CIDRs (required; fail closed)")
	protected := flag.String("protected-ips", "", "comma-separated protected IPs to exclude")
	concurrency := flag.Int("concurrency", 16, "workers/connections (1..256)")
	duration := flag.Duration("duration", 10*time.Second, "run duration (max 5m)")
	maxReq := flag.Int64("max-requests", 100000, "max attempts (packets/connections/requests)")
	payloadSize := flag.Int("payload-size", 0, "per-vector payload budget (0 = vector default: UDP 512, HTTP body 0, slowpost chunk 1, DNS label budget 24; TCP stream 0->512)")
	method := flag.String("method", "GET", "HTTP method for http vector")
	randomize := flag.Bool("randomize", false, "randomize HTTP headers")
	rate := flag.Int("rate", 0, "total wire events per second (0 = safe default 100/s; explicit 1..1000000)")
	timeout := flag.Duration("timeout", 3*time.Second, "per-operation timeout")
	keepAlive := flag.Bool("keep-alive", false, "HTTP: request keep-alive and drain bodies to reuse connections")
	noCache := flag.Bool("no-cache", false, "HTTP: send Cache-Control/Pragma no-cache headers")
	validateResponse := flag.Bool("validate-response", false, "protocol vectors: send one probe first and require a matching protocol response")
	responseTimeout := flag.Duration("response-timeout", 0, "protocol response validation timeout (0 = use -timeout)")
	cacheBust := flag.String("cache-bust", "", "HTTP: cache-buster mode query|path (empty = fixed URL)")
	cacheBustParam := flag.String("cache-bust-param", "", "HTTP cache-buster query parameter (default _cb)")
	cacheBustBytes := flag.Int("cache-bust-bytes", 0, "HTTP cache-buster random bytes (default 8, range 4..32)")
	dnsSuffix := flag.String("dns-suffix", "", "DNS: fixed zone suffix appended after random labels (empty = legacy random-only qname)")
	dnsRandomLabels := flag.Int("dns-random-labels", 0, "DNS: fixed number of random subdomain labels (0 = random 1..3, max 3)")
	edns0 := flag.Bool("edns0", false, "DNS: append an empty EDNS0 OPT pseudo-RR")
	ednsUDPSize := flag.Int("edns-udp-size", 0, "DNS EDNS0 advertised UDP payload size (0->1232, range 512..1232)")
	slowReadBytes := flag.Int("slow-read-bytes", 0, "slowread: body bytes read per tick (0 = never read body after headers, max 256)")
	slowReadInterval := flag.Duration("slow-read-interval", 0, "slowread: body read interval (0->1s, min 100ms)")
	slowReadRecvBuf := flag.Int("slow-read-recv-buf", 0, "slowread: optional SO_RCVBUF bytes (0 = unchanged, min 1024)")
	slowPostInterval := flag.Duration("slow-post-interval", 0, "slowpost/slowpost-chunked: body dribble gap (0->2s, min 100ms)")
	tcpStream := flag.Bool("tcp-stream", false, "tcp: persistent data/stomp stream mode instead of one-shot burst")
	tcpInterval := flag.Duration("tcp-interval", 0, "tcp stream: gap between chunk writes (0->200ms, min 50ms)")
	tlsHandshakeMode := flag.String("tls-handshake-mode", "", "tls-handshake: full (default) or clienthello (abort after first handshake write)")
	tlsCAFile := flag.String("tls-ca-file", "", "tls-handshake/http2: optional PEM CA trust file (empty uses system roots; never disables verification)")
	tlsServerName := flag.String("tls-server-name", "", "tls-handshake: optional SNI/verification name (does not change dialed IP)")
	tlsALPN := flag.String("tls-alpn", "", "tls-handshake: comma-separated ALPN protocols (optional)")
	h2Mode := flag.String("h2-mode", "", "HTTP/2: tls-alpn (https) or h2c-prior (http); empty infers from URL scheme")
	h2ContinuationFrames := flag.Int("h2-continuation-frames", 0, "h2-continuation: CONTINUATION frames per stream/connection (default 16, range 1..128)")
	h2FrameBytes := flag.Int("h2-frame-bytes", 0, "h2-continuation: payload bytes per CONTINUATION frame (default 1024, range 1..16384)")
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
		CacheBust: *cacheBust, CacheBustParam: *cacheBustParam, CacheBustBytes: *cacheBustBytes,
		DNSSuffix: *dnsSuffix, DNSRandomLabels: *dnsRandomLabels, EDNS0: *edns0, EDNSUDPSize: *ednsUDPSize,
		SlowReadBytes: *slowReadBytes, SlowReadInterval: *slowReadInterval, SlowReadRecvBuf: *slowReadRecvBuf,
		SlowPostInterval: *slowPostInterval,
		TCPStream:        *tcpStream, TCPInterval: *tcpInterval,
		TLSHandshakeMode: *tlsHandshakeMode, TLSCAFile: *tlsCAFile, TLSServerName: *tlsServerName, TLSALPN: splitList(*tlsALPN),
		H2Mode: *h2Mode, H2ContinuationFrames: *h2ContinuationFrames, H2FrameBytes: *h2FrameBytes,
	})
	out, _ := json.MarshalIndent(stats, "", "  ")
	fmt.Println(string(out))
	if err != nil {
		fmt.Fprintln(os.Stderr, "stress:", err)
		os.Exit(1)
	}
}
