package bootstrap

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"atomic-lab/integrations/toxnetv2/internal/protocol"
)

func key(hexByte string) string {
	return strings.Repeat(hexByte, protocol.PublicKeyHexLen/2)
}

func TestStaticNodesValid(t *testing.T) {
	nodes := StaticNodes()
	if len(nodes) < 3 {
		t.Fatalf("StaticNodes() returned %d nodes, want at least 3", len(nodes))
	}
	for i, n := range nodes {
		if !n.Valid() {
			t.Errorf("static node %d is invalid: %#v", i, n)
		}
		normalized, err := protocol.NormalizePublicKey(n.PublicKey)
		if err != nil {
			t.Errorf("static node %d public key: %v", i, err)
			continue
		}
		if len(normalized) != protocol.PublicKeyHexLen {
			t.Errorf("static node %d normalized key length = %d", i, len(normalized))
		}
	}
}

func TestParseRemoteNodes(t *testing.T) {
	data := `{
		"nodes": [
			{"ipv4":"192.0.2.10","port":33445,"tcp_ports":[443,3389],"public_key":"` + strings.ToUpper(key("aa")) + `","status_udp":true,"status_tcp":true},
			{"ipv4":"192.0.2.11","port":33445,"tcp_ports":[],"public_key":"` + key("bb") + `","status_udp":true,"status_tcp":false},
			{"ipv4":"192.0.2.12","port":33445,"tcp_ports":[33445],"public_key":"` + key("cc") + `","status_udp":false,"status_tcp":false},
			{"ipv4":"NONE","port":33445,"tcp_ports":[33445],"public_key":"` + key("dd") + `","status_udp":true,"status_tcp":true},
			{"ipv4":"192.0.2.14","port":33445,"tcp_ports":[33445],"public_key":"not-a-key","status_udp":true,"status_tcp":true},
			{"ipv4":"192.0.2.15","port":33445,"tcp_ports":[33445],"public_key":"` + key("ee") + `","status_udp":false,"status_tcp":true}
		]
	}`

	nodes, err := ParseRemoteNodes([]byte(data))
	if err != nil {
		t.Fatalf("ParseRemoteNodes() error = %v", err)
	}
	if len(nodes) != 3 {
		t.Fatalf("ParseRemoteNodes() returned %d nodes, want 3: %#v", len(nodes), nodes)
	}
	if nodes[0] != (Node{Address: "192.0.2.10", Port: 33445, PublicKey: key("aa"), TCPPort: 443}) {
		t.Errorf("node 0 = %#v", nodes[0])
	}
	if nodes[1] != (Node{Address: "192.0.2.11", Port: 33445, PublicKey: key("bb"), TCPPort: 0}) {
		t.Errorf("node 1 = %#v", nodes[1])
	}
	if nodes[2] != (Node{Address: "192.0.2.15", Port: 33445, PublicKey: key("ee"), TCPPort: 33445}) {
		t.Errorf("node 2 = %#v", nodes[2])
	}
}

func TestParseRemoteNodesRejectsBadInput(t *testing.T) {
	if _, err := ParseRemoteNodes([]byte(`{"nodes":`)); err == nil {
		t.Fatal("malformed JSON unexpectedly succeeded")
	}
	if _, err := ParseRemoteNodes([]byte(`{"nodes":[]}`)); err == nil {
		t.Fatal("empty node list unexpectedly succeeded")
	}
	if _, err := ParseRemoteNodes([]byte(`{"nodes":[{"ipv4":"NONE","port":33445,"public_key":"` + key("aa") + `","status_udp":true}]}`)); err == nil {
		t.Fatal("node list with no usable entries unexpectedly succeeded")
	}
}

func TestParseRemoteNodesCapsResults(t *testing.T) {
	var entries []string
	for i := 0; i < MaxRemoteNodes+5; i++ {
		entries = append(entries, `{"ipv4":"192.0.2.10","port":33445,"tcp_ports":[],"public_key":"`+key("aa")+`","status_udp":true,"status_tcp":false}`)
	}
	data := `{"nodes":[` + strings.Join(entries, ",") + `]}`
	nodes, err := ParseRemoteNodes([]byte(data))
	if err != nil {
		t.Fatalf("ParseRemoteNodes() error = %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("duplicate nodes should collapse to 1, got %d", len(nodes))
	}

	entries = entries[:0]
	for i := 0; i < MaxRemoteNodes+5; i++ {
		entries = append(entries, fmt.Sprintf(`{"ipv4":"192.0.2.%d","port":33445,"tcp_ports":[],"public_key":"%s","status_udp":true,"status_tcp":false}`, i+1, key("aa")))
	}
	// Give each entry a distinct valid public key so deduplication cannot hide
	// the result cap.
	for i := range entries {
		entries[i] = strings.Replace(entries[i], key("aa"), strings.Repeat(fmt.Sprintf("%02x", i), 32), 1)
	}
	data = `{"nodes":[` + strings.Join(entries, ",") + `]}`
	nodes, err = ParseRemoteNodes([]byte(data))
	if err != nil {
		t.Fatalf("ParseRemoteNodes() error = %v", err)
	}
	if len(nodes) != MaxRemoteNodes {
		t.Fatalf("ParseRemoteNodes() returned %d nodes, want cap %d", len(nodes), MaxRemoteNodes)
	}
}

func TestFetchRemoteNodes(t *testing.T) {
	body := `{"nodes":[{"ipv4":"192.0.2.10","port":33445,"tcp_ports":[33445],"public_key":"` + key("aa") + `","status_udp":true,"status_tcp":true}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	nodes, err := FetchRemoteNodes(ctx, &http.Client{Timeout: time.Second}, srv.URL)
	if err != nil {
		t.Fatalf("FetchRemoteNodes() error = %v", err)
	}
	if len(nodes) != 1 || nodes[0].Address != "192.0.2.10" || nodes[0].TCPPort != 33445 {
		t.Fatalf("FetchRemoteNodes() = %#v", nodes)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	defer bad.Close()
	if _, err := FetchRemoteNodes(ctx, bad.Client(), bad.URL); err == nil {
		t.Fatal("FetchRemoteNodes() unexpectedly accepted HTTP 500")
	}

	large := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", MaxResponseBytes+1)))
	}))
	defer large.Close()
	if _, err := FetchRemoteNodes(ctx, large.Client(), large.URL); err == nil {
		t.Fatal("FetchRemoteNodes() unexpectedly accepted an oversized response")
	}
}
