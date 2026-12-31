// Package bootstrap provides the static and remote Tox DHT bootstrap node
// lists used by the tox-transport sidecar. It does not import toxcore.
package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"atomic-lab/integrations/toxnetv2/internal/protocol"
)

const (
	DefaultRemoteURL = "https://nodes.tox.chat/json"

	// RemoteFetchTimeout keeps the optional node-list fetch from delaying
	// startup for long when the host has no outbound network access.
	RemoteFetchTimeout = 2 * time.Second

	MaxResponseBytes = 1 << 20 // 1 MiB
	MaxRemoteNodes   = 12
)

// Node is one bootstrap node. TCPPort == 0 means "do not add a TCP relay for
// this node"; otherwise TCPPort is passed to tox_add_tcp_relay.
type Node struct {
	Address   string
	Port      int
	PublicKey string
	TCPPort   int
}

// StaticNodes returns a small set of public Tox bootstrap nodes taken from
// https://nodes.tox.chat/json on 2026-12-31. The remote list, when enabled,
// supplements these; static entries are always attempted.
func StaticNodes() []Node {
	return []Node{
		{
			Address:   "144.217.167.73",
			Port:      33445,
			PublicKey: "7E5668E0EE09E19F320AD47902419331FFEE147BB3606769CFBE921A2A2FD34C",
			TCPPort:   33445,
		},
		{
			Address:   "tox1.mf-net.eu",
			Port:      33445,
			PublicKey: "B3E5FA80DC8EBD1149AD2AB35ED8B85BD546DEDE261CA593234C619249419506",
			TCPPort:   33445,
		},
		{
			Address:   "172.105.109.31",
			Port:      33445,
			PublicKey: "D46E97CF995DC1820B92B7D899E152A217D36ABE22730FEA4B6BF1BFC06C617C",
			TCPPort:   33445,
		},
		{
			Address:   "tox.initramfs.io",
			Port:      33445,
			PublicKey: "3F0A45A268367C1BEA652F258C85F4A66DA76BCAA667A49E770BCC4917AB6A25",
			TCPPort:   33445,
		},
		{
			Address:   "188.245.84.166",
			Port:      33445,
			PublicKey: "96B66D300BA2B59B98FC42DB1325E7092388F0379593E680ABDBEA03B9C9CE03",
			TCPPort:   33445,
		},
	}
}

// Valid reports whether n has a usable host, port, public key, and optional
// TCP relay port. It deliberately accepts only IPv4/hostname-style addresses
// from the nodes.tox.chat "ipv4" field; IPv6-only entries are skipped.
func (n Node) Valid() bool {
	if !validHost(n.Address) {
		return false
	}
	if n.Port < 1 || n.Port > 65535 {
		return false
	}
	if n.TCPPort < 0 || n.TCPPort > 65535 {
		return false
	}
	if _, err := protocol.NormalizePublicKey(n.PublicKey); err != nil {
		return false
	}
	return true
}

func validHost(s string) bool {
	if s == "" || len(s) > 253 || s == "NONE" || s == "-" {
		return false
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return false
		}
		switch r {
		case '/', '\\', ':', '[', ']', '@':
			return false
		}
	}
	return true
}

type remoteNode struct {
	IPv4      string `json:"ipv4"`
	Port      int    `json:"port"`
	TCPPorts  []int  `json:"tcp_ports"`
	PublicKey string `json:"public_key"`
	StatusUDP bool   `json:"status_udp"`
	StatusTCP bool   `json:"status_tcp"`
}

type remoteList struct {
	Nodes []remoteNode `json:"nodes"`
}

// ParseRemoteNodes filters the nodes.tox.chat JSON document down to bounded,
// valid nodes. Nodes marked down for both UDP and TCP are skipped, as are
// entries with unusable addresses or malformed keys. At most MaxRemoteNodes
// entries are returned.
func ParseRemoteNodes(data []byte) ([]Node, error) {
	var list remoteList
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("invalid bootstrap JSON: %w", err)
	}

	out := make([]Node, 0, MaxRemoteNodes)
	seen := make(map[string]struct{}, MaxRemoteNodes)
	for _, rn := range list.Nodes {
		if len(out) >= MaxRemoteNodes {
			break
		}
		if !rn.StatusUDP && !rn.StatusTCP {
			continue
		}
		if !validHost(rn.IPv4) {
			continue
		}
		if rn.Port < 1 || rn.Port > 65535 {
			continue
		}
		key, err := protocol.NormalizePublicKey(rn.PublicKey)
		if err != nil {
			continue
		}

		n := Node{
			Address:   rn.IPv4,
			Port:      rn.Port,
			PublicKey: key,
		}
		if rn.StatusTCP {
			for _, port := range rn.TCPPorts {
				if port >= 1 && port <= 65535 {
					n.TCPPort = port
					break
				}
			}
		}
		if !n.Valid() {
			continue
		}

		id := strings.ToLower(n.Address) + "|" + fmt.Sprint(n.Port) + "|" + n.PublicKey
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, n)
	}

	if len(out) == 0 {
		return nil, errors.New("bootstrap JSON contained no usable nodes")
	}
	return out, nil
}

// FetchRemoteNodes fetches and parses DefaultRemoteURL. Callers should pass a
// context with a short deadline and an http.Client with a timeout.
func FetchRemoteNodes(ctx context.Context, client *http.Client, rawURL string) ([]Node, error) {
	if client == nil {
		client = &http.Client{Timeout: RemoteFetchTimeout}
	}
	if rawURL == "" {
		rawURL = DefaultRemoteURL
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build bootstrap request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch bootstrap list: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch bootstrap list: unexpected HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read bootstrap list: %w", err)
	}
	if len(body) > MaxResponseBytes {
		return nil, errors.New("bootstrap list exceeds size limit")
	}
	return ParseRemoteNodes(body)
}
