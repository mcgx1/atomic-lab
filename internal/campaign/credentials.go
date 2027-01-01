package campaign

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Credentials holds the two API fields read from the local lab credentials
// file. The token is never written to campaign records or logs.
type Credentials struct {
	APIBaseURL string
	APIToken   string
}

// LoadCredentialsFile parses "key = value" lines from lab-credentials.txt.
// Only api.base_url and api.token are extracted; unrelated secrets are ignored.
func LoadCredentialsFile(path string) (Credentials, error) {
	f, err := os.Open(path)
	if err != nil {
		return Credentials{}, fmt.Errorf("campaign: open credentials: %w", err)
	}
	defer f.Close()
	var out Credentials
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		switch key {
		case "api.base_url", "api_base", "base_url":
			out.APIBaseURL = value
		case "api.token", "api_token", "token":
			out.APIToken = value
		}
	}
	if err := sc.Err(); err != nil {
		return Credentials{}, fmt.Errorf("campaign: read credentials: %w", err)
	}
	if out.APIBaseURL == "" || out.APIToken == "" {
		return Credentials{}, errors.New("campaign: credentials file lacks api.base_url or api.token")
	}
	return out, nil
}
