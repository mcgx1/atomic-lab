package stress

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var cacheBustParamRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)

// validateCacheBust normalizes and validates the HTTP/1.1 cache-buster mode.
// An empty mode preserves the historical fixed-URL behavior and requires all
// related fields to be zero.
func validateCacheBust(mode, param string, randBytes int) (string, string, int, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "":
		if param != "" || randBytes != 0 {
			return "", "", 0, fmt.Errorf("stress: cache_bust_param/cache_bust_bytes require cache_bust=query|path")
		}
		return "", "", 0, nil
	case "query", "path":
	default:
		return "", "", 0, fmt.Errorf("stress: unsupported cache_bust mode %q", mode)
	}
	if mode == "query" {
		if param == "" {
			param = "_cb"
		}
		if !cacheBustParamRE.MatchString(param) {
			return "", "", 0, fmt.Errorf("stress: invalid cache_bust_param %q", param)
		}
	} else if param != "" {
		return "", "", 0, fmt.Errorf("stress: cache_bust_param is only valid with cache_bust=query")
	}
	if randBytes < 0 {
		return "", "", 0, fmt.Errorf("stress: cache_bust_bytes %d is negative", randBytes)
	}
	if randBytes == 0 {
		randBytes = 8
	}
	if randBytes < 4 || randBytes > 32 {
		return "", "", 0, fmt.Errorf("stress: cache_bust_bytes %d outside 4..32", randBytes)
	}
	return mode, param, randBytes, nil
}

// cacheBustedURL returns a copy of base with a unique cache-buster token. It
// never changes scheme/host/port/userinfo, so the already validated Scope
// target remains the same network destination.
func cacheBustedURL(base *url.URL, mode, param string, randBytes int, seq uint64) (string, error) {
	if mode == "" {
		return base.String(), nil
	}
	rnd := make([]byte, randBytes)
	if _, err := rand.Read(rnd); err != nil {
		return "", fmt.Errorf("stress: cache-buster random source: %w", err)
	}
	token := strconv.FormatUint(seq, 36) + "-" + hex.EncodeToString(rnd)
	u := *base
	u.Fragment = ""
	switch mode {
	case "query":
		q := u.Query()
		q.Set(param, token)
		u.RawQuery = q.Encode()
	case "path":
		p := strings.TrimRight(u.Path, "/")
		u.Path = p + "/" + token
		u.RawPath = ""
	default:
		return "", fmt.Errorf("stress: unsupported cache_bust mode %q", mode)
	}
	return u.String(), nil
}
