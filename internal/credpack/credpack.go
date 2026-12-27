// Package credpack provides a curated, embedded pack of publicly documented
// factory-default credentials for lab propagation targets (routers, IoT
// devices and Telnet/SSH/HTTP/FTP admin interfaces).
//
// The pack is reference data only. It contains no personal data and was
// compiled independently from public vendor defaults and default-credential
// lists; it is not derived from any exploit source code.
package credpack

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

//go:embed default_pack.json
var defaultPackFS embed.FS

const defaultPackFile = "default_pack.json"

// Size and length limits for a pack. They keep embedded reference data small
// and reject obviously malformed entries (or accidental binary/long blobs).
const (
	MaxEntries     = 512
	MaxIDLen       = 64
	MaxServiceLen  = 24
	MaxVendorLen   = 64
	MaxUsernameLen = 64
	MaxPasswordLen = 128
	MaxTags        = 16
	MaxTagLen      = 32
	MinWeight      = 1
	MaxWeight      = 10
)

var (
	// ErrPackInvalid reports malformed pack metadata or structure.
	ErrPackInvalid = errors.New("credpack: invalid pack")
	// ErrEntryInvalid reports an entry that violates the schema or limits.
	ErrEntryInvalid = errors.New("credpack: invalid entry")
	// ErrDigestMismatch reports metadata.sha256 not matching the normalized
	// entries in the pack.
	ErrDigestMismatch = errors.New("credpack: metadata sha256 does not match entries")
)

// Metadata describes the provenance and integrity of a pack.
type Metadata struct {
	PackVersion string `json:"pack_version"`
	Source      string `json:"source"`
	License     string `json:"license"`
	GeneratedAt string `json:"generated_at"`
	// SHA256 is the lowercase hex SHA-256 of CanonicalEntriesJSON(entries).
	// Load recomputes it at runtime and rejects a pack whose declared value
	// does not match.
	SHA256 string `json:"sha256"`
}

// Entry is one default username/password pair for a service.
type Entry struct {
	ID       string   `json:"id"`
	Service  string   `json:"service"` // lower-case: telnet, ssh, http, ftp, ...
	Vendor   string   `json:"vendor,omitempty"`
	Username string   `json:"username"`
	Password string   `json:"password"`
	Weight   int      `json:"weight"` // 1 (rare) .. 10 (most common)
	Tags     []string `json:"tags,omitempty"`
}

// Pack is a credential profile: metadata plus normalized entries.
type Pack struct {
	Metadata Metadata `json:"metadata"`
	Entries  []Entry  `json:"entries"`
}

// Stats summarizes a pack for diagnostics and operator display.
type Stats struct {
	Total          int            `json:"total"`
	UniqueServices int            `json:"unique_services"`
	UniqueVendors  int            `json:"unique_vendors"`
	ByService      map[string]int `json:"by_service"`
	ByVendor       map[string]int `json:"by_vendor"`
	MinWeight      int            `json:"min_weight"`
	MaxWeight      int            `json:"max_weight"`
	SHA256         string         `json:"sha256,omitempty"`
}

// LoadDefault loads, normalizes and verifies the embedded default pack.
func LoadDefault() (*Pack, error) {
	raw, err := defaultPackFS.ReadFile(defaultPackFile)
	if err != nil {
		return nil, fmt.Errorf("credpack: read embedded pack: %w", err)
	}
	return Load(raw)
}

// Load parses and validates a pack document. Entries are normalized
// (trimmed, service/tags lower-cased, tags sorted, duplicates merged) and the
// metadata sha256 is recomputed over the normalized entries; an empty or
// mismatching digest is an error.
func Load(raw []byte) (*Pack, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("%w: empty document", ErrPackInvalid)
	}
	var p Pack
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%w: parse: %v", ErrPackInvalid, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing JSON data", ErrPackInvalid)
	}
	if err := validateMetadata(p.Metadata); err != nil {
		return nil, err
	}
	if len(p.Entries) == 0 {
		return nil, fmt.Errorf("%w: no entries", ErrPackInvalid)
	}
	if len(p.Entries) > MaxEntries {
		return nil, fmt.Errorf("%w: %d entries exceeds max %d", ErrPackInvalid, len(p.Entries), MaxEntries)
	}
	normalized := NormalizeEntries(p.Entries)
	seenIDs := make(map[string]struct{}, len(normalized))
	for i, e := range normalized {
		if err := validateEntry(e); err != nil {
			return nil, fmt.Errorf("credpack: entry %d (id=%q): %w", i, e.ID, err)
		}
		if _, dup := seenIDs[e.ID]; dup {
			return nil, fmt.Errorf("%w: duplicate id %q", ErrEntryInvalid, e.ID)
		}
		seenIDs[e.ID] = struct{}{}
	}
	sum, err := DigestEntries(normalized)
	if err != nil {
		return nil, fmt.Errorf("credpack: compute digest: %w", err)
	}
	declared := strings.ToLower(strings.TrimSpace(p.Metadata.SHA256))
	if declared == "" {
		return nil, fmt.Errorf("%w: metadata sha256 is empty (recomputed %s)", ErrDigestMismatch, sum)
	}
	if declared != sum {
		return nil, fmt.Errorf("%w: declared=%s recomputed=%s", ErrDigestMismatch, declared, sum)
	}
	p.Metadata.SHA256 = sum
	p.Entries = normalized
	return &p, nil
}

func validateMetadata(m Metadata) error {
	switch {
	case strings.TrimSpace(m.PackVersion) == "":
		return fmt.Errorf("%w: metadata.pack_version is required", ErrPackInvalid)
	case strings.TrimSpace(m.Source) == "":
		return fmt.Errorf("%w: metadata.source is required", ErrPackInvalid)
	case strings.TrimSpace(m.License) == "":
		return fmt.Errorf("%w: metadata.license is required", ErrPackInvalid)
	case strings.TrimSpace(m.GeneratedAt) == "":
		return fmt.Errorf("%w: metadata.generated_at is required", ErrPackInvalid)
	}
	if _, err := time.Parse(time.RFC3339, m.GeneratedAt); err != nil {
		return fmt.Errorf("%w: metadata.generated_at must be RFC3339: %v", ErrPackInvalid, err)
	}
	return nil
}

// NormalizeEntry returns a canonical copy of e: surrounding whitespace is
// trimmed, service and tags are lower-cased, and tags are de-duplicated and
// sorted.
func NormalizeEntry(e Entry) Entry {
	e.ID = strings.TrimSpace(e.ID)
	e.Service = strings.ToLower(strings.TrimSpace(e.Service))
	e.Vendor = strings.TrimSpace(e.Vendor)
	e.Username = strings.TrimSpace(e.Username)
	e.Password = strings.TrimSpace(e.Password)
	if len(e.Tags) == 0 {
		e.Tags = nil
		return e
	}
	seen := make(map[string]struct{}, len(e.Tags))
	tags := make([]string, 0, len(e.Tags))
	for _, tag := range e.Tags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag == "" {
			continue
		}
		if _, dup := seen[tag]; dup {
			continue
		}
		seen[tag] = struct{}{}
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	if len(tags) == 0 {
		e.Tags = nil
	} else {
		e.Tags = tags
	}
	return e
}

// dedupeKey identifies a credential within a service. The same
// username/password pair can legitimately exist for different services.
func dedupeKey(e Entry) string {
	return e.Service + "\x00" + e.Username + "\x00" + e.Password
}

// NormalizeEntries normalizes, de-duplicates and deterministically sorts
// entries. Duplicates (same service, username and password) collapse into one
// entry: the highest weight wins, ties pick the lexicographically smaller ID,
// and tags are unioned. The result does not depend on input order.
func NormalizeEntries(in []Entry) []Entry {
	type acc struct {
		entry Entry
		tags  map[string]struct{}
	}
	byKey := make(map[string]*acc, len(in))
	for _, raw := range in {
		e := NormalizeEntry(raw)
		key := dedupeKey(e)
		cur, ok := byKey[key]
		if !ok {
			a := &acc{entry: e, tags: make(map[string]struct{}, len(e.Tags))}
			for _, tag := range e.Tags {
				a.tags[tag] = struct{}{}
			}
			byKey[key] = a
			continue
		}
		for _, tag := range e.Tags {
			cur.tags[tag] = struct{}{}
		}
		if e.Weight > cur.entry.Weight || (e.Weight == cur.entry.Weight && e.ID < cur.entry.ID) {
			cur.entry = e
		}
	}
	out := make([]Entry, 0, len(byKey))
	for _, a := range byKey {
		e := a.entry
		if len(a.tags) == 0 {
			e.Tags = nil
		} else {
			tags := make([]string, 0, len(a.tags))
			for tag := range a.tags {
				tags = append(tags, tag)
			}
			sort.Strings(tags)
			e.Tags = tags
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Service != b.Service {
			return a.Service < b.Service
		}
		if a.Weight != b.Weight {
			return a.Weight > b.Weight
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		if a.Username != b.Username {
			return a.Username < b.Username
		}
		if a.Password != b.Password {
			return a.Password < b.Password
		}
		return a.Vendor < b.Vendor
	})
	return out
}

// CanonicalEntriesJSON returns the exact byte sequence hashed for
// metadata.sha256: compact JSON of the normalized, de-duplicated entries in
// their deterministic canonical order.
func CanonicalEntriesJSON(entries []Entry) ([]byte, error) {
	normalized := NormalizeEntries(entries)
	if normalized == nil {
		normalized = []Entry{}
	}
	return json.Marshal(normalized)
}

// DigestEntries returns the lowercase hex SHA-256 of CanonicalEntriesJSON.
func DigestEntries(entries []Entry) (string, error) {
	canonical, err := CanonicalEntriesJSON(entries)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func isSafeToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '_', r == '.':
		default:
			return false
		}
	}
	return true
}

func hasControlOrSpace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// validateEntry checks an already normalized entry. Error messages never
// include the password.
func validateEntry(e Entry) error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrEntryInvalid, fmt.Sprintf(format, args...))
	}
	switch {
	case e.ID == "":
		return bad("id is required")
	case len(e.ID) > MaxIDLen:
		return bad("id length %d exceeds %d", len(e.ID), MaxIDLen)
	case !isSafeToken(e.ID):
		return bad("id contains unsupported characters")
	case e.Service == "":
		return bad("service is required")
	case len(e.Service) > MaxServiceLen:
		return bad("service length %d exceeds %d", len(e.Service), MaxServiceLen)
	case !isSafeToken(e.Service):
		return bad("service contains unsupported characters")
	case len(e.Vendor) > MaxVendorLen:
		return bad("vendor length %d exceeds %d", len(e.Vendor), MaxVendorLen)
	case hasControlChars(e.Vendor):
		return bad("vendor contains control characters")
	case e.Username == "":
		return bad("username is required")
	case len(e.Username) > MaxUsernameLen:
		return bad("username length %d exceeds %d", len(e.Username), MaxUsernameLen)
	case hasControlOrSpace(e.Username):
		return bad("username contains whitespace or control characters")
	case e.Password == "":
		return bad("password is required")
	case len(e.Password) > MaxPasswordLen:
		return bad("password length %d exceeds %d", len(e.Password), MaxPasswordLen)
	case hasControlOrSpace(e.Password):
		return bad("password contains whitespace or control characters")
	case e.Weight < MinWeight || e.Weight > MaxWeight:
		return bad("weight %d outside %d..%d", e.Weight, MinWeight, MaxWeight)
	case len(e.Tags) > MaxTags:
		return bad("tag count %d exceeds %d", len(e.Tags), MaxTags)
	}
	for _, tag := range e.Tags {
		if len(tag) > MaxTagLen {
			return bad("tag length %d exceeds %d", len(tag), MaxTagLen)
		}
		if !isSafeToken(tag) {
			return bad("tag contains unsupported characters")
		}
	}
	return nil
}

// EntriesForService returns copies of the pack's entries for service, ordered
// by weight descending and then by ID. Service matching is case-insensitive;
// an unknown or empty service yields nil.
func (p *Pack) EntriesForService(service string) []Entry {
	if p == nil {
		return nil
	}
	want := strings.ToLower(strings.TrimSpace(service))
	if want == "" {
		return nil
	}
	var out []Entry
	for _, e := range p.Entries {
		if strings.ToLower(strings.TrimSpace(e.Service)) != want {
			continue
		}
		c := e
		if len(e.Tags) > 0 {
			c.Tags = append([]string(nil), e.Tags...)
		}
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Weight != out[j].Weight {
			return out[i].Weight > out[j].Weight
		}
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].Username < out[j].Username
	})
	return out
}

// Stats summarizes the pack. ByVendor only counts entries that name a vendor.
func (p *Pack) Stats() Stats {
	s := Stats{ByService: make(map[string]int), ByVendor: make(map[string]int)}
	if p == nil {
		return s
	}
	s.SHA256 = p.Metadata.SHA256
	for _, e := range p.Entries {
		s.Total++
		svc := strings.ToLower(strings.TrimSpace(e.Service))
		s.ByService[svc]++
		if v := strings.TrimSpace(e.Vendor); v != "" {
			s.ByVendor[v]++
		}
		if s.MinWeight == 0 || e.Weight < s.MinWeight {
			s.MinWeight = e.Weight
		}
		if e.Weight > s.MaxWeight {
			s.MaxWeight = e.Weight
		}
	}
	s.UniqueServices = len(s.ByService)
	s.UniqueVendors = len(s.ByVendor)
	return s
}
