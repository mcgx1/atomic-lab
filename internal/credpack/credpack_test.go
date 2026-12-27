package credpack

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// pinnedDigest is the sha256 of the embedded v1.0.0 pack's canonical entries.
// Update it together with metadata.sha256 when the default pack changes.
const pinnedDigest = "e593b95d98372fbcf863e536df85fefda70b9476f7ecdf86b2d0dfd15d96a38f"

func mustLoadDefault(t *testing.T) *Pack {
	t.Helper()
	p, err := LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	return p
}

// sealPack builds a pack document whose metadata.sha256 is computed the same
// way a pack author would: over the normalized entries.
func sealPack(t *testing.T, entries []Entry) []byte {
	t.Helper()
	sum, err := DigestEntries(entries)
	if err != nil {
		t.Fatalf("DigestEntries: %v", err)
	}
	p := Pack{
		Metadata: Metadata{
			PackVersion: "test",
			Source:      "unit test",
			License:     "MIT",
			GeneratedAt: "2026-01-01T00:00:00Z",
			SHA256:      sum,
		},
		Entries: entries,
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal pack: %v", err)
	}
	return raw
}

func TestLoadDefault(t *testing.T) {
	p := mustLoadDefault(t)
	if p.Metadata.PackVersion == "" || p.Metadata.Source == "" || p.Metadata.License == "" {
		t.Fatalf("metadata incomplete: %+v", p.Metadata)
	}
	if strings.Contains(strings.ToLower(p.Metadata.Source), "mirai") {
		t.Fatalf("pack source must not claim exploit-code origin: %q", p.Metadata.Source)
	}
	if _, err := time.Parse(time.RFC3339, p.Metadata.GeneratedAt); err != nil {
		t.Fatalf("generated_at is not RFC3339: %v", err)
	}
	if len(p.Entries) < 30 || len(p.Entries) > 80 {
		t.Fatalf("default pack has %d entries, want 30..80", len(p.Entries))
	}
	if len(p.Metadata.SHA256) != sha256.Size*2 {
		t.Fatalf("sha256 length=%d, want %d hex chars", len(p.Metadata.SHA256), sha256.Size*2)
	}
	// Runtime recomputation over normalized entries must match metadata.
	got, err := DigestEntries(p.Entries)
	if err != nil {
		t.Fatalf("DigestEntries: %v", err)
	}
	if got != p.Metadata.SHA256 {
		t.Fatalf("runtime digest %s != metadata %s", got, p.Metadata.SHA256)
	}
	if got != pinnedDigest {
		t.Fatalf("digest %s != pinned %s", got, pinnedDigest)
	}
	canonical, err := CanonicalEntriesJSON(p.Entries)
	if err != nil {
		t.Fatalf("CanonicalEntriesJSON: %v", err)
	}
	sum := sha256.Sum256(canonical)
	if hex.EncodeToString(sum[:]) != p.Metadata.SHA256 {
		t.Fatal("independent sha256 over canonical JSON does not match metadata")
	}
	if bytes.Contains(canonical, []byte(" \n")) || bytes.Contains(canonical, []byte("\n")) {
		t.Fatal("canonical entries JSON must be compact")
	}
}

func TestLoadRejectsTampering(t *testing.T) {
	raw, err := defaultPackFS.ReadFile(defaultPackFile)
	if err != nil {
		t.Fatal(err)
	}
	// Flip a password while keeping the declared digest: must be rejected.
	tampered := bytes.Replace(raw, []byte(`"password":"admin","weight":10`), []byte(`"password":"admin1","weight":10`), 1)
	if bytes.Equal(tampered, raw) {
		t.Fatal("test setup: password pattern not found in default pack")
	}
	if _, err := Load(tampered); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("tampered password: err=%v, want ErrDigestMismatch", err)
	}
	// Missing declared digest must be rejected too (no silent trust).
	noSHA := bytes.Replace(raw, []byte(pinnedDigest), []byte(""), 1)
	if _, err := Load(noSHA); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("empty sha256: err=%v, want ErrDigestMismatch", err)
	}
	// Unknown fields are rejected, not ignored.
	unknown := bytes.Replace(raw, []byte(`"pack_version":"1.0.0"`), []byte(`"pack_version":"1.0.0","unexpected":true`), 1)
	if _, err := Load(unknown); !errors.Is(err, ErrPackInvalid) {
		t.Fatalf("unknown field: err=%v, want ErrPackInvalid", err)
	}
	// Trailing JSON data is rejected.
	if _, err := Load(append(append([]byte{}, raw...), []byte(`{}`)...)); !errors.Is(err, ErrPackInvalid) {
		t.Fatalf("trailing data: err=%v, want ErrPackInvalid", err)
	}
	for _, empty := range [][]byte{nil, []byte("  \n\t "), []byte("{}")} {
		if _, err := Load(empty); err == nil {
			t.Fatalf("invalid document %q accepted", empty)
		}
	}
}

func TestDefaultPackEntriesWithinLimitsAndUnique(t *testing.T) {
	p := mustLoadDefault(t)
	ids := make(map[string]bool, len(p.Entries))
	keys := make(map[string]bool, len(p.Entries))
	perService := map[string]int{}
	for i, e := range p.Entries {
		if err := validateEntry(e); err != nil {
			t.Fatalf("entry %d invalid: %v", i, err)
		}
		if strings.TrimSpace(e.ID) != e.ID || strings.TrimSpace(e.Username) != e.Username || strings.TrimSpace(e.Password) != e.Password {
			t.Fatalf("entry %q is not normalized: %+v", e.ID, e)
		}
		if e.Service != strings.ToLower(e.Service) {
			t.Fatalf("entry %q service not lower-case: %q", e.ID, e.Service)
		}
		if ids[e.ID] {
			t.Fatalf("duplicate entry id %q", e.ID)
		}
		ids[e.ID] = true
		key := dedupeKey(e)
		if keys[key] {
			t.Fatalf("duplicate credential for %s/%s", e.Service, e.Username)
		}
		keys[key] = true
		if len(e.Tags) == 0 {
			t.Fatalf("entry %q has no tags", e.ID)
		}
		for j, tag := range e.Tags {
			if tag == "" || tag != strings.ToLower(tag) || (j > 0 && e.Tags[j-1] >= tag) {
				t.Fatalf("entry %q tags not sorted/unique/lower-case: %v", e.ID, e.Tags)
			}
		}
		if len(e.ID) > MaxIDLen || len(e.Service) > MaxServiceLen || len(e.Vendor) > MaxVendorLen ||
			len(e.Username) > MaxUsernameLen || len(e.Password) > MaxPasswordLen {
			t.Fatalf("entry %q exceeds length limits", e.ID)
		}
		if e.Weight < MinWeight || e.Weight > MaxWeight {
			t.Fatalf("entry %q weight %d out of range", e.ID, e.Weight)
		}
		perService[e.Service]++
	}
	for svc, min := range map[string]int{"telnet": 20, "ssh": 10, "http": 15, "ftp": 3} {
		if perService[svc] < min {
			t.Fatalf("default pack has %d %s entries, want at least %d", perService[svc], svc, min)
		}
	}
	for _, id := range []string{"telnet-root-root", "ssh-pi-raspberry", "http-admin-admin", "ftp-anonymous-anonymous"} {
		if !ids[id] {
			t.Fatalf("expected default entry %q to exist", id)
		}
	}
}

func TestLoadDedupesAndNormalizes(t *testing.T) {
	entries := []Entry{
		{ID: "z-entry", Service: " SSH ", Vendor: " Acme ", Username: " root ", Password: " pw1 ", Weight: 3, Tags: []string{"Beta", "alpha", "beta"}},
		{ID: "a-entry", Service: "ssh", Vendor: "Acme", Username: "root", Password: "pw1", Weight: 3, Tags: []string{"Gamma"}},
		{ID: "c-low", Service: "ssh", Vendor: "Acme", Username: "root", Password: "pw2", Weight: 2, Tags: []string{"old"}},
		{ID: "d-entry", Service: "ssh", Vendor: "Acme", Username: "admin", Password: "pw2", Weight: 8, Tags: []string{"admin"}},
		{ID: "c-high", Service: "ssh", Vendor: "Acme", Username: "root", Password: "pw2", Weight: 7, Tags: []string{"new"}},
		{ID: "e-entry", Service: "http", Vendor: "Acme", Username: "root", Password: "pw1", Weight: 1, Tags: []string{"web"}},
	}
	p, err := Load(sealPack(t, entries))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(p.Entries) != 4 {
		t.Fatalf("dedupe produced %d entries, want 4: %+v", len(p.Entries), p.Entries)
	}
	// Canonical order: service asc, weight desc, id asc.
	wantOrder := []string{"e-entry", "d-entry", "c-high", "a-entry"}
	for i, want := range wantOrder {
		if p.Entries[i].ID != want {
			t.Fatalf("entry[%d]=%q, want %q (all=%v)", i, p.Entries[i].ID, want, entryIDs(p.Entries))
		}
	}
	byID := map[string]Entry{}
	for _, e := range p.Entries {
		byID[e.ID] = e
	}
	win := byID["a-entry"]
	if win.Service != "ssh" || win.Vendor != "Acme" || win.Username != "root" || win.Password != "pw1" || win.Weight != 3 {
		t.Fatalf("normalized winner wrong: %+v", win)
	}
	if got, want := strings.Join(win.Tags, ","), "alpha,beta,gamma"; got != want {
		t.Fatalf("merged tags=%q, want %q", got, want)
	}
	if _, ok := byID["z-entry"]; ok {
		t.Fatal("tie should pick lexicographically smaller id")
	}
	hi := byID["c-high"]
	if hi.Weight != 7 || strings.Join(hi.Tags, ",") != "new,old" {
		t.Fatalf("higher-weight duplicate should win with merged tags: %+v", hi)
	}
	if _, ok := byID["c-low"]; ok {
		t.Fatal("lower-weight duplicate should be dropped")
	}
}

func TestNormalizeEntriesOrderIndependent(t *testing.T) {
	entries := []Entry{
		{ID: "dup-b", Service: "Telnet", Username: "root", Password: "pw", Weight: 5, Tags: []string{"b"}},
		{ID: "dup-a", Service: "telnet", Username: "root", Password: "pw", Weight: 5, Tags: []string{"a"}},
		{ID: "second", Service: "telnet", Username: "admin", Password: "admin", Weight: 9, Tags: []string{"admin"}},
		{ID: "third", Service: "ssh", Username: "root", Password: "root", Weight: 9, Tags: []string{"linux"}},
	}
	forward, err := CanonicalEntriesJSON(entries)
	if err != nil {
		t.Fatal(err)
	}
	reversed := make([]Entry, len(entries))
	for i := range entries {
		reversed[len(entries)-1-i] = entries[i]
	}
	backward, err := CanonicalEntriesJSON(reversed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(forward, backward) {
		t.Fatalf("canonical JSON depends on input order:\n%s\n%s", forward, backward)
	}
	d1, _ := DigestEntries(entries)
	d2, _ := DigestEntries(reversed)
	if d1 != d2 {
		t.Fatalf("digest depends on input order: %s vs %s", d1, d2)
	}
	// Changing any credential field must change the digest.
	changed := append([]Entry(nil), entries...)
	changed[2].Weight = 8
	d3, _ := DigestEntries(changed)
	if d3 == d1 {
		t.Fatal("digest did not change after a weight change")
	}
}

func entryIDs(entries []Entry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.ID)
	}
	return out
}

func validTestEntry() Entry {
	return Entry{ID: "ok-entry", Service: "telnet", Vendor: "Acme", Username: "root", Password: "pw", Weight: 5, Tags: []string{"alpha", "beta"}}
}

func TestLoadRejectsInvalidEntries(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(e *Entry)
	}{
		{"empty id", func(e *Entry) { e.ID = "" }},
		{"id too long", func(e *Entry) { e.ID = strings.Repeat("a", MaxIDLen+1) }},
		{"id bad chars", func(e *Entry) { e.ID = "bad id/1" }},
		{"empty service", func(e *Entry) { e.Service = " " }},
		{"service too long", func(e *Entry) { e.Service = strings.Repeat("a", MaxServiceLen+1) }},
		{"service bad chars", func(e *Entry) { e.Service = "tel net" }},
		{"vendor too long", func(e *Entry) { e.Vendor = strings.Repeat("v", MaxVendorLen+1) }},
		{"vendor control char", func(e *Entry) { e.Vendor = "Acme\nCorp" }},
		{"empty username", func(e *Entry) { e.Username = "   " }},
		{"username too long", func(e *Entry) { e.Username = strings.Repeat("u", MaxUsernameLen+1) }},
		{"username with space", func(e *Entry) { e.Username = "ro ot" }},
		{"empty password", func(e *Entry) { e.Password = "  " }},
		{"password too long", func(e *Entry) { e.Password = strings.Repeat("S3cret", 30) }},
		{"password newline", func(e *Entry) { e.Password = "pw\nnext" }},
		{"weight zero", func(e *Entry) { e.Weight = 0 }},
		{"weight too high", func(e *Entry) { e.Weight = MaxWeight + 1 }},
		{"weight negative", func(e *Entry) { e.Weight = -3 }},
		{"too many tags", func(e *Entry) {
			e.Tags = make([]string, 0, MaxTags+1)
			for i := 0; i < MaxTags+1; i++ {
				e.Tags = append(e.Tags, fmt.Sprintf("tag%d", i))
			}
		}},
		{"tag too long", func(e *Entry) { e.Tags = []string{strings.Repeat("t", MaxTagLen+1)} }},
		{"tag bad chars", func(e *Entry) { e.Tags = []string{"bad tag"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := validTestEntry()
			tc.mutate(&e)
			_, err := Load(sealPack(t, []Entry{e}))
			if !errors.Is(err, ErrEntryInvalid) {
				t.Fatalf("err=%v, want ErrEntryInvalid", err)
			}
			for _, secret := range []string{"S3cret", "pw\nnext"} {
				if secret != "" && strings.Contains(err.Error(), secret) {
					t.Fatalf("validation error leaks secret material: %v", err)
				}
			}
		})
	}
}

func TestLoadAcceptsBoundaryLengths(t *testing.T) {
	e := validTestEntry()
	e.ID = strings.Repeat("i", MaxIDLen)
	e.Service = strings.Repeat("s", MaxServiceLen)
	e.Vendor = strings.Repeat("v", MaxVendorLen)
	e.Username = strings.Repeat("u", MaxUsernameLen)
	e.Password = strings.Repeat("P", MaxPasswordLen)
	e.Tags = nil
	for i := 0; i < MaxTags; i++ {
		e.Tags = append(e.Tags, fmt.Sprintf("%0*d", MaxTagLen, i))
	}
	for _, weight := range []int{MinWeight, MaxWeight} {
		e.Weight = weight
		p, err := Load(sealPack(t, []Entry{e}))
		if err != nil {
			t.Fatalf("weight %d boundary entry rejected: %v", weight, err)
		}
		if len(p.Entries) != 1 {
			t.Fatalf("boundary pack load returned %d entries", len(p.Entries))
		}
	}
	// One byte over any limit must fail.
	over := e
	over.Password = strings.Repeat("P", MaxPasswordLen+1)
	if _, err := Load(sealPack(t, []Entry{over})); !errors.Is(err, ErrEntryInvalid) {
		t.Fatalf("oversized password accepted: %v", err)
	}
}

func TestLoadRejectsDuplicateIDsAndTooManyEntries(t *testing.T) {
	a := validTestEntry()
	b := a
	b.Username = "other" // different credential, same id
	if _, err := Load(sealPack(t, []Entry{a, b})); !errors.Is(err, ErrEntryInvalid) {
		t.Fatalf("duplicate id: err=%v, want ErrEntryInvalid", err)
	}
	tooMany := make([]Entry, 0, MaxEntries+1)
	for i := 0; i < MaxEntries+1; i++ {
		e := validTestEntry()
		e.ID = fmt.Sprintf("entry-%03d", i)
		e.Username = fmt.Sprintf("user%03d", i)
		tooMany = append(tooMany, e)
	}
	if _, err := Load(sealPack(t, tooMany)); !errors.Is(err, ErrPackInvalid) {
		t.Fatalf("too many entries: err=%v, want ErrPackInvalid", err)
	}
}

func TestEntriesForServiceSortedFilteredAndCopied(t *testing.T) {
	p := mustLoadDefault(t)
	stats := p.Stats()
	for _, svc := range []string{"telnet", "ssh", "http", "ftp"} {
		got := p.EntriesForService(svc)
		if len(got) == 0 {
			t.Fatalf("no entries for service %q", svc)
		}
		if len(got) != stats.ByService[svc] {
			t.Fatalf("%s: got %d entries, stats say %d", svc, len(got), stats.ByService[svc])
		}
		for i, e := range got {
			if e.Service != svc {
				t.Fatalf("%s: entry %q has service %q", svc, e.ID, e.Service)
			}
			if i > 0 {
				prev := got[i-1]
				if e.Weight > prev.Weight {
					t.Fatalf("%s: not sorted by weight desc at %d: %d after %d", svc, i, e.Weight, prev.Weight)
				}
				if e.Weight == prev.Weight && e.ID < prev.ID {
					t.Fatalf("%s: equal weights not sorted by id asc at %d: %q after %q", svc, i, e.ID, prev.ID)
				}
			}
		}
	}
	// Service matching is case-insensitive and trims whitespace.
	upper := p.EntriesForService("  TELNET ")
	lower := p.EntriesForService("telnet")
	if strings.Join(entryIDs(upper), ",") != strings.Join(entryIDs(lower), ",") {
		t.Fatal("service lookup should be case-insensitive")
	}
	if got := p.EntriesForService("smtp"); len(got) != 0 {
		t.Fatalf("unknown service returned %d entries", len(got))
	}
	if got := p.EntriesForService(""); len(got) != 0 {
		t.Fatalf("empty service returned %d entries", len(got))
	}
	var nilPack *Pack
	if got := nilPack.EntriesForService("telnet"); got != nil {
		t.Fatalf("nil pack returned entries: %v", got)
	}
	// Returned slice/tags must be copies: mutating them cannot corrupt the pack.
	first := p.EntriesForService("http")
	originalTag := first[0].Tags[0]
	first[0].Tags[0] = "mutated"
	first[0].Weight = 1
	again := p.EntriesForService("http")
	if again[0].Tags[0] != originalTag {
		t.Fatal("EntriesForService returned shared tag storage")
	}
	if again[0].Weight == 1 && originalTag != "mutated" {
		t.Fatal("EntriesForService returned shared entry storage")
	}

	// Synthetic unsorted pack must come back weight-descending then id-ascending.
	synth := &Pack{Entries: []Entry{
		{ID: "z-nine", Service: "telnet", Weight: 9, Tags: []string{"z"}},
		{ID: "b-two", Service: "telnet", Weight: 2},
		{ID: "m-five", Service: "telnet", Weight: 5},
		{ID: "a-nine", Service: "telnet", Weight: 9},
		{ID: "other", Service: "ssh", Weight: 10},
	}}
	want := []string{"a-nine", "z-nine", "m-five", "b-two"}
	if got := strings.Join(entryIDs(synth.EntriesForService("telnet")), ","); got != strings.Join(want, ",") {
		t.Fatalf("synthetic sort=%q, want %q", got, strings.Join(want, ","))
	}
}

func TestPackStats(t *testing.T) {
	p := mustLoadDefault(t)
	st := p.Stats()
	if st.Total != len(p.Entries) {
		t.Fatalf("Total=%d, want %d", st.Total, len(p.Entries))
	}
	sum := 0
	for svc, n := range st.ByService {
		if svc == "" || n <= 0 {
			t.Fatalf("bad ByService entry %q=%d", svc, n)
		}
		sum += n
	}
	if sum != st.Total {
		t.Fatalf("ByService sums to %d, want Total %d", sum, st.Total)
	}
	if st.UniqueServices != len(st.ByService) || st.UniqueServices < 4 {
		t.Fatalf("UniqueServices=%d, len(ByService)=%d", st.UniqueServices, len(st.ByService))
	}
	for svc, min := range map[string]int{"telnet": 20, "ssh": 10, "http": 15, "ftp": 3} {
		if st.ByService[svc] < min {
			t.Fatalf("ByService[%s]=%d, want >= %d", svc, st.ByService[svc], min)
		}
	}
	if st.UniqueVendors != len(st.ByVendor) || st.UniqueVendors == 0 {
		t.Fatalf("vendor stats wrong: unique=%d map=%v", st.UniqueVendors, st.ByVendor)
	}
	if _, ok := st.ByVendor["Acme"]; ok {
		t.Fatal("test placeholder vendor should not be in default stats")
	}
	if _, ok := st.ByVendor["Raspberry Pi"]; !ok {
		t.Fatalf("vendor with a space missing from stats: %v", st.ByVendor)
	}
	if st.MinWeight < MinWeight || st.MaxWeight > MaxWeight || st.MinWeight > st.MaxWeight {
		t.Fatalf("weight range wrong: %d..%d", st.MinWeight, st.MaxWeight)
	}
	if st.MaxWeight != 10 {
		t.Fatalf("MaxWeight=%d, want 10", st.MaxWeight)
	}
	if st.SHA256 != p.Metadata.SHA256 {
		t.Fatalf("stats sha=%q, metadata sha=%q", st.SHA256, p.Metadata.SHA256)
	}
	var nilPack *Pack
	empty := nilPack.Stats()
	if empty.Total != 0 || empty.ByService == nil || empty.ByVendor == nil {
		t.Fatalf("nil pack stats not initialized: %+v", empty)
	}
}
