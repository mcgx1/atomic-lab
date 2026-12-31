// Package botnet exposes a versioned, queryable index of the offline GitHub
// botnet/attack source collection kept in botnet-sources/.
//
// The package embeds only compact metadata (catalog.json). It never reads,
// builds, imports or executes collected source code. Family profiles are
// static research classifications, not runtime verification, and Verify only
// inspects filesystem existence, non-emptiness and archive sizes.
package botnet

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Normalized catalog statuses. The downloader's "downloaded_existing" is
// folded into StatusDownloaded and its
// "not_found_or_no_default_branch" is folded into StatusNotFound.
const (
	StatusDownloaded = "downloaded"
	StatusTooLarge   = "too_large"
	StatusNotFound   = "not_found"
)

// Entry is one repository from the downloader's catalog.csv, with paths
// normalized for consumption inside Atomic-Lab.
type Entry struct {
	Repo            string `json:"repo"`
	Category        string `json:"category"`
	Status          string `json:"status"`
	Branch          string `json:"branch"`
	ArchiveBytes    int64  `json:"archive_bytes"`
	Files           int64  `json:"files"`
	ExtractedBytes  int64  `json:"extracted_bytes"`
	Notes           string `json:"notes"`
	LocalSourcePath string `json:"local_source_path"`
	Success         bool   `json:"success"`
}

// FilterOptions selects catalog entries. Empty fields do not restrict the result.
// Search is case-insensitive; every whitespace-separated term must match the
// repository name, category, notes, or the id/name/alias of a family profile
// associated with the entry.
type FilterOptions struct {
	Category string
	Status   string
	Search   string
}

// CategoryStats aggregates one category.
type CategoryStats struct {
	Total          int   `json:"total"`
	Downloaded     int   `json:"downloaded"`
	ArchiveBytes   int64 `json:"archive_bytes"`
	ExtractedBytes int64 `json:"extracted_bytes"`
	Files          int64 `json:"files"`
}

// CatalogStats aggregates the embedded catalog. Byte and file totals cover all
// entries (failed downloads carry zeroes), so they equal the sum over
// downloaded entries today.
type CatalogStats struct {
	Total          int                      `json:"total"`
	Downloaded     int                      `json:"downloaded"`
	TooLarge       int                      `json:"too_large"`
	NotFound       int                      `json:"not_found"`
	Failed         int                      `json:"failed"`
	ByStatus       map[string]int           `json:"by_status"`
	ByCategory     map[string]CategoryStats `json:"by_category"`
	ArchiveBytes   int64                    `json:"archive_bytes"`
	ExtractedBytes int64                    `json:"extracted_bytes"`
	Files          int64                    `json:"files"`
}

//go:embed catalog.json
var catalogJSON []byte

//go:generate go run generate.go

var (
	catalogOnce sync.Once
	catalogData []Entry
	catalogErr  error

	indexOnce sync.Once
	byRepo    map[string]int
)

func loadCatalog() []Entry {
	catalogOnce.Do(func() {
		if err := json.Unmarshal(catalogJSON, &catalogData); err != nil {
			catalogErr = fmt.Errorf("botnet: embedded catalog.json is invalid: %w", err)
			return
		}
		if len(catalogData) == 0 {
			catalogErr = fmt.Errorf("botnet: embedded catalog.json is empty")
		}
	})
	if catalogErr != nil {
		// The catalog is a build-time artifact; a corrupt embed is a programming
		// error and there is no meaningful degraded mode.
		panic(catalogErr)
	}
	return catalogData
}

func ensureRepoIndex() {
	loadCatalog()
	indexOnce.Do(func() {
		byRepo = make(map[string]int, len(catalogData))
		for i, entry := range catalogData {
			byRepo[strings.ToLower(entry.Repo)] = i
		}
	})
}

// NormalizeStatus maps downloader status spellings onto the three normalized
// statuses. Unknown values are returned trimmed and lower-cased unchanged.
func NormalizeStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "downloaded", "downloaded_existing":
		return StatusDownloaded
	case "too_large":
		return StatusTooLarge
	case "not_found", "not_found_or_no_default_branch":
		return StatusNotFound
	default:
		return strings.ToLower(strings.TrimSpace(status))
	}
}

// All returns a copy of all catalog entries in catalog.csv order.
func All() []Entry {
	entries := loadCatalog()
	out := make([]Entry, len(entries))
	copy(out, entries)
	return out
}

// Get looks up a repository by its owner/name identifier. Matching is
// case-insensitive, mirroring GitHub repository names.
func Get(repo string) (Entry, bool) {
	ensureRepoIndex()
	idx, ok := byRepo[strings.ToLower(strings.TrimSpace(repo))]
	if !ok {
		return Entry{}, false
	}
	return catalogData[idx], true
}

// Filter returns the entries matching all non-empty filter fields, preserving
// catalog order. The result is never nil.
func Filter(filter FilterOptions) []Entry {
	entries := loadCatalog()
	category := strings.ToLower(strings.TrimSpace(filter.Category))
	if category == "all" {
		category = ""
	}
	status := ""
	if raw := strings.TrimSpace(filter.Status); raw != "" && !strings.EqualFold(raw, "all") {
		status = NormalizeStatus(raw)
	}
	terms := strings.Fields(strings.ToLower(filter.Search))

	out := make([]Entry, 0, len(entries))
	for _, entry := range entries {
		if category != "" && strings.ToLower(entry.Category) != category {
			continue
		}
		if status != "" && entry.Status != status {
			continue
		}
		if len(terms) > 0 {
			haystack := searchHaystack(entry)
			matched := true
			for _, term := range terms {
				if !strings.Contains(haystack, term) {
					matched = false
					break
				}
			}
			if !matched {
				continue
			}
		}
		out = append(out, entry)
	}
	return out
}

func searchHaystack(entry Entry) string {
	var b strings.Builder
	b.WriteString(strings.ToLower(entry.Repo))
	b.WriteByte('\n')
	b.WriteString(strings.ToLower(entry.Category))
	b.WriteByte('\n')
	b.WriteString(strings.ToLower(entry.Notes))
	for _, term := range profileSearchTerms(entry.Repo) {
		b.WriteByte('\n')
		b.WriteString(strings.ToLower(term))
	}
	return b.String()
}

// Stats aggregates the embedded catalog.
func Stats() CatalogStats {
	entries := loadCatalog()
	stats := CatalogStats{
		Total:      len(entries),
		ByStatus:   make(map[string]int, 4),
		ByCategory: make(map[string]CategoryStats, 8),
	}
	for _, entry := range entries {
		stats.ByStatus[entry.Status]++
		category := stats.ByCategory[entry.Category]
		category.Total++
		if entry.Success {
			stats.Downloaded++
			category.Downloaded++
			category.ArchiveBytes += entry.ArchiveBytes
			category.ExtractedBytes += entry.ExtractedBytes
			category.Files += entry.Files
			stats.ArchiveBytes += entry.ArchiveBytes
			stats.ExtractedBytes += entry.ExtractedBytes
			stats.Files += entry.Files
		}
		stats.ByCategory[entry.Category] = category
	}
	stats.TooLarge = stats.ByStatus[StatusTooLarge]
	stats.NotFound = stats.ByStatus[StatusNotFound]
	stats.Failed = stats.Total - stats.Downloaded
	return stats
}

// Categories returns the distinct category names in sorted order.
func Categories() []string {
	stats := Stats()
	names := make([]string, 0, len(stats.ByCategory))
	for name := range stats.ByCategory {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// RepoDirName is the extract directory (and archive basename) used by the
// downloader for an owner/name repository.
func RepoDirName(repo string) string {
	return strings.ReplaceAll(repo, "/", "__")
}

// SourcePath returns the expected extracted-source directory for entry below
// a botnet-sources collection root.
func SourcePath(root string, entry Entry) string {
	return filepath.Join(root, entry.Category, RepoDirName(entry.Repo))
}

// ArchivePath returns the expected ZIP path for entry below a
// botnet-sources collection root.
func ArchivePath(root string, entry Entry) string {
	return filepath.Join(root, entry.Category, "_zips", RepoDirName(entry.Repo)+".zip")
}
