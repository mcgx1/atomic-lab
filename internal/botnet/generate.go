//go:build ignore

// Command generate builds internal/botnet/catalog.json from the downloader's
// catalog.csv. It is intentionally kept out of the package build and is run
// through `go generate ./internal/botnet` from the repository root.
//
// Only compact metadata is copied into the repository. Source code, archives
// and downloader manifests under botnet-sources/ are never embedded.
package main

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// catalogEntry mirrors botnet.Entry. It is duplicated so the generator can rebuild
// catalog.json even when the embedded file is missing or being replaced.
type catalogEntry struct {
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

const (
	statusDownloaded = "downloaded"
	statusTooLarge   = "too_large"
	statusNotFound   = "not_found"
)

var csvHeader = []string{
	"category", "repo", "status", "branch",
	"archive_bytes", "files", "extracted_bytes", "notes",
}

func main() {
	csvPath := flag.String("csv", filepath.Join("..", "..", "botnet-sources", "_manifests", "catalog.csv"), "path to the downloader catalog.csv")
	outPath := flag.String("out", "catalog.json", "output path for the embedded catalog JSON")
	flag.Parse()

	if flag.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "generate: unexpected arguments: %v\n", flag.Args())
		os.Exit(2)
	}
	entries, err := loadCSV(*csvPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "generate: %v\n", err)
		os.Exit(1)
	}
	if err := writeJSON(*outPath, entries); err != nil {
		fmt.Fprintf(os.Stderr, "generate: %v\n", err)
		os.Exit(1)
	}

	var downloaded int
	for _, entry := range entries {
		if entry.Success {
			downloaded++
		}
	}
	fmt.Fprintf(os.Stderr, "generate: wrote %d entries (%d downloaded) to %s\n", len(entries), downloaded, *outPath)
}

func loadCSV(path string) ([]catalogEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	r := csv.NewReader(f)
	r.TrimLeadingSpace = true
	header, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("read header of %s: %w", path, err)
	}
	if len(header) != len(csvHeader) {
		return nil, fmt.Errorf("%s: header has %d columns, want %d", path, len(header), len(csvHeader))
	}
	for i := range csvHeader {
		if strings.TrimSpace(header[i]) != csvHeader[i] {
			return nil, fmt.Errorf("%s: header column %d is %q, want %q", path, i+1, header[i], csvHeader[i])
		}
	}

	entries := make([]catalogEntry, 0, 128)
	seen := make(map[string]int, 128)
	for line := 2; ; line++ {
		row, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", path, line, err)
		}
		entry, err := entryFromRow(row)
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", path, line, err)
		}
		if prev, ok := seen[entry.Repo]; ok {
			return nil, fmt.Errorf("%s line %d: duplicate repo %q (first seen on line %d)", path, line, entry.Repo, prev)
		}
		seen[entry.Repo] = line
		entries = append(entries, entry)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("%s: no catalog entries", path)
	}
	return entries, nil
}

func entryFromRow(row []string) (catalogEntry, error) {
	if len(row) != len(csvHeader) {
		return catalogEntry{}, fmt.Errorf("row has %d columns, want %d", len(row), len(csvHeader))
	}
	values := make([]string, len(row))
	for i, cell := range row {
		values[i] = strings.TrimSpace(cell)
	}
	entry := catalogEntry{
		Category: values[0],
		Repo:     values[1],
		Branch:   values[3],
		Notes:    values[7],
	}
	if entry.Category == "" {
		return catalogEntry{}, fmt.Errorf("empty category for repo %q", entry.Repo)
	}
	if strings.ContainsAny(entry.Category, `/\`) || entry.Category == "." || entry.Category == ".." {
		return catalogEntry{}, fmt.Errorf("unsafe category %q", entry.Category)
	}
	owner, name, ok := splitRepo(entry.Repo)
	if !ok {
		return catalogEntry{}, fmt.Errorf("repo %q must be in owner/name form", entry.Repo)
	}

	status, err := normalizeStatus(values[2])
	if err != nil {
		return catalogEntry{}, fmt.Errorf("repo %q: %w", entry.Repo, err)
	}
	entry.Status = status
	entry.Success = status == statusDownloaded

	var parseErr error
	if entry.ArchiveBytes, parseErr = parseInt(values[4]); parseErr != nil {
		return catalogEntry{}, fmt.Errorf("repo %q archive_bytes: %w", entry.Repo, parseErr)
	}
	if entry.Files, parseErr = parseInt(values[5]); parseErr != nil {
		return catalogEntry{}, fmt.Errorf("repo %q files: %w", entry.Repo, parseErr)
	}
	if entry.ExtractedBytes, parseErr = parseInt(values[6]); parseErr != nil {
		return catalogEntry{}, fmt.Errorf("repo %q extracted_bytes: %w", entry.Repo, parseErr)
	}

	if entry.Success {
		if entry.Branch == "" {
			return catalogEntry{}, fmt.Errorf("repo %q: downloaded entry has no branch", entry.Repo)
		}
		if entry.ArchiveBytes <= 0 {
			return catalogEntry{}, fmt.Errorf("repo %q: downloaded entry has non-positive archive_bytes", entry.Repo)
		}
		entry.LocalSourcePath = "botnet-sources/" + entry.Category + "/" + owner + "__" + name
	} else if entry.ArchiveBytes != 0 || entry.Files != 0 || entry.ExtractedBytes != 0 {
		return catalogEntry{}, fmt.Errorf("repo %q: non-downloaded entry has non-zero size fields", entry.Repo)
	}
	return entry, nil
}

func normalizeStatus(raw string) (string, error) {
	switch raw {
	case "downloaded", "downloaded_existing":
		return statusDownloaded, nil
	case "too_large":
		return statusTooLarge, nil
	case "not_found_or_no_default_branch":
		return statusNotFound, nil
	default:
		return "", fmt.Errorf("unknown status %q", raw)
	}
}

func splitRepo(repo string) (string, string, bool) {
	owner, name, found := strings.Cut(repo, "/")
	if !found || owner == "" || name == "" || strings.Contains(name, "/") {
		return "", "", false
	}
	if owner == "." || owner == ".." || name == "." || name == ".." ||
		strings.ContainsAny(owner+name, `\`) {
		return "", "", false
	}
	return owner, name, true
}

func parseInt(raw string) (int64, error) {
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid integer %q", raw)
	}
	if n < 0 {
		return 0, fmt.Errorf("negative value %d", n)
	}
	return n, nil
}

func writeJSON(path string, entries []catalogEntry) error {
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(entries); err != nil {
		return fmt.Errorf("encode entries: %w", err)
	}
	if err := os.WriteFile(path, []byte(buf.String()), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
