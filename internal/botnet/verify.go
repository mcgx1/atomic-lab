package botnet

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// VerifyResult is the structured outcome for one catalog entry.
//
// For downloaded entries OK is true only when both the extracted source
// directory and the ZIP archive are present and plausible. Entries whose
// status is too_large or not_found are Skipped (OK=true, Skipped=true) because
// no local files are expected for them.
type VerifyResult struct {
	Repo                 string   `json:"repo"`
	Category             string   `json:"category"`
	Status               string   `json:"status"`
	OK                   bool     `json:"ok"`
	Skipped              bool     `json:"skipped"`
	SourcePath           string   `json:"source_path,omitempty"`
	SourceOK             bool     `json:"source_ok,omitempty"`
	ArchivePath          string   `json:"archive_path,omitempty"`
	ArchiveOK            bool     `json:"archive_ok,omitempty"`
	ArchiveSize          int64    `json:"archive_size"`
	ExpectedArchiveBytes int64    `json:"expected_archive_bytes"`
	Problems             []string `json:"problems,omitempty"`
}

// VerifyReport aggregates Verify results.
type VerifyReport struct {
	Root    string         `json:"root"`
	Total   int            `json:"total"`
	Checked int            `json:"checked"`
	OK      int            `json:"ok"`
	Failed  int            `json:"failed"`
	Skipped int            `json:"skipped"`
	Results []VerifyResult `json:"results"`
}

// Passed reports whether verified downloaded entries all passed. Skipped
// entries do not affect the verdict.
func (r VerifyReport) Passed() bool { return r.Failed == 0 }

// Verify checks the local collection rooted at root against the embedded
// catalog. It verifies, per downloaded entry, that the extracted source
// directory exists and is non-empty and that <category>/_zips/<owner>__<repo>.zip
// exists, is non-empty and has the archive_bytes recorded in catalog.csv.
//
// Verify does not hash archives or source files, does not read manifest.jsonl,
// and never opens, executes or imports collected code. A non-nil error means
// the root itself is missing or unusable; per-entry problems are reported in
// the returned report with Failed > 0.
func Verify(root string) (VerifyReport, error) {
	return verifyEntries(root, All())
}

func verifyEntries(root string, entries []Entry) (VerifyReport, error) {
	root = filepath.Clean(root)
	info, err := os.Stat(root)
	if err != nil {
		return VerifyReport{}, fmt.Errorf("botnet: verify root %q: %w", root, err)
	}
	if !info.IsDir() {
		return VerifyReport{}, fmt.Errorf("botnet: verify root %q is not a directory", root)
	}

	report := VerifyReport{Root: root, Total: len(entries), Results: make([]VerifyResult, 0, len(entries))}
	for _, entry := range entries {
		result := VerifyResult{
			Repo:                 entry.Repo,
			Category:             entry.Category,
			Status:               entry.Status,
			ExpectedArchiveBytes: entry.ArchiveBytes,
		}
		if !entry.Success || entry.Status != StatusDownloaded {
			result.OK = true
			result.Skipped = true
			report.Skipped++
			report.Results = append(report.Results, result)
			continue
		}

		report.Checked++
		result.SourcePath = SourcePath(root, entry)
		result.ArchivePath = ArchivePath(root, entry)

		switch sourceInfo, err := os.Stat(result.SourcePath); {
		case errors.Is(err, os.ErrNotExist):
			result.Problems = append(result.Problems, fmt.Sprintf("source directory missing: %s", result.SourcePath))
		case err != nil:
			result.Problems = append(result.Problems, fmt.Sprintf("source directory: %v", err))
		case !sourceInfo.IsDir():
			result.Problems = append(result.Problems, fmt.Sprintf("source path is not a directory: %s", result.SourcePath))
		default:
			names, readErr := os.ReadDir(result.SourcePath)
			switch {
			case readErr != nil:
				result.Problems = append(result.Problems, fmt.Sprintf("source directory unreadable: %v", readErr))
			case len(names) == 0:
				result.Problems = append(result.Problems, fmt.Sprintf("source directory is empty: %s", result.SourcePath))
			default:
				result.SourceOK = true
			}
		}

		archiveInfo, err := os.Stat(result.ArchivePath)
		switch {
		case errors.Is(err, os.ErrNotExist):
			result.Problems = append(result.Problems, fmt.Sprintf("archive missing: %s", result.ArchivePath))
		case err != nil:
			result.Problems = append(result.Problems, fmt.Sprintf("archive: %v", err))
		case !archiveInfo.Mode().IsRegular():
			result.Problems = append(result.Problems, fmt.Sprintf("archive path is not a regular file: %s", result.ArchivePath))
		default:
			result.ArchiveSize = archiveInfo.Size()
			switch {
			case archiveInfo.Size() <= 0:
				result.Problems = append(result.Problems, fmt.Sprintf("archive is empty: %s", result.ArchivePath))
			case archiveInfo.Size() != entry.ArchiveBytes:
				result.Problems = append(result.Problems, fmt.Sprintf(
					"archive size mismatch: got %d bytes, want %d (%s)", archiveInfo.Size(), entry.ArchiveBytes, result.ArchivePath))
			default:
				result.ArchiveOK = true
			}
		}

		result.OK = len(result.Problems) == 0
		if result.OK {
			report.OK++
		} else {
			report.Failed++
		}
		report.Results = append(report.Results, result)
	}
	return report, nil
}
