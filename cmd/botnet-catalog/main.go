// Command botnet-catalog queries Atomic-Lab's embedded, versioned metadata index
// of the offline botnet-sources collection. It never executes, builds, imports
// or reads collected source code; verify only checks directory existence,
// non-emptiness and ZIP archive sizes.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"atomic-lab/internal/botnet"
)

const usageText = `Atomic-Lab botnet source catalog (embedded metadata)

Usage:
  botnet-catalog [-json] <command> [flags]

Commands:
  stats                         Show catalog totals (statuses, categories, bytes, files)
  list                          List entries; filter with --category, --status, --search
  show <owner/repo>             Show one entry and its associated family profiles
  families                      Show curated family/category profiles (static research classification)
  verify [-root <path>]         Verify extracted source dirs and _zips archive sizes
  help                          Show this help

Flags:
  -json, --json                 Emit JSON instead of text (accepted before or after the command)
  -h, -help                     Show help (also valid after a command)

list flags:
  --category <name>             Filter by catalog category (iot-botnets, c2-frameworks,
                                loaders-evasion, ddos-tools, vuln-pocs, ecosystem-extras)
  --status <status>             Filter by normalized status: downloaded, too_large, not_found
                                (all and downloader spellings such as downloaded_existing are accepted)
  --search <terms>              Case-insensitive search over repo, category, notes and associated
                                family ids/names/aliases; all whitespace-separated terms must match

verify:
  -root <path>                  Collection root (containing _manifests/catalog.csv and category dirs),
                                or a repo root that contains botnet-sources/. Default: walk upward from
                                the current directory looking for botnet-sources/_manifests/catalog.csv.

Exit codes:
  0  success (verify: all checked entries passed)
  1  verify failure (missing/mismatched artifacts) or I/O error
  2  usage error (unknown command/flag, bad arguments, unknown repo)

Examples:
  botnet-catalog stats
  botnet-catalog stats -json
  botnet-catalog list --category ddos-tools --status downloaded
  botnet-catalog list --search "slowloris" -json
  botnet-catalog show jgamblin/Mirai-Source-Code
  botnet-catalog families -json
  botnet-catalog verify
  botnet-catalog verify -root .\botnet-sources -json
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	args, jsonOut := stripJSONFlag(args)
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	command, rest := args[0], args[1:]
	switch command {
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return 0
	case "stats":
		return runStats(rest, jsonOut, stdout, stderr)
	case "list":
		return runList(rest, jsonOut, stdout, stderr)
	case "show":
		return runShow(rest, jsonOut, stdout, stderr)
	case "families":
		return runFamilies(rest, jsonOut, stdout, stderr)
	case "verify":
		return runVerify(rest, jsonOut, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "botnet-catalog: unknown command %q\n\n%s", command, usageText)
		return 2
	}
}

// stripJSONFlag removes -json/--json wherever it appears so that both
// "botnet-catalog -json list" and "botnet-catalog list -json" work despite
// Go's flag package stopping at the first positional argument.
func stripJSONFlag(args []string) ([]string, bool) {
	out := make([]string, 0, len(args))
	found := false
	for _, arg := range args {
		switch arg {
		case "-json", "--json", "-json=true", "--json=true":
			found = true
			continue
		case "-json=false", "--json=false":
			continue
		}
		out = append(out, arg)
	}
	return out, found
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("botnet-catalog "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// parseFlags returns (exitCode, done). done is true when the caller should
// return exitCode immediately (help or a parse error).
func parseFlags(fs *flag.FlagSet, args []string) (int, bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, true
		}
		return 2, true
	}
	return 0, false
}

func runStats(args []string, jsonOut bool, stdout, stderr io.Writer) int {
	fs := newFlagSet("stats", stderr)
	if code, done := parseFlags(fs, args); done {
		return code
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "botnet-catalog: stats takes no arguments")
		return 2
	}
	stats := botnet.Stats()
	if jsonOut {
		return encodeJSON(stdout, stderr, stats)
	}
	printStatsText(stdout, stats)
	return 0
}

func printStatsText(w io.Writer, stats botnet.CatalogStats) {
	fmt.Fprintf(w, "Botnet source catalog (embedded metadata, %d entries)\n", stats.Total)
	fmt.Fprintf(w, "  entries:          %s\n", commas(int64(stats.Total)))
	fmt.Fprintf(w, "  downloaded:       %s\n", commas(int64(stats.Downloaded)))
	fmt.Fprintf(w, "  failed:           %s (too_large: %d, not_found: %d)\n", commas(int64(stats.Failed)), stats.TooLarge, stats.NotFound)
	fmt.Fprintf(w, "  archive bytes:    %s (%s)\n", commas(stats.ArchiveBytes), humanBytes(stats.ArchiveBytes))
	fmt.Fprintf(w, "  extracted bytes:  %s (%s)\n", commas(stats.ExtractedBytes), humanBytes(stats.ExtractedBytes))
	fmt.Fprintf(w, "  files:            %s\n", commas(stats.Files))
	fmt.Fprintln(w)

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CATEGORY\tTOTAL\tDOWNLOADED\tARCHIVE BYTES\tEXTRACTED BYTES\tFILES")
	for _, category := range botnet.Categories() {
		c := stats.ByCategory[category]
		fmt.Fprintf(tw, "%s\t%d\t%d\t%s\t%s\t%s\n",
			category, c.Total, c.Downloaded, commas(c.ArchiveBytes), commas(c.ExtractedBytes), commas(c.Files))
	}
	_ = tw.Flush()
}

func runList(args []string, jsonOut bool, stdout, stderr io.Writer) int {
	fs := newFlagSet("list", stderr)
	category := fs.String("category", "", "filter by catalog category")
	status := fs.String("status", "", "filter by status: downloaded, too_large, not_found, or all")
	search := fs.String("search", "", "case-insensitive search terms; all whitespace-separated terms must match")
	if code, done := parseFlags(fs, args); done {
		return code
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "botnet-catalog: list takes no positional arguments (got %q)\n", fs.Args())
		return 2
	}

	entries := botnet.Filter(botnet.FilterOptions{
		Category: *category,
		Status:   *status,
		Search:   *search,
	})
	if jsonOut {
		return encodeJSON(stdout, stderr, entries)
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "REPO\tCATEGORY\tSTATUS\tARCHIVE BYTES\tFILES\tEXTRACTED BYTES\tNOTES")
	for _, entry := range entries {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			entry.Repo, entry.Category, entry.Status,
			commas(entry.ArchiveBytes), commas(entry.Files), commas(entry.ExtractedBytes), dashIfEmpty(entry.Notes))
	}
	_ = tw.Flush()

	var downloaded, tooLarge, notFound int
	var archiveBytes, extractedBytes, files int64
	for _, entry := range entries {
		switch entry.Status {
		case botnet.StatusDownloaded:
			downloaded++
			archiveBytes += entry.ArchiveBytes
			extractedBytes += entry.ExtractedBytes
			files += entry.Files
		case botnet.StatusTooLarge:
			tooLarge++
		case botnet.StatusNotFound:
			notFound++
		}
	}
	noun := "entries"
	if len(entries) == 1 {
		noun = "entry"
	}
	fmt.Fprintf(stdout, "\n%d %s (downloaded %d, too_large %d, not_found %d); archive bytes %s (%s); extracted bytes %s (%s); files %s\n",
		len(entries), noun, downloaded, tooLarge, notFound,
		commas(archiveBytes), humanBytes(archiveBytes),
		commas(extractedBytes), humanBytes(extractedBytes), commas(files))
	return 0
}

type familyRef struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Group string `json:"group"`
}

type showOutput struct {
	Entry    botnet.Entry `json:"entry"`
	Families []familyRef  `json:"families"`
}

func runShow(args []string, jsonOut bool, stdout, stderr io.Writer) int {
	fs := newFlagSet("show", stderr)
	if code, done := parseFlags(fs, args); done {
		return code
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "botnet-catalog: usage: botnet-catalog show <owner/repo>")
		return 2
	}
	repo := fs.Arg(0)
	entry, ok := botnet.Get(repo)
	if !ok {
		fmt.Fprintf(stderr, "botnet-catalog: unknown repo %q (try: botnet-catalog list --search %q)\n", repo, repo)
		return 2
	}

	profiles := botnet.FamiliesFor(entry.Repo)
	refs := make([]familyRef, 0, len(profiles))
	for _, profile := range profiles {
		refs = append(refs, familyRef{ID: profile.ID, Name: profile.Name, Kind: profile.Kind, Group: profile.Group})
	}

	if jsonOut {
		return encodeJSON(stdout, stderr, showOutput{Entry: entry, Families: refs})
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "repo:\t%s\n", entry.Repo)
	fmt.Fprintf(tw, "category:\t%s\n", entry.Category)
	fmt.Fprintf(tw, "status:\t%s\n", entry.Status)
	fmt.Fprintf(tw, "success:\t%t\n", entry.Success)
	fmt.Fprintf(tw, "branch:\t%s\n", dashIfEmpty(entry.Branch))
	fmt.Fprintf(tw, "archive_bytes:\t%s\n", commas(entry.ArchiveBytes))
	fmt.Fprintf(tw, "files:\t%s\n", commas(entry.Files))
	fmt.Fprintf(tw, "extracted_bytes:\t%s\n", commas(entry.ExtractedBytes))
	fmt.Fprintf(tw, "local_source_path:\t%s\n", dashIfEmpty(entry.LocalSourcePath))
	fmt.Fprintf(tw, "notes:\t%s\n", dashIfEmpty(entry.Notes))
	labels := make([]string, 0, len(refs))
	for _, ref := range refs {
		labels = append(labels, fmt.Sprintf("%s (%s)", ref.ID, ref.Kind))
	}
	fmt.Fprintf(tw, "families:\t%s\n", joinOr(labels, "(none)"))
	_ = tw.Flush()
	return 0
}

func runFamilies(args []string, jsonOut bool, stdout, stderr io.Writer) int {
	fs := newFlagSet("families", stderr)
	if code, done := parseFlags(fs, args); done {
		return code
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "botnet-catalog: families takes no arguments")
		return 2
	}
	profiles := botnet.Families()
	if jsonOut {
		return encodeJSON(stdout, stderr, profiles)
	}

	for i, profile := range profiles {
		if i > 0 {
			fmt.Fprintln(stdout)
		}
		fmt.Fprintf(stdout, "%s — %s\n", profile.ID, profile.Name)
		fmt.Fprintf(stdout, "  kind: %s | group: %s | classification: %s | runtime_verified: %t\n",
			profile.Kind, profile.Group, profile.Classification, profile.RuntimeVerified)
		if len(profile.Aliases) > 0 {
			fmt.Fprintf(stdout, "  aliases: %s\n", strings.Join(profile.Aliases, ", "))
		}
		fmt.Fprintf(stdout, "  summary: %s\n", profile.Summary)
		if profile.C2Model != "" {
			fmt.Fprintf(stdout, "  c2_model: %s\n", profile.C2Model)
		}
		fmt.Fprintln(stdout, "  capabilities:")
		for _, capability := range profile.Capabilities {
			fmt.Fprintf(stdout, "    - %s\n", capability)
		}
		if len(profile.CatalogCategories) > 0 {
			fmt.Fprintf(stdout, "  catalog_categories: %s\n", strings.Join(profile.CatalogCategories, ", "))
		}
		fmt.Fprintf(stdout, "  repos (%d): %s\n", len(profile.Repos), joinOr(profile.Repos, "(none)"))
		if len(profile.RelatedRepos) > 0 {
			fmt.Fprintf(stdout, "  related_repos: %s\n", strings.Join(profile.RelatedRepos, ", "))
		}
		fmt.Fprintf(stdout, "  coverage: %s\n", profile.Coverage)
		if len(profile.SourceDocs) > 0 {
			fmt.Fprintf(stdout, "  source_docs: %s\n", strings.Join(profile.SourceDocs, ", "))
		}
	}
	return 0
}

func runVerify(args []string, jsonOut bool, stdout, stderr io.Writer) int {
	fs := newFlagSet("verify", stderr)
	rootFlag := fs.String("root", "", "botnet-sources collection root (or repo root containing botnet-sources/); default: discover upward from cwd")
	if code, done := parseFlags(fs, args); done {
		return code
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "botnet-catalog: verify takes no positional arguments; use -root <path>")
		return 2
	}

	root, err := resolveVerifyRoot(*rootFlag)
	if err != nil {
		fmt.Fprintf(stderr, "botnet-catalog: verify: %v\n", err)
		return 1
	}
	report, err := botnet.Verify(root)
	if err != nil {
		fmt.Fprintf(stderr, "botnet-catalog: verify: %v\n", err)
		return 1
	}

	if jsonOut {
		if code := encodeJSON(stdout, stderr, report); code != 0 {
			return code
		}
	} else {
		printVerifyText(stdout, report)
	}
	if !report.Passed() {
		return 1
	}
	return 0
}

func printVerifyText(w io.Writer, report botnet.VerifyReport) {
	fmt.Fprintf(w, "root:     %s\n", report.Root)
	fmt.Fprintf(w, "entries:  %d (checked %d, ok %d, failed %d, skipped %d)\n",
		report.Total, report.Checked, report.OK, report.Failed, report.Skipped)
	for _, result := range report.Results {
		if result.Skipped {
			fmt.Fprintf(w, "skipped:  %s (%s)\n", result.Repo, result.Status)
		}
	}
	if report.Failed > 0 {
		fmt.Fprintln(w, "failures:")
		for _, result := range report.Results {
			if result.OK {
				continue
			}
			fmt.Fprintf(w, "  FAIL  %s [%s]: %s\n", result.Repo, result.Category, strings.Join(result.Problems, "; "))
		}
		fmt.Fprintln(w, "verdict:  FAIL")
		return
	}
	fmt.Fprintln(w, "verdict:  PASS")
}

// resolveVerifyRoot accepts either a botnet-sources collection root (contains
// _manifests/catalog.csv) or a repository root containing botnet-sources/.
func resolveVerifyRoot(explicit string) (string, error) {
	explicit = strings.TrimSpace(explicit)
	if explicit == "" {
		root, ok := discoverCollectionRoot()
		if !ok {
			return "", errors.New("botnet-sources collection not found; run from the repository tree or pass -root <path>")
		}
		return root, nil
	}
	root := filepath.Clean(explicit)
	info, err := os.Stat(root)
	if err != nil {
		return "", fmt.Errorf("root %q: %w", explicit, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("root %q is not a directory", explicit)
	}
	if isFile(filepath.Join(root, "_manifests", "catalog.csv")) {
		return root, nil
	}
	nested := filepath.Join(root, "botnet-sources")
	if isFile(filepath.Join(nested, "_manifests", "catalog.csv")) {
		return nested, nil
	}
	return root, nil
}

func discoverCollectionRoot() (string, bool) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", false
	}
	dir := cwd
	for {
		if isFile(filepath.Join(dir, "_manifests", "catalog.csv")) {
			return dir, true
		}
		candidate := filepath.Join(dir, "botnet-sources")
		if isFile(filepath.Join(candidate, "_manifests", "catalog.csv")) {
			return candidate, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}

func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func encodeJSON(w, stderr io.Writer, value any) int {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		fmt.Fprintf(stderr, "botnet-catalog: encode JSON: %v\n", err)
		return 1
	}
	return 0
}

func dashIfEmpty(value string) string {
	if strings.TrimSpace(value) == "" {
		return "-"
	}
	return value
}

func joinOr(values []string, fallback string) string {
	if len(values) == 0 {
		return fallback
	}
	return strings.Join(values, ", ")
}

func commas(n int64) string {
	negative := n < 0
	if negative {
		n = -n
	}
	digits := fmt.Sprintf("%d", n)
	var b strings.Builder
	for i, digit := range digits {
		if i > 0 && (len(digits)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(digit)
	}
	if negative {
		return "-" + b.String()
	}
	return b.String()
}

func humanBytes(n int64) string {
	const unit = int64(1024)
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := unit, 0
	for value := n / unit; value >= unit; value /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
