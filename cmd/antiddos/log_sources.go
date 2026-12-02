package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/it-nsk/antiddos/internal/config"
	"github.com/it-nsk/antiddos/internal/parser"
	"github.com/it-nsk/antiddos/internal/reader"
	"golang.org/x/sys/unix"
)

type discoveredLog struct {
	Format    string `json:"format"`
	LogFormat string `json:"log_format,omitempty"`
}

type checkedLogSource struct {
	Path string `json:"path"`
	discoveredLog
}

func logSourcesCommand(args []string, input io.Reader, out, diagnostics io.Writer) error {
	flags := flag.NewFlagSet("log-sources", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	checkUser := flags.String("check-user", "antiddos", "require this account for the file access checks")
	generateConfig := flags.Bool("generate-config", false, "emit a complete dry-run configuration")
	skipInvalid := flags.Bool("skip-invalid", false, "skip invalid sources and paths hidden by the systemd service")
	databasePath := flags.String("database-path", "", "override the SQLite path in the generated config")
	flags.Usage = func() {
		fmt.Fprintln(diagnostics, "Usage: antiddos log-sources [OPTIONS] < domains-with-logs.json")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("log-sources reads the discovery JSON from standard input")
	}
	if *databasePath != "" && (!*generateConfig || !filepath.IsAbs(*databasePath)) {
		return errors.New("--database-path requires --generate-config and an absolute path")
	}
	account, err := user.Lookup(*checkUser)
	if err != nil {
		return fmt.Errorf("look up check user %q: %w", *checkUser, err)
	}
	if account.Uid != strconv.Itoa(os.Geteuid()) {
		return fmt.Errorf("run log-sources as %q to check that account's file access", *checkUser)
	}

	var inventory struct {
		LogSources map[string]discoveredLog `json:"log_sources"`
	}
	decoder := json.NewDecoder(input)
	if err := decoder.Decode(&inventory); err != nil {
		return fmt.Errorf("read discovery JSON: %w", err)
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("expected a single discovery JSON document")
	}
	if len(inventory.LogSources) == 0 {
		return errors.New("discovery JSON has no log sources")
	}

	byPath := make(map[string]discoveredLog, len(inventory.LogSources))
	for path, source := range inventory.LogSources {
		if !filepath.IsAbs(path) {
			return fmt.Errorf("log path must be absolute: %q", path)
		}
		cleanPath := filepath.Clean(path)
		if previous, exists := byPath[cleanPath]; exists && previous != source {
			return fmt.Errorf("conflicting formats for %q", cleanPath)
		}
		byPath[cleanPath] = source
	}
	paths := make([]string, 0, len(byPath))
	for path := range byPath {
		paths = append(paths, path)
	}
	slices.Sort(paths)

	checkedPaths := make([]string, 0, len(paths))
	var failures []error
	for _, path := range paths {
		source := byPath[path]
		sampled, matched, err := checkLogSource(path, source, *generateConfig || *skipInvalid)
		if err != nil {
			if *skipInvalid {
				fmt.Fprintf(diagnostics, "Skipped %s: %v\n", path, err)
			} else {
				failures = append(failures, fmt.Errorf("%s: %w", path, err))
			}
			continue
		}
		switch {
		case sampled == 0:
			fmt.Fprintf(diagnostics, "%s: readable, directory watch works, format accepted, no log lines to verify\n", path)
		case matched == 0:
			fmt.Fprintf(diagnostics, "%s: readable, directory watch works, 0/%d sample lines contain a supported error event\n", path, sampled)
		default:
			fmt.Fprintf(diagnostics, "%s: readable, directory watch works, %d/%d sample lines parsed\n", path, matched, sampled)
		}
		checkedPaths = append(checkedPaths, path)
	}
	if len(failures) != 0 {
		return errors.Join(failures...)
	}
	if len(checkedPaths) == 0 {
		return errors.New("no usable log sources")
	}
	sources := namedLogSources(checkedPaths, byPath)
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	document := map[string]any{"log_sources": sources}
	if *generateConfig {
		if *databasePath == "" {
			*databasePath = config.DefaultDatabasePath
		}
		document["database_path"] = filepath.Clean(*databasePath)
		document["start_position"] = "end"
		document["block_mode"] = config.BlockModeDryRun
		rules := starterLogRules(sources)
		document["engine"] = map[string][]starterLogRule{"rules": rules}
		fmt.Fprintf(diagnostics, "Prepared %d log sources and %d rules in dry_run mode\n", len(sources), len(rules))
	}
	return encoder.Encode(document)
}

func namedLogSources(sortedPaths []string, byPath map[string]discoveredLog) map[string]checkedLogSource {
	baseIDs := make([]string, 0, len(sortedPaths))
	reserved := make(map[string]bool, len(sortedPaths))
	for _, path := range sortedPaths {
		base := strings.TrimSuffix(strings.ToLower(filepath.Base(path)), ".log")
		label := strings.Join(strings.FieldsFunc(base, func(char rune) bool {
			return (char < 'a' || char > 'z') && (char < '0' || char > '9')
		}), "-")
		if label == "" {
			label = "log"
		}
		id := "nginx-" + label
		baseIDs = append(baseIDs, id)
		reserved[id] = true
	}

	sources := make(map[string]checkedLogSource, len(sortedPaths))
	nextSuffix := make(map[string]int)
	for index, path := range sortedPaths {
		base := baseIDs[index]
		id := base
		if suffix := nextSuffix[base]; suffix != 0 {
			for {
				id = base + "-" + strconv.Itoa(suffix)
				suffix++
				if !reserved[id] {
					break
				}
			}
			nextSuffix[base] = suffix
		} else {
			nextSuffix[base] = 2
		}
		sources[id] = checkedLogSource{Path: path, discoveredLog: byPath[path]}
	}
	return sources
}

type starterLogRule struct {
	ID        string `json:"id"`
	LogSource string `json:"log_source"`
	Enabled   bool   `json:"enabled"`
	Type      string `json:"type"`
	Action    string `json:"action"`
	PathRegex string `json:"path_regex"`
	Window    string `json:"window"`
	Threshold int    `json:"threshold"`
	GroupBy   string `json:"group_by"`
}

func starterLogRules(sources map[string]checkedLogSource) []starterLogRule {
	ids := make([]string, 0, len(sources))
	for id := range sources {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	rules := make([]starterLogRule, 0, len(ids))
	for _, id := range ids {
		rule := starterLogRule{
			LogSource: id, Enabled: true, Type: "rate", Action: config.RuleActionDryRun, GroupBy: "ip",
		}
		if sources[id].Format == parser.FormatNginxError {
			rule.ID, rule.PathRegex, rule.Window, rule.Threshold = "basic-auth-"+id, "^/auth/basic/failure$", "60s", 5
		} else {
			rule.ID, rule.PathRegex, rule.Window, rule.Threshold = "home-burst-"+id, "^/$", "5s", 10
		}
		rules = append(rules, rule)
	}
	return rules
}

func checkLogSource(path string, source discoveredLog, checkSystemdPaths bool) (sampled, matched int, err error) {
	switch source.Format {
	case parser.FormatNginxCombined, parser.FormatNginxCustom, parser.FormatNginxError:
	default:
		return 0, 0, fmt.Errorf("unsupported Nginx log format %q", source.Format)
	}
	if source.Format == parser.FormatNginxCustom && strings.TrimSpace(source.LogFormat) == "" {
		return 0, 0, errors.New("nginx_custom requires a log_format directive")
	}
	logParser, err := parser.New(source.Format, source.LogFormat)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid log format: %w", err)
	}
	if checkSystemdPaths {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return 0, 0, err
		}
		// ProtectHome, PrivateTmp and PrivateDevices change the paths visible
		// to the service compared with a direct runuser check.
		for _, hidden := range []string{"/home", "/root", "/run/user", "/tmp", "/var/tmp", "/dev"} {
			if path == hidden || strings.HasPrefix(path, hidden+"/") ||
				resolved == hidden || strings.HasPrefix(resolved, hidden+"/") {
				return 0, 0, errors.New("path is hidden by the systemd service")
			}
		}
	}
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return 0, 0, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return 0, 0, err
	}
	if !info.Mode().IsRegular() {
		return 0, 0, errors.New("not a regular file")
	}
	if err := reader.CheckWatchDirectory(path); err != nil {
		return 0, 0, err
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for i := 0; i < 32 && scanner.Scan(); i++ {
		if strings.TrimSpace(scanner.Text()) == "" {
			continue
		}
		sampled++
		if _, err := logParser.Parse(scanner.Text()); err == nil {
			matched++
		}
	}
	if err := scanner.Err(); err != nil {
		return sampled, matched, fmt.Errorf("read sample: %w", err)
	}
	if sampled != 0 && matched == 0 && source.Format != parser.FormatNginxError {
		return sampled, matched, fmt.Errorf("none of %d sample lines match %s", sampled, source.Format)
	}
	return sampled, matched, nil
}
