package provenance

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Record is embedded in every run artifact, so that each run can be reproduced.
type Record struct {
	HarnessCommit string `json:"harness_commit"`
	// HarnessDirty says whether tracked files differed from HarnessCommit; null (unknown) when no
	// work tree at that commit was checked, as in the image.
	HarnessDirty  *bool  `json:"harness_dirty"`
	GmrtdCommit   string `json:"gmrtd_commit,omitempty"`
	GoVersion     string `json:"go_version,omitempty"`
	JavaVersion   string `json:"java_version,omitempty"`
	PythonVersion string `json:"python_version,omitempty"`
	ProfilePath   string `json:"profile_path"`
	ProfileSHA256 string `json:"profile_sha256"`
	SuiteID       string `json:"suite_id,omitempty"`
	SuiteSeed     int    `json:"suite_seed,omitempty"`
	SuiteN        int    `json:"suite_n,omitempty"`
	RunIndex      int    `json:"run_index"`
	Driver        string `json:"driver"`
	Variant       string `json:"variant"`
	CallerOptions string `json:"caller_options,omitempty"`
	CapturedAtUTC string `json:"captured_at_utc"`
}

// Options configures provenance collection for a single run.
type Options struct {
	ProfilePath string
	SuiteID     string
	SuiteSeed   int
	SuiteN      int
	RunIndex    int
	Driver      string
	Variant     string
	// CallerOptions names the caller choices of the run (e.g. "guard", "allow-bac-fallback").
	CallerOptions string
	// GmrtdCommit is the gmrtd commit compiled into the driver; empty falls back to the vendor checkout.
	GmrtdCommit string
	JavaVersion string
	PythonVer   string
}

// Collect builds a provenance record from the environment and profile file.
func Collect(opts Options) (Record, error) {
	commit, dirty := resolveHarnessCommit()

	profSHA, err := fileSHA256(opts.ProfilePath)
	if err != nil {
		return Record{}, fmt.Errorf("profile hash: %w", err)
	}

	runIndex := opts.RunIndex
	if runIndex < 1 {
		runIndex = 1
	}

	return Record{
		HarnessCommit: commit,
		HarnessDirty:  dirty,
		GmrtdCommit:   gmrtdCommit(opts.GmrtdCommit),
		GoVersion:     runtime.Version(),
		JavaVersion:   opts.JavaVersion,
		PythonVersion: opts.PythonVer,
		ProfilePath:   repoRelativePath(opts.ProfilePath),
		ProfileSHA256: profSHA,
		SuiteID:       opts.SuiteID,
		SuiteSeed:     opts.SuiteSeed,
		SuiteN:        opts.SuiteN,
		RunIndex:      runIndex,
		Driver:        opts.Driver,
		Variant:       opts.Variant,
		CallerOptions: opts.CallerOptions,
		CapturedAtUTC: capturedAtUTC(),
	}, nil
}

// capturedAtUTC honors SOURCE_DATE_EPOCH when set (reproducible manifests).
func capturedAtUTC() string {
	if v := strings.TrimSpace(os.Getenv("SOURCE_DATE_EPOCH")); v != "" {
		var sec int64
		if _, err := fmt.Sscanf(v, "%d", &sec); err == nil && sec >= 0 {
			return time.Unix(sec, 0).UTC().Format(time.RFC3339)
		}
	}
	return time.Now().UTC().Format(time.RFC3339)
}

func gmrtdCommit(compiled string) string {
	if compiled != "" {
		return compiled
	}
	return resolveGmrtdCommit()
}

func resolveGmrtdCommit() string {
	if env := strings.TrimSpace(os.Getenv("GMRTD_COMMIT")); env != "" {
		return env
	}
	root, err := findModuleRoot()
	if err != nil {
		return ""
	}
	candidates := []string{
		os.Getenv("GMRTD_PATH"),
		filepath.Join(root, "..", "_vendor", "gmrtd"),
		filepath.Join(root, "_vendor", "gmrtd"),
	}
	for _, dir := range candidates {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
		if err == nil {
			return strings.TrimSpace(string(out))
		}
	}
	return ""
}

// repoRelativePath stores profile_path relative to the harness module root when possible.
func repoRelativePath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return filepath.ToSlash(path)
	}
	root, err := findModuleRoot()
	if err != nil {
		return filepath.ToSlash(abs)
	}
	rel, err := filepath.Rel(root, abs)
	if err != nil {
		return filepath.ToSlash(abs)
	}
	return filepath.ToSlash(rel)
}

// resolveHarnessCommit returns the harness commit and whether tracked files differ from it.
// HUSHPROBE_COMMIT names the commit where there is no work tree (the image); dirty is nil
// (unknown) unless a work tree at that commit was checked.
func resolveHarnessCommit() (string, *bool) {
	env := strings.TrimSpace(os.Getenv("HUSHPROBE_COMMIT"))
	commit, dirty, err := gitHead()
	switch {
	case env != "" && err == nil && strings.HasPrefix(commit, env):
		return env, &dirty
	case env != "":
		return env, nil
	case err != nil || commit == "":
		return "unknown", nil
	}
	return commit, &dirty
}

func gitHead() (string, bool, error) {
	root, err := findModuleRoot()
	if err != nil {
		return "", false, err
	}
	out, err := exec.Command("git", "-C", root, "rev-parse", "HEAD").Output()
	if err != nil {
		return "", false, err
	}
	commit := strings.TrimSpace(string(out))
	if commit == "" {
		return "", false, fmt.Errorf("empty git rev-parse HEAD")
	}
	status, err := exec.Command("git", "-C", root, "status", "--porcelain", "--untracked-files=no").Output()
	if err != nil {
		return "", false, err
	}
	return commit, len(strings.TrimSpace(string(status))) > 0, nil
}

func findModuleRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found")
		}
		dir = parent
	}
}

func fileSHA256(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
