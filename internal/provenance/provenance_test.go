package provenance

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeProfile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCollectRecordsTheRun(t *testing.T) {
	t.Setenv("HUSHPROBE_COMMIT", "abc123")
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	body := `{"id":"p"}`
	path := writeProfile(t, body)
	rec, err := Collect(Options{
		ProfilePath: path, SuiteID: "smoke", SuiteSeed: 7, SuiteN: 13, RunIndex: 0,
		Driver: "go/test", Variant: "default", CallerOptions: "guard", GmrtdCommit: "64bd6ab",
		JavaVersion: "21", PythonVer: "3.13",
	})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(body))
	want := Record{
		HarnessCommit: "abc123", HarnessDirty: nil, GmrtdCommit: "64bd6ab", GoVersion: rec.GoVersion,
		JavaVersion: "21", PythonVersion: "3.13", ProfilePath: rec.ProfilePath,
		ProfileSHA256: hex.EncodeToString(sum[:]), SuiteID: "smoke", SuiteSeed: 7, SuiteN: 13, RunIndex: 1,
		Driver: "go/test", Variant: "default", CallerOptions: "guard", CapturedAtUTC: "2023-11-14T22:13:20Z",
	}
	if rec != want {
		t.Fatalf("record\n got %+v\nwant %+v", rec, want)
	}
	if rec.GoVersion == "" || rec.ProfilePath == "" {
		t.Fatalf("go_version and profile_path must be set: %+v", rec)
	}
}

func TestCollectKeepsAPositiveRunIndex(t *testing.T) {
	t.Setenv("HUSHPROBE_COMMIT", "abc123")
	rec, err := Collect(Options{ProfilePath: writeProfile(t, "{}"), RunIndex: 4})
	if err != nil {
		t.Fatal(err)
	}
	if rec.RunIndex != 4 {
		t.Fatalf("run_index=%d want 4", rec.RunIndex)
	}
}

func TestCollectFailsWithoutProfile(t *testing.T) {
	if _, err := Collect(Options{ProfilePath: filepath.Join(t.TempDir(), "missing.json")}); err == nil {
		t.Fatal("a missing profile must be an error")
	}
}

func TestGmrtdCommitFromEnvironment(t *testing.T) {
	t.Setenv("GMRTD_COMMIT", " b861835 ")
	if got := gmrtdCommit(""); got != "b861835" {
		t.Fatalf("gmrtd commit %q", got)
	}
	if got := gmrtdCommit("8fea245"); got != "8fea245" {
		t.Fatalf("the compiled-in commit must win, got %q", got)
	}
}

func TestCapturedAtUTC(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	if got := capturedAtUTC(); got != "1970-01-01T00:00:00Z" {
		t.Fatalf("epoch 0 gave %q", got)
	}
	for _, bad := range []string{"", "not-a-number", "-5"} {
		t.Setenv("SOURCE_DATE_EPOCH", bad)
		if got := capturedAtUTC(); !strings.HasSuffix(got, "Z") || got == "1970-01-01T00:00:00Z" {
			t.Fatalf("SOURCE_DATE_EPOCH=%q gave %q, want the current time", bad, got)
		}
	}
}

func TestDirtyIsUnknownForAnotherCommit(t *testing.T) {
	// A commit named by HUSHPROBE_COMMIT that is not the work tree's HEAD (the image has no work
	// tree at all): whether its files were edited cannot be known.
	t.Setenv("HUSHPROBE_COMMIT", "not-a-commit")
	commit, dirty := resolveHarnessCommit()
	if commit != "not-a-commit" || dirty != nil {
		t.Fatalf("got %q dirty %v, want the named commit and dirty unknown (nil)", commit, dirty)
	}
}

func TestHarnessCommitWithoutEnvironment(t *testing.T) {
	t.Setenv("HUSHPROBE_COMMIT", "")
	commit, dirty := resolveHarnessCommit()
	if commit == "" {
		t.Fatal("harness_commit must never be empty (a commit or \"unknown\")")
	}
	if (commit == "unknown") != (dirty == nil) {
		t.Fatalf("commit %q with dirty %v: dirty is known exactly when the commit is", commit, dirty)
	}
}

func TestRepoRelativePath(t *testing.T) {
	root, err := findModuleRoot()
	if err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(root, "profiles", "pace", "x.json")
	if got := repoRelativePath(inside); got != "profiles/pace/x.json" {
		t.Fatalf("inside the module: %q", got)
	}
	if got := repoRelativePath("relative/x.json"); strings.Contains(got, "\\") {
		t.Fatalf("paths are stored with forward slashes: %q", got)
	}
}

func TestFileSHA256(t *testing.T) {
	got, err := fileSHA256(writeProfile(t, "abc"))
	if err != nil {
		t.Fatal(err)
	}
	if got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("sha256(abc) = %s", got)
	}
}
