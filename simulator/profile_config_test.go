package simulator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kazuru-chidumbwe/hushprobe/internal/profile"
)

func hexFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dg.hex")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestChipConfigFromProfile(t *testing.T) {
	p := &profile.Profile{
		CardAccessHex: "3100",
		Injection:     profile.Injection{PaceSW: "6FFF", PaceFailOn: "mse_set_at", PaceChannel: "sw"},
		CAInjection:   profile.CAInjection{CaSW: "6A80"},
		AAInjection:   profile.AAInjection{AaSW: "6300", AaBadSignature: true},
		Dg15HexPath:   hexFile(t, "6f 02 ab cd\n"),
		Dual:          true,
	}
	cfg, err := ChipConfigFromProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	want := ChipConfig{
		CardAccessHex: "3100", PaceSW: "6FFF", PaceFailOn: "mse_set_at", PaceChannel: "sw",
		CaSW: "6A80", AaSW: "6300", AaBadSignature: true, Dg15Hex: "6F02ABCD", Dual: true,
	}
	if cfg != want {
		t.Fatalf("config\n got %+v\nwant %+v", cfg, want)
	}
}

func TestChipConfigFromProfileErrors(t *testing.T) {
	both := &profile.Profile{Dg14HexPath: hexFile(t, "6e00"), Dg15HexPath: hexFile(t, "6f00")}
	if _, err := ChipConfigFromProfile(both); err == nil || !strings.Contains(err.Error(), "both DG14 and DG15") {
		t.Fatalf("DG14 and DG15 together: got %v", err)
	}
	missing := filepath.Join(t.TempDir(), "missing.hex")
	if _, err := ChipConfigFromProfile(&profile.Profile{Dg14HexPath: missing}); err == nil || !strings.HasPrefix(err.Error(), "dg14:") {
		t.Fatalf("missing DG14 file: got %v", err)
	}
	if _, err := ChipConfigFromProfile(&profile.Profile{Dg15HexPath: missing}); err == nil || !strings.HasPrefix(err.Error(), "dg15:") {
		t.Fatalf("missing DG15 file: got %v", err)
	}
}
