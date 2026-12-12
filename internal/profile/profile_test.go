package profile

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoad(t *testing.T) {
	path := write(t, "p.json", `{
	  "id": "PACE-mse-set-at-6fff", "mechanism": "PACE",
	  "mrz": {"document_number": "L898902C3", "date_of_birth": "740812", "date_of_expiry": "120415"},
	  "injection": {"pace_fail_on": "mse_set_at", "pace_sw": "6FFF"},
	  "aa_injection": {"aa_bad_signature": true},
	  "peer": "vsmartcard", "vsmartcard": {"pace_step": "ga2", "pace_sw": "6300"}
	}`)
	p, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != "PACE-mse-set-at-6fff" || p.MRZ.DocumentNumber != "L898902C3" || p.Injection.PaceSW != "6FFF" ||
		!p.AAInjection.AaBadSignature || p.Peer != "vsmartcard" || p.Vsmartcard.PaceStep != "ga2" {
		t.Fatalf("profile not read as written: %+v", p)
	}
}

func TestLoadRejects(t *testing.T) {
	cases := map[string]string{
		"not JSON":            `{`,
		"no id":               `{"mrz": {"document_number": "X"}}`,
		"no MRZ":              `{"id": "p"}`,
		"wrong id type":       `{"id": 5, "mrz": {"document_number": "X"}}`,
		"unknown fault point": `{"id": "p", "mrz": {"document_number": "X"}, "injection": {"pace_fail_on": "somewhere"}}`,
		"unknown channel":     `{"id": "p", "mrz": {"document_number": "X"}, "injection": {"pace_channel": "carrier_pigeon"}}`,
		"bad status word":     `{"id": "p", "mrz": {"document_number": "X"}, "injection": {"pace_sw": "6A8"}}`,
		"long status word":    `{"id": "p", "mrz": {"document_number": "X"}, "ca_injection": {"ca_sw": "6A8000"}}`,
		"unknown CA point":    `{"id": "p", "mrz": {"document_number": "X"}, "ca_injection": {"ca_fail_on": "general_authenticate"}}`,
		"unknown AA point":    `{"id": "p", "mrz": {"document_number": "X"}, "aa_injection": {"aa_fail_on": "x"}}`,
		"access control":      `{"id": "p", "mrz": {"document_number": "X"}, "access_control": "sometimes"}`,
		"ta injection":        `{"id": "p", "mrz": {"document_number": "X"}, "ta_injection": {}}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(write(t, "p.json", body)); err == nil {
				t.Fatalf("%s: want an error", name)
			}
		})
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("missing file: want an error")
	}
}

func TestLoadHexFile(t *testing.T) {
	got, err := LoadHexFile(write(t, "dg.hex", "6F 01\r\n\tAB\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte{0x6f, 0x01, 0xab}) {
		t.Fatalf("got % x", got)
	}
	if _, err := LoadHexFile(write(t, "bad.hex", "6G")); err == nil {
		t.Fatal("bad hex: want an error")
	}
	if _, err := LoadHexFile(filepath.Join(t.TempDir(), "missing.hex")); err == nil {
		t.Fatal("missing file: want an error")
	}
}

func TestVsmartcardPaceFaultPoint(t *testing.T) {
	for step, want := range map[string]string{
		"":    "",
		"mse": "PACE/mse_set_at",
		"ga1": "PACE/general_authenticate_step1",
		"ga4": "PACE/general_authenticate_step4",
		"kat": "PACE/kat",
	} {
		if got := VsmartcardPaceFaultPoint(step); got != want {
			t.Errorf("%q: got %q want %q", step, got, want)
		}
	}
}
