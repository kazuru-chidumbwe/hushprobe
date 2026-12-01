package simulator

import (
	"bytes"
	"testing"

	"github.com/gmrtd/gmrtd/iso7816"
	"github.com/gmrtd/gmrtd/password"
)

// ICAO Doc 9303 Part 11 worked example, as in the profiles.
func testPassword(t *testing.T) *password.Password {
	t.Helper()
	p, err := password.NewPasswordMrzi("L898902C", "690806", "940623")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mse(t *PaceBacTransceiver) []byte {
	return t.Transceive(0x00, int(iso7816.INS_MANAGE_SE), 0xC1, 0xA4, nil, 0, nil)
}

func ga(t *PaceBacTransceiver) []byte {
	return t.Transceive(0x10, int(iso7816.INS_GENERAL_AUTHENTICATE), 0x00, 0x00, nil, 0, nil)
}

func TestPaceFailureAtMseSetAt(t *testing.T) {
	tr := NewPaceBacTransceiverWithChannel("6A80", "mse_set_at", "", testPassword(t))
	if tr.PaceFailureDelivered() {
		t.Fatal("delivered before any PACE command")
	}
	if got := mse(tr); !bytes.Equal(got, []byte{0x6A, 0x80}) {
		t.Fatalf("MSE:Set AT answered %X, want 6A80", got)
	}
	if !tr.PaceFailureDelivered() {
		t.Fatal("failure sent but not reported as delivered")
	}
}

func TestPaceFailureAtGeneralAuthenticate(t *testing.T) {
	tr := NewPaceBacTransceiverWithChannel("6F00", "general_authenticate", "sw", testPassword(t))
	if got := mse(tr); !bytes.Equal(got, []byte{0x90, 0x00}) {
		t.Fatalf("MSE:Set AT answered %X, want 9000", got)
	}
	if tr.PaceFailureDelivered() {
		t.Fatal("delivered after MSE:Set AT, before General Authenticate")
	}
	if got := ga(tr); !bytes.Equal(got, []byte{0x6F, 0x00}) {
		t.Fatalf("General Authenticate answered %X, want 6F00", got)
	}
	if !tr.PaceFailureDelivered() {
		t.Fatal("failure sent but not reported as delivered")
	}
}

func TestPaceChannelFaultsSendNoStatusWord(t *testing.T) {
	for _, ch := range []string{"timeout", "no_response", "transport_abort"} {
		tr := NewPaceBacTransceiverWithChannel("6A80", "mse_set_at", ch, testPassword(t))
		if got := mse(tr); len(got) != 0 {
			t.Errorf("%s: answered %X, want an empty response", ch, got)
		}
		if !tr.PaceFailureDelivered() {
			t.Errorf("%s: not reported as delivered", ch)
		}
	}
}

func TestUnknownInjectionValuesFallBackToDefaults(t *testing.T) {
	tr := NewPaceBacTransceiverWithChannel("6A80", "somewhere", "carrier_pigeon", testPassword(t))
	if tr.paceFailOn != "mse_set_at" || tr.paceChannel != "sw" {
		t.Fatalf("got point %q channel %q, want mse_set_at and sw", tr.paceFailOn, tr.paceChannel)
	}
}

func TestBacStillWorksAfterPaceFailure(t *testing.T) {
	tr := NewPaceBacTransceiverWithChannel("6A80", "mse_set_at", "", testPassword(t))
	mse(tr)
	got := tr.Transceive(0x00, int(iso7816.INS_GET_CHALLENGE), 0, 0, nil, 8, nil)
	if len(got) != 10 || !bytes.Equal(got[8:], []byte{0x90, 0x00}) {
		t.Fatalf("GET CHALLENGE after a PACE failure answered %X", got)
	}
}

func TestDocumentChipDeliveryNeedsAnAttempt(t *testing.T) {
	cfg := ChipConfig{CardAccessHex: "31143012060A04007F0007020204020402010202010D", PaceSW: "6A80",
		PaceFailOn: "mse_set_at", CaSW: "6A80", AaSW: "6A80"}
	chip := NewDocumentChip(cfg, testPassword(t))
	for _, m := range []string{"PACE", "CA", "AA"} {
		if chip.FaultDelivered(m) {
			t.Errorf("%s reported as delivered before the reader tried it", m)
		}
	}
	if chip.FaultDelivered("XX") {
		t.Error("unknown mechanism reported as delivered")
	}
}

func TestFailOrUsesConfiguredWordElse6D00(t *testing.T) {
	c := &DocumentChip{}
	if got := c.failOr([]byte{0x69, 0x82}); !bytes.Equal(got, []byte{0x69, 0x82}) {
		t.Fatalf("got %X", got)
	}
	if got := c.failOr(nil); !bytes.Equal(got, []byte{0x6D, 0x00}) {
		t.Fatalf("got %X, want 6D00", got)
	}
}
