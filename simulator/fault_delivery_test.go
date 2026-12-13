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

func TestPaceChannelFaultsAreDistinct(t *testing.T) {
	cases := []struct {
		channel string
		empty   bool   // an empty frame (a response without a status word)
		hold    string // what the transport must do instead of answering
	}{
		{"no_response", true, ""},
		{"timeout", false, "timeout"},
		{"transport_abort", false, "transport_abort"},
	}
	for _, c := range cases {
		tr := NewPaceBacTransceiverWithChannel("", "mse_set_at", c.channel, testPassword(t))
		got := mse(tr)
		if c.empty && (got == nil || len(got) != 0) {
			t.Errorf("%s: answered %X (nil %v), want an empty frame", c.channel, got, got == nil)
		}
		if !c.empty && got != nil {
			t.Errorf("%s: answered %X, want no answer", c.channel, got)
		}
		if h := tr.TakeChannelHold(); h != c.hold {
			t.Errorf("%s: hold %q, want %q", c.channel, h, c.hold)
		}
		if h := tr.TakeChannelHold(); h != "" {
			t.Errorf("%s: hold %q taken twice", c.channel, h)
		}
		if !tr.PaceFailureDelivered() {
			t.Errorf("%s: not reported as delivered", c.channel)
		}
	}
}

func TestPaceFailsOnceThen6985(t *testing.T) {
	for _, point := range []string{"mse_set_at", "general_authenticate"} {
		tr := NewPaceBacTransceiverWithChannel("6C00", point, "", testPassword(t))
		mse(tr)
		if point == "general_authenticate" {
			if got := ga(tr); !bytes.Equal(got, []byte{0x6C, 0x00}) {
				t.Fatalf("%s: General Authenticate answered %X, want 6C00", point, got)
			}
		}
		if !tr.PaceFailureDelivered() || tr.PaceAfterFault() != 0 {
			t.Fatalf("%s: want delivered with no command after it", point)
		}
		// A resend of the failed command, and PACE started again: both answered 6985 and counted.
		for _, cmd := range []func(*PaceBacTransceiver) []byte{mse, ga} {
			if got := cmd(tr); !bytes.Equal(got, []byte{0x69, 0x85}) {
				t.Fatalf("%s: command after the fault answered %X, want 6985", point, got)
			}
		}
		if tr.PaceFailureDelivered() || tr.PaceAfterFault() != 2 {
			t.Fatalf("%s: delivered %v after %d, want not delivered and 2", point,
				tr.PaceFailureDelivered(), tr.PaceAfterFault())
		}
	}
}

func TestUnconfiguredPaceIsRefusedNotInjected(t *testing.T) {
	tr := NewPaceBacTransceiverWithChannel("", "", "", testPassword(t))
	if got := mse(tr); !bytes.Equal(got, []byte{0x6A, 0x80}) {
		t.Fatalf("MSE:Set AT answered %X, want 6A80", got)
	}
	if got := ga(tr); !bytes.Equal(got, []byte{0x69, 0x85}) {
		t.Fatalf("General Authenticate without PACE answered %X, want 6985", got)
	}
	if tr.PaceFailureDelivered() || tr.PaceAfterFault() != 0 {
		t.Fatal("an unconfigured chip reports a PACE fault")
	}
}

func TestMseForOtherProtocolsIsNotPace(t *testing.T) {
	tr := NewPaceBacTransceiverWithChannel("6A80", "mse_set_at", "", testPassword(t))
	for _, p1p2 := range [][2]int{{0x41, 0xA4}, {0x81, 0xB6}, {0xC1, 0xA6}} {
		got := tr.Transceive(0x00, int(iso7816.INS_MANAGE_SE), p1p2[0], p1p2[1], nil, 0, nil)
		if !bytes.Equal(got, []byte{0x6A, 0x86}) {
			t.Errorf("MSE %02X%02X answered %X, want 6A86", p1p2[0], p1p2[1], got)
		}
	}
	if tr.PaceFailureDelivered() {
		t.Fatal("a non-PACE MSE delivered the PACE fault")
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

const testCardAccess = "31143012060A04007F0007020204020402010202010D"

func plainSelect(c *DocumentChip, fid uint16) []byte {
	return c.Transceive(0x00, int(iso7816.INS_SELECT), 0x02, 0x0C, []byte{byte(fid >> 8), byte(fid)}, 0, nil)
}

func TestAccessControlBeforeBac(t *testing.T) {
	for _, serve := range []bool{false, true} {
		chip := NewDocumentChip(ChipConfig{CardAccessHex: testCardAccess, ServeBeforeAccessControl: serve}, testPassword(t))
		want := []byte{0x69, 0x82}
		if serve {
			want = []byte{0x90, 0x00}
		}
		for _, fid := range []uint16{fileIDEFCOM, fileIDEFSOD, fileIDDG1, fileIDDG2} {
			if got := plainSelect(chip, fid); !bytes.Equal(got, want) {
				t.Errorf("serve=%v: plain SELECT %04X answered %X, want %X", serve, fid, got, want)
			}
		}
		// Short EF identifier: READ BINARY of EF.COM (SFI 1E).
		got := chip.Transceive(0x00, int(iso7816.INS_READ_BINARY), 0x9E, 0x00, nil, 4, nil)
		if serve != (len(got) > 2) || (!serve && !bytes.Equal(got, want)) {
			t.Errorf("serve=%v: READ BINARY SFI 1E answered %X", serve, got)
		}
		// EF.CardAccess needs no access control.
		if got := plainSelect(chip, fileIDCardAccess); !bytes.Equal(got, []byte{0x90, 0x00}) {
			t.Errorf("serve=%v: SELECT EF.CardAccess answered %X, want 9000", serve, got)
		}
	}
}

func TestFaultStateSurvivesANewSession(t *testing.T) {
	cfg := ChipConfig{CardAccessHex: testCardAccess, PaceSW: "6C00", PaceFailOn: "mse_set_at"}
	first := NewDocumentChip(cfg, testPassword(t))
	first.Transceive(0x00, int(iso7816.INS_MANAGE_SE), 0xC1, 0xA4, nil, 0, nil)
	if !first.FaultDelivered("PACE") {
		t.Fatal("first session: PACE fault not delivered")
	}
	second := NewDocumentChip(cfg, testPassword(t))
	second.InheritFaults(first)
	got := second.Transceive(0x00, int(iso7816.INS_MANAGE_SE), 0xC1, 0xA4, nil, 0, nil)
	if !bytes.Equal(got, []byte{0x69, 0x85}) {
		t.Fatalf("after a reset, MSE:Set AT answered %X, want 6985 (the fault is delivered once per run)", got)
	}
	if second.FaultDelivered("PACE") || second.AfterFault("PACE") != 1 {
		t.Fatalf("after a reset: delivered %v after %d, want false and 1",
			second.FaultDelivered("PACE"), second.AfterFault("PACE"))
	}
}

func TestCaAndAaFailOnce(t *testing.T) {
	c := &DocumentChip{caSW: []byte{0x6A, 0x80}}
	if got := c.failOnce(c.caSW, 1, &c.caAfter); !bytes.Equal(got, []byte{0x6A, 0x80}) {
		t.Fatalf("first attempt answered %X, want 6A80", got)
	}
	if got := c.failOnce(c.caSW, 2, &c.caAfter); !bytes.Equal(got, []byte{0x69, 0x85}) || c.caAfter != 1 {
		t.Fatalf("second attempt answered %X (after %d), want 6985 and 1", got, c.caAfter)
	}
	c.caAttempts = 2
	if c.FaultDelivered("CA") || c.AfterFault("CA") != 1 {
		t.Fatal("a retried CA failure is reported as delivered")
	}
	// Not configured: no fault, the old 6D00 answer every time.
	if got := c.failOnce(nil, 3, &c.aaAfter); !bytes.Equal(got, []byte{0x6D, 0x00}) || c.aaAfter != 0 {
		t.Fatalf("unconfigured answered %X (after %d), want 6D00 and 0", got, c.aaAfter)
	}
}

func TestCaGeneralAuthenticateAfterFault(t *testing.T) {
	newChip := func(caSW string) *DocumentChip {
		sm, err := NewChipSM3DES(bytes.Repeat([]byte{0x11}, 16), bytes.Repeat([]byte{0x22}, 16))
		if err != nil {
			t.Fatal(err)
		}
		c := NewDocumentChip(ChipConfig{CardAccessHex: testCardAccess, CaSW: caSW}, testPassword(t))
		c.sm = sm // secure messaging as after BAC
		return c
	}
	mse := &PlainCommand{INS: iso7816.INS_MANAGE_SE, P1: 0x41, P2: 0xA4}
	ga := &PlainCommand{INS: iso7816.INS_GENERAL_AUTHENTICATE, Data: []byte{0x7C, 0x00}}

	// The reader goes on after the injected MSE failure: its General Authenticate is counted.
	c := newChip("6A80")
	c.dispatchSM(mse)
	if !c.FaultDelivered("CA") {
		t.Fatal("the MSE failure is not reported as delivered")
	}
	c.dispatchSM(ga)
	if c.FaultDelivered("CA") || c.AfterFault("CA") != 1 {
		t.Fatalf("General Authenticate after the fault: delivered %v after %d, want false and 1",
			c.FaultDelivered("CA"), c.AfterFault("CA"))
	}

	// No CA fault configured: a General Authenticate is not counted.
	u := newChip("")
	u.dispatchSM(ga)
	if u.AfterFault("CA") != 0 {
		t.Fatalf("unconfigured chip counted %d commands after a fault", u.AfterFault("CA"))
	}

	// Configured but MSE not yet sent: not counted.
	b := newChip("6A80")
	b.dispatchSM(ga)
	if b.AfterFault("CA") != 0 {
		t.Fatalf("General Authenticate before the MSE counted %d", b.AfterFault("CA"))
	}
}

// A later command of the faulted mechanism whose secure messaging does not verify is answered 6988
// and counted, as it is when it verifies (a reader whose send counter fell behind, as JMRTD's after a
// 6700 or 6Fxx answer).
func TestAfterFaultCountedWhenSecureMessagingFails(t *testing.T) {
	newChip := func(cfg ChipConfig) *DocumentChip {
		sm, err := NewChipSM3DES(bytes.Repeat([]byte{0x11}, 16), bytes.Repeat([]byte{0x22}, 16))
		if err != nil {
			t.Fatal(err)
		}
		cfg.CardAccessHex = testCardAccess
		c := NewDocumentChip(cfg, testPassword(t))
		c.sm = sm // secure messaging as after BAC
		return c
	}
	badMAC := []byte{0x8E, 0x08, 0, 0, 0, 0, 0, 0, 0, 0}
	rejected := func(c *DocumentChip, ins, p1, p2 byte) {
		t.Helper()
		if got := c.Transceive(0x0C, int(ins), int(p1), int(p2), badMAC, 0, nil); !bytes.Equal(got, []byte{0x69, 0x88}) {
			t.Fatalf("INS %02X with a wrong MAC answered %X, want 6988", ins, got)
		}
	}
	mse := &PlainCommand{INS: iso7816.INS_MANAGE_SE, P1: 0x41, P2: 0xA4}
	ia := &PlainCommand{INS: iso7816.INS_INTERNAL_AUTHENTICATE, Data: bytes.Repeat([]byte{0x33}, 8)}

	// CA: General Authenticate, then MSE:Set AT and KAT again, each rejected at secure messaging.
	c := newChip(ChipConfig{CaSW: "6700"})
	c.dispatchSM(mse)
	if !c.FaultDelivered("CA") {
		t.Fatal("the MSE failure is not reported as delivered")
	}
	rejected(c, iso7816.INS_GENERAL_AUTHENTICATE, 0x00, 0x00)
	if c.FaultDelivered("CA") || c.AfterFault("CA") != 1 {
		t.Fatalf("rejected General Authenticate: delivered %v after %d, want false and 1",
			c.FaultDelivered("CA"), c.AfterFault("CA"))
	}
	rejected(c, iso7816.INS_MANAGE_SE, 0x41, 0xA4)
	rejected(c, iso7816.INS_MANAGE_SE, 0x41, 0xA6)
	if c.AfterFault("CA") != 3 || c.CaAttempts() != 3 {
		t.Fatalf("rejected MSE:Set AT and KAT: after %d attempts %d, want 3 and 3", c.AfterFault("CA"), c.CaAttempts())
	}

	// AA: INTERNAL AUTHENTICATE again, rejected at secure messaging.
	a := newChip(ChipConfig{AaSW: "6F00"})
	a.dispatchSM(ia)
	if !a.FaultDelivered("AA") {
		t.Fatal("the INTERNAL AUTHENTICATE failure is not reported as delivered")
	}
	rejected(a, iso7816.INS_INTERNAL_AUTHENTICATE, 0x00, 0x00)
	if a.FaultDelivered("AA") || a.AfterFault("AA") != 1 {
		t.Fatalf("rejected INTERNAL AUTHENTICATE: delivered %v after %d, want false and 1",
			a.FaultDelivered("AA"), a.AfterFault("AA"))
	}

	// Not counted: before the fault, without a configured fault, another mechanism's or another command.
	for _, x := range []struct {
		name string
		cfg  ChipConfig
		ins  byte
		p1   byte
		p2   byte
	}{
		{"CA configured, General Authenticate before the MSE", ChipConfig{CaSW: "6700"}, iso7816.INS_GENERAL_AUTHENTICATE, 0, 0},
		{"AA configured, INTERNAL AUTHENTICATE before the fault", ChipConfig{AaSW: "6F00"}, iso7816.INS_INTERNAL_AUTHENTICATE, 0, 0},
		{"no fault, General Authenticate", ChipConfig{}, iso7816.INS_GENERAL_AUTHENTICATE, 0, 0},
		{"no fault, INTERNAL AUTHENTICATE", ChipConfig{}, iso7816.INS_INTERNAL_AUTHENTICATE, 0, 0},
		{"AA configured, General Authenticate", ChipConfig{AaSW: "6F00"}, iso7816.INS_GENERAL_AUTHENTICATE, 0, 0},
	} {
		u := newChip(x.cfg)
		rejected(u, x.ins, x.p1, x.p2)
		if u.AfterFault("CA") != 0 || u.AfterFault("AA") != 0 || u.CaAttempts() != 0 {
			t.Fatalf("%s: counted CA %d AA %d attempts %d", x.name, u.AfterFault("CA"), u.AfterFault("AA"), u.CaAttempts())
		}
	}
	// After the CA fault, a rejected READ BINARY is not a CA command.
	r := newChip(ChipConfig{CaSW: "6700"})
	r.dispatchSM(mse)
	rejected(r, iso7816.INS_READ_BINARY, 0x00, 0x00)
	if r.AfterFault("CA") != 0 || !r.FaultDelivered("CA") {
		t.Fatalf("rejected READ BINARY after the CA fault: after %d delivered %v, want 0 and true",
			r.AfterFault("CA"), r.FaultDelivered("CA"))
	}
}

func TestInProcessLinkChannelFaults(t *testing.T) {
	getChallenge := func(l *InProcessLink) []byte {
		return l.Transceive(0x00, int(iso7816.INS_GET_CHALLENGE), 0x00, 0x00, nil, 8, nil)
	}
	for _, c := range []struct {
		channel   string
		laterLive bool // a later command is still answered
	}{{"no_response", true}, {"timeout", true}, {"transport_abort", false}} {
		cfg := ChipConfig{CardAccessHex: testCardAccess, PaceFailOn: "mse_set_at", PaceChannel: c.channel}
		l := NewInProcessLink(NewDocumentChip(cfg, testPassword(t)))
		got := l.Transceive(0x00, int(iso7816.INS_MANAGE_SE), 0xC1, 0xA4, nil, 0, nil)
		if len(got) != 0 {
			t.Errorf("%s: MSE:Set AT answered %X, want no status word", c.channel, got)
		}
		if !l.FaultDelivered("PACE") {
			t.Errorf("%s: PACE fault not delivered", c.channel)
		}
		if later := getChallenge(l); (len(later) >= 2) != c.laterLive {
			t.Errorf("%s: later GET CHALLENGE answered %X, want answered=%v", c.channel, later, c.laterLive)
		}
	}
}
