package profile

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type MRZ struct {
	DocumentNumber string `json:"document_number"`
	DateOfBirth    string `json:"date_of_birth"`
	DateOfExpiry   string `json:"date_of_expiry"`
}

type Injection struct {
	PaceFailOn string `json:"pace_fail_on"`
	PaceSW     string `json:"pace_sw"`
	// PaceChannel selects how PACE fails at the APDU boundary:
	//   "" / "sw" (default): answer with the configured pace_sw.
	//   "no_response": answer with an empty frame (a response without a status word).
	//   "timeout": do not answer the command; the reader's own wait runs out.
	//   "transport_abort": close the connection to the reader.
	// Channel faults model the transport, not radio-level behaviour.
	PaceChannel string `json:"pace_channel,omitempty"`
	Notes       string `json:"notes"`
}

type CAInjection struct {
	CaFailOn string `json:"ca_fail_on"`
	CaSW     string `json:"ca_sw"`
	Notes    string `json:"notes"`
}

type AAInjection struct {
	AaFailOn string `json:"aa_fail_on"`
	AaSW     string `json:"aa_sw"`
	// AaBadSignature (trusted chip only): answer INTERNAL AUTHENTICATE with 9000 and a signature
	// that does not verify (the real signature with one byte changed).
	AaBadSignature bool   `json:"aa_bad_signature,omitempty"`
	Notes          string `json:"notes"`
}

// Vsmartcard configures the independent vsmartcard chip (tools/vsmartcard/emrtd_card.py).
type Vsmartcard struct {
	Dg15 bool   `json:"dg15,omitempty"`
	AaSW string `json:"aa_sw,omitempty"`
	// CardAccess is "pace-only" (default) or "npa" (the nPA card's TA, CA and PACE infos).
	CardAccess string `json:"card_access,omitempty"`
	// PaceSW and PaceStep fail one PACE step: "mse" (first MSE:Set AT) or "ga1" to "ga4".
	PaceSW   string `json:"pace_sw,omitempty"`
	PaceStep string `json:"pace_step,omitempty"`
}

type Profile struct {
	// Peer selects the chip: "" for the harness simulator, "vsmartcard" for the independent card.
	Peer          string      `json:"peer,omitempty"`
	Vsmartcard    Vsmartcard  `json:"vsmartcard,omitempty"`
	ID            string      `json:"id"`
	Name          string      `json:"name"`
	Mechanism     string      `json:"mechanism"`
	Condition     string      `json:"condition"`
	Tier          string      `json:"tier"`
	MRZ           MRZ         `json:"mrz"`
	CardAccessHex string      `json:"card_access_hex"`
	Dg14HexPath   string      `json:"dg14_hex_path,omitempty"`
	Dg15HexPath   string      `json:"dg15_hex_path,omitempty"`
	Injection     Injection   `json:"injection,omitempty"`
	CAInjection   CAInjection `json:"ca_injection,omitempty"`
	AAInjection   AAInjection `json:"aa_injection,omitempty"`
	// Dual serves both DG14 and DG15 on the trusted chip (one mechanism fails, the other may
	// succeed). Only meaningful with the trusted chain; the harness chip serves one group.
	Dual bool `json:"dual,omitempty"`
	// AccessControl is "" or "enforce" (default: LDS files are refused to plain reads before BAC
	// or PACE, with 6982) or "serve" (they are served, as by a chip that does not enforce access
	// control). It applies to the harness chip; the independent chip reads vsmartcard.access_control.
	AccessControl string `json:"access_control,omitempty"`
	// TrustedChain asks tools/chip_broker.py to start chip-serve with -trusted-chain.
	TrustedChain bool `json:"trusted_chain,omitempty"`
	// PeerSupport documents asymmetric mechanisms (e.g. TA: gmrtd unsupported).
	PeerSupport map[string]string `json:"peer_support,omitempty"`
}

func Load(path string) (*Profile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read profile: %w", err)
	}
	var p Profile
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("parse profile: %w", err)
	}
	if p.ID == "" || p.MRZ.DocumentNumber == "" {
		return nil, fmt.Errorf("profile missing required fields (id, mrz)")
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err == nil {
		if _, ok := keys["ta_injection"]; ok {
			return nil, fmt.Errorf("profile %s: ta_injection is not implemented by the harness chip", p.ID)
		}
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("profile %s: %w", p.ID, err)
	}
	return &p, nil
}

// validate refuses injection values the chips do not implement, so a mistyped value never
// changes the fault silently.
func (p *Profile) validate() error {
	oneOf := func(field, v string, allowed ...string) error {
		for _, a := range allowed {
			if v == a {
				return nil
			}
		}
		return fmt.Errorf("unknown %s %q (allowed: %s)", field, v, strings.Join(allowed, ", "))
	}
	if err := oneOf("pace_fail_on", p.Injection.PaceFailOn, "", "mse_set_at", "general_authenticate"); err != nil {
		return err
	}
	if err := oneOf("pace_channel", p.Injection.PaceChannel, "", "sw", "no_response", "timeout", "transport_abort"); err != nil {
		return err
	}
	if err := oneOf("access_control", p.AccessControl, "", "enforce", "serve"); err != nil {
		return err
	}
	if err := oneOf("ca_fail_on", p.CAInjection.CaFailOn, "", "mse_set_at"); err != nil {
		return err
	}
	if err := oneOf("aa_fail_on", p.AAInjection.AaFailOn, "", "internal_authenticate"); err != nil {
		return err
	}
	for field, sw := range map[string]string{"pace_sw": p.Injection.PaceSW, "ca_sw": p.CAInjection.CaSW,
		"aa_sw": p.AAInjection.AaSW} {
		if b, err := hex.DecodeString(sw); sw != "" && (err != nil || len(b) != 2) {
			return fmt.Errorf("%s %q is not a two-byte status word", field, sw)
		}
	}
	return nil
}

func LoadHexFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		return r
	}, string(raw))
	return hex.DecodeString(s)
}

// VsmartcardPaceFaultPoint names the PACE step a vsmartcard profile fails ("" for none):
// "mse" is "PACE/mse_set_at", "gaN" is "PACE/general_authenticate_stepN".
func VsmartcardPaceFaultPoint(step string) string {
	switch {
	case step == "":
		return ""
	case step == "mse":
		return "PACE/mse_set_at"
	case len(step) == 3 && step[:2] == "ga":
		return "PACE/general_authenticate_step" + step[2:]
	}
	return "PACE/" + step
}
