// Command gmrtd-pace runs PACE once with gmrtd's own PACE implementation and stops, for repeated
// PACE runs against a chip that performs key agreement (the independent chip or a genuine document). It reads EF.CardAccess, calls pace.NewPace(...).DoPACE() of the gmrtd build it is
// compiled against, and on success selects the eMRTD application and reads EF.COM under secure
// messaging. No data group is read. The run record keeps the PACE result, the failing step and its
// status word, and for every GENERAL AUTHENTICATE the command and response data lengths; no APDU
// bytes. Build tags and module files as gmrtd-read (gmrtd_b861835 with gomod/gmrtd-b861835.mod;
// gmrtd_sweep_authentic with a generated module file and -X .../gmrtdcompat.Commit for v1.4.0 on).
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/gmrtd/gmrtd/document"
	"github.com/gmrtd/gmrtd/iso7816"
	"github.com/gmrtd/gmrtd/pace"
	"github.com/gmrtd/gmrtd/password"
	"github.com/kazuru-chidumbwe/hushprobe/internal/gmrtdcompat"
	"github.com/kazuru-chidumbwe/hushprobe/internal/output"
	"github.com/kazuru-chidumbwe/hushprobe/internal/profile"
	"github.com/kazuru-chidumbwe/hushprobe/internal/provenance"
	"github.com/kazuru-chidumbwe/hushprobe/internal/runid"
	"github.com/kazuru-chidumbwe/hushprobe/simulator"
)

const (
	fileCardAccess = 0x011C
	fileCOM        = 0x011E
	aidEMRTD       = "A0000002471001"
)

// GAStep is one GENERAL AUTHENTICATE exchange, lengths only.
type GAStep struct {
	Step    int    `json:"step"`
	CmdData int    `json:"cmd_data_len"`
	Point   int    `json:"point_len,omitempty"` // length of the 81/83 public key object, when present
	RspData int    `json:"rsp_data_len"`
	SW      string `json:"sw"`
}

type runArtifact struct {
	output.Meta
	PaceOK     bool     `json:"pace_ok"`
	FailedStep string   `json:"failed_step,omitempty"` // card_access, mse, ga1..ga4, efcom, transport
	FailedSW   string   `json:"failed_sw,omitempty"`
	PaceErr    string   `json:"pace_err,omitempty"`
	ComErr     string   `json:"efcom_err,omitempty"`
	Protocol   string   `json:"protocol,omitempty"`
	GA         []GAStep `json:"ga"`
	APDUs      int      `json:"apdus"`
	ElapsedMs  int64    `json:"elapsed_ms"`
}

func main() {
	profilePath := flag.String("profile", "", "chip profile JSON (independent chip or real-chip relay)")
	logDir := flag.String("log-dir", "logs", "output directory for run artifacts")
	variant := flag.String("variant", "pace-only", "run variant label")
	suiteID := flag.String("suite-id", "", "suite id (metadata)")
	suiteSeed := flag.Int("suite-seed", 1, "suite seed (metadata)")
	suiteN := flag.Int("suite-n", 1, "runs per suite entry (metadata)")
	runIndex := flag.Int("run-index", 1, "1-based run index")
	flag.Parse()
	if *profilePath == "" {
		fatal("flags", errors.New("-profile is required"))
	}
	p, err := profile.Load(*profilePath)
	if err != nil {
		fatal("profile", err)
	}
	if p.Peer != "vsmartcard" {
		fatal("profile", fmt.Errorf("gmrtd-pace needs a vsmartcard peer (independent chip or relay), got %q", p.Peer))
	}
	pass, err := password.NewPasswordMrzi(p.MRZ.DocumentNumber, p.MRZ.DateOfBirth, p.MRZ.DateOfExpiry)
	if err != nil {
		fatal("password", err)
	}
	root, err := os.Getwd()
	if err != nil {
		fatal("cwd", err)
	}
	peer, err := simulator.StartVsmartcard(root, simulator.VsmartcardConfig{ProfilePath: *profilePath})
	if err != nil {
		fatal("chip", err)
	}

	start := time.Now()
	art := runArtifact{}
	nfc := iso7816.NewNfcSession(peer)
	_ = nfc.SelectMF() // not essential (gmrtd ignores its error too)
	var doc document.Document
	caData, err := nfc.ReadFile(fileCardAccess)
	if err == nil {
		doc.Mf.CardAccess, err = document.NewCardAccess(caData)
	}
	if err != nil {
		art.FailedStep, art.PaceErr = "card_access", err.Error()
	} else {
		_, _, perr := pace.NewPace(nfc, &doc, pass).DoPACE()
		if perr != nil {
			art.PaceErr = perr.Error()
		} else {
			art.PaceOK = true
			if _, err := nfc.SelectAid(hexBytes(aidEMRTD)); err == nil {
				_, err = nfc.ReadFile(fileCOM)
				if err != nil {
					art.ComErr = err.Error()
				}
			} else {
				art.ComErr = err.Error()
			}
		}
	}
	art.ElapsedMs = time.Since(start).Milliseconds()
	peer.Close()
	reduce(nfc.ApduLog(), &art)

	prov, err := provenance.Collect(provenance.Options{
		ProfilePath: *profilePath, SuiteID: *suiteID, SuiteSeed: *suiteSeed, SuiteN: *suiteN, RunIndex: *runIndex,
		Driver: "go/gmrtd-pace", Variant: *variant, GmrtdCommit: gmrtdcompat.Commit,
	})
	if err != nil {
		fatal("provenance", err)
	}
	runID := runid.New(fmt.Sprintf("%s-gmrtd-pace-%s-%s", p.ID, gmrtdcompat.Commit[:7], *variant))
	art.Meta = output.Meta{RunID: runID, TestCase: p.ID, Library: "gmrtd", Mechanism: "PACE", Condition: p.Condition,
		Tier: p.Tier, Variant: *variant, Provenance: prov}
	if err := output.WriteJSON(*logDir, runID, art); err != nil {
		fatal("write", err)
	}
	fmt.Printf("%s gmrtd %s pace_ok=%v failed=%s %s\n", p.ID, gmrtdcompat.Commit[:7], art.PaceOK, art.FailedStep, art.FailedSW)
}

// reduce keeps lengths and status words only, and names the step where PACE failed.
func reduce(log *iso7816.ApduLog, art *runArtifact) {
	if log == nil {
		if art.FailedStep == "" && !art.PaceOK {
			art.FailedStep = "transport"
		}
		return
	}
	entries := log.AllEntries()
	art.APDUs = len(entries)
	ga := 0
	for _, e := range entries {
		tx, rx := e.Tx, e.Rx
		sw := ""
		if len(rx) >= 2 {
			sw = fmt.Sprintf("%02X%02X", rx[len(rx)-2], rx[len(rx)-1])
		}
		ok := sw == "9000"
		if len(tx) >= 4 && tx[1] == 0x22 && !ok && !art.PaceOK && art.FailedStep == "" {
			art.FailedStep, art.FailedSW = "mse", sw
		}
		if len(tx) >= 4 && tx[1] == 0x86 {
			ga++
			data := cmdData(tx)
			step := GAStep{Step: ga, CmdData: len(data), RspData: max(0, len(rx)-2), SW: sw}
			step.Point = pointLen(data)
			art.GA = append(art.GA, step)
			if !ok && !art.PaceOK && art.FailedStep == "" {
				art.FailedStep, art.FailedSW = fmt.Sprintf("ga%d", ga), sw
			}
		}
	}
	if !art.PaceOK && art.FailedStep == "" {
		// PACE failed without a refused command: a check on the reader side (for example the chip's
		// token did not verify), or the link ended.
		if strings.Contains(art.PaceErr, "transceive") || strings.Contains(art.PaceErr, "power") {
			art.FailedStep = "transport"
		} else {
			art.FailedStep = fmt.Sprintf("reader_after_ga%d", ga)
		}
	}
}

// cmdData returns the data field of a short or extended command APDU (no secure messaging during PACE).
func cmdData(tx []byte) []byte {
	if len(tx) <= 5 {
		return nil
	}
	if tx[4] != 0 {
		n := int(tx[4])
		if 5+n <= len(tx) {
			return tx[5 : 5+n]
		}
		return nil
	}
	if len(tx) >= 7 {
		n := int(tx[5])<<8 | int(tx[6])
		if 7+n <= len(tx) {
			return tx[7 : 7+n]
		}
	}
	return nil
}

// pointLen returns the length of a public key object 81 or 83 inside 7C, or 0.
func pointLen(data []byte) int {
	if len(data) < 4 || data[0] != 0x7C {
		return 0
	}
	i := 2
	if data[1] == 0x81 {
		i = 3
	}
	if i+2 > len(data) {
		return 0
	}
	if data[i] == 0x81 || data[i] == 0x83 {
		return int(data[i+1])
	}
	return 0
}

func hexBytes(s string) []byte {
	b := make([]byte, len(s)/2)
	for i := range b {
		fmt.Sscanf(s[2*i:2*i+2], "%02X", &b[i])
	}
	return b
}

func fatal(step string, err error) {
	fmt.Fprintf(os.Stderr, "%s: %v\n", step, err)
	os.Exit(2)
}
