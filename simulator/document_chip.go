package simulator

import (
	"crypto/ecdh"
	"crypto/rsa"
	_ "embed"
	"encoding/binary"
	"strings"

	"github.com/gmrtd/gmrtd/iso7816"
	"github.com/gmrtd/gmrtd/password"
	"github.com/gmrtd/gmrtd/utils"
)

//go:embed fixtures/dg1.hex
var dg1Hex string

//go:embed fixtures/dg2.hex
var dg2Hex string

//go:embed fixtures/sod-dg1-dg2.hex
var sodDg1Dg2Hex string

//go:embed fixtures/sod-dg1-dg2-dg14.hex
var sodDg1Dg2Dg14Hex string

//go:embed fixtures/sod-dg1-dg2-dg15.hex
var sodDg1Dg2Dg15Hex string

// ICAO Doc 9303 Part 10 Table 31 EF.DIR sample.
var baseEfDir = utils.HexToBytes("61094F07A000000247100161094F07A000000247200161094F07A000000247200261094F07A0000002472003")

// efCom builds EF.COM (LDS 1.7, Unicode 4.0.0) listing the given data-group tags.
func efCom(tags ...byte) []byte {
	body := append(utils.HexToBytes("5F0104303130375F3606303430303030"), 0x5C, byte(len(tags)))
	body = append(body, tags...)
	return append([]byte{0x60, byte(len(body))}, body...)
}

// File IDs read by gmrtd reader.ReadDocument.
const (
	fileIDCardAccess = uint16(0x011C)
	fileIDEFSOD      = uint16(0x011D)
	fileIDEFCOM      = uint16(0x011E)
	fileIDEFDIR      = uint16(0x2F00)
	fileIDDG1        = uint16(0x0101)
	fileIDDG2        = uint16(0x0102)
	fileIDDG14       = uint16(0x010E)
	fileIDDG15       = uint16(0x010F)
)

// ChipConfig describes one synthetic chip for a full ReadDocument call.
type ChipConfig struct {
	// CardAccessHex is the EF.CardAccess body. Empty means the file is absent (BAC-only chip).
	CardAccessHex string
	// PaceSW, PaceFailOn and PaceChannel inject a PACE failure (see PaceBacTransceiver).
	PaceSW      string
	PaceFailOn  string
	PaceChannel string
	// Dg14Hex / Dg15Hex are served when set; EF.SOD then lists exactly that data group.
	Dg14Hex string
	Dg15Hex string
	// CaSW fails Chip Authentication (MSE:Set AT/KAT under SM) with this status word.
	CaSW string
	// AaSW fails Active Authentication (INTERNAL AUTHENTICATE under SM) with this status word.
	AaSW string
	// AaBadSignature makes the trusted chip's AA signature fail verification while the status is 9000.
	AaBadSignature bool
	// Trusted serves the trusted-chain document (trusted_chip.go): DG1, DG2 and EF.SOD verifiable
	// against TrustedCSCA, DG14/DG15 whose private keys the chip holds, and CA and AA that succeed
	// unless CaSW or AaSW injects a failure. Dg14Hex/Dg15Hex then only select which group is served.
	Trusted bool
	// Dual serves both DG14 and DG15 (trusted chip only).
	Dual bool
	// ServeBeforeAccessControl serves LDS files (EF.COM, EF.SOD, the data groups) to plain reads
	// before BAC, as a chip that does not enforce access control would. By default the chip refuses
	// them with 6982, as Doc 9303 requires; EF.CardAccess and EF.DIR stay readable.
	ServeBeforeAccessControl bool
}

// DocumentChip answers every APDU gmrtd's ReadDocument sends: SELECT/READ of EF.CardAccess,
// PACE (failing as configured), BAC with real secure messaging, then SM reads of EF.DIR,
// EF.SOD, EF.COM and the configured data groups, and CA or AA failing as configured.
// Files that are not configured return 6A82 so gmrtd skips them.
type DocumentChip struct {
	bac          *PaceBacTransceiver
	sm           *ChipSM
	selectedFile uint16
	haveFile     bool
	files        map[uint16][]byte
	caSW         []byte
	aaSW         []byte
	caAttempts   int
	aaAttempts   int
	caAfter      int // Chip Authentication commands after the injected failure
	aaAfter      int // INTERNAL AUTHENTICATE commands after the injected failure
	trusted      bool
	aaBadSig     bool
	aaKey        *rsa.PrivateKey
	caKey        *ecdh.PrivateKey
	caArmed      bool
	serveAll     bool // ServeBeforeAccessControl
}

// NewDocumentChip builds a chip from cfg. At most one of Dg14Hex and Dg15Hex may be set,
// so the run exercises a single authentication mechanism.
func NewDocumentChip(cfg ChipConfig, pass *password.Password) *DocumentChip {
	paceSW := cfg.PaceSW
	// EF.COM and EF.SOD list exactly the data groups served: DG1 and DG2 (mandatory in
	// Doc 9303), plus DG14 or DG15.
	sod := sodDg1Dg2Hex
	comTags := []byte{0x61, 0x75}
	files := map[uint16][]byte{
		fileIDEFDIR: bytesClone(baseEfDir),
		fileIDDG1:   utils.HexToBytes(strings.TrimSpace(dg1Hex)),
		fileIDDG2:   utils.HexToBytes(strings.TrimSpace(dg2Hex)),
	}
	if cfg.CardAccessHex != "" {
		files[fileIDCardAccess] = utils.HexToBytes(cfg.CardAccessHex)
	}
	switch {
	case cfg.Dg14Hex != "":
		files[fileIDDG14] = utils.HexToBytes(cfg.Dg14Hex)
		sod = sodDg1Dg2Dg14Hex
		comTags = append(comTags, 0x6E)
	case cfg.Dg15Hex != "":
		files[fileIDDG15] = utils.HexToBytes(cfg.Dg15Hex)
		sod = sodDg1Dg2Dg15Hex
		comTags = append(comTags, 0x6F)
	}
	files[fileIDEFCOM] = efCom(comTags...)
	files[fileIDEFSOD] = utils.HexToBytes(strings.TrimSpace(sod))
	chip := &DocumentChip{
		bac:      NewPaceBacTransceiverWithChannel(paceSW, cfg.PaceFailOn, cfg.PaceChannel, pass),
		files:    files,
		serveAll: cfg.ServeBeforeAccessControl,
	}
	if cfg.Trusted {
		withDg14, withDg15 := cfg.Dual || cfg.Dg14Hex != "", cfg.Dual || cfg.Dg15Hex != ""
		tf, _ := trustedFiles(withDg14, withDg15)
		if cfg.CardAccessHex != "" {
			tf[fileIDCardAccess] = files[fileIDCardAccess]
		}
		chip.files, chip.trusted = tf, true
		if withDg15 {
			chip.aaKey, _ = trustedAaKey()
		}
		if withDg14 {
			chip.caKey, _ = trustedCaKey()
		}
	}
	if cfg.CaSW != "" {
		chip.caSW = utils.HexToBytes(cfg.CaSW)
	}
	if cfg.AaSW != "" {
		chip.aaSW = utils.HexToBytes(cfg.AaSW)
	}
	chip.aaBadSig = cfg.AaBadSignature
	return chip
}

func bytesClone(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

var _ iso7816.Transceiver = (*DocumentChip)(nil)

func (t *DocumentChip) Transceive(cla, ins, p1, p2 int, data []byte, le int, encodedData []byte) []byte {
	claB, insB, p1B, p2B := byte(cla), byte(ins), byte(p1), byte(p2)

	// After BAC, unprotected READ BINARY must fail (SM required).
	if t.sm != nil && insB == iso7816.INS_READ_BINARY && (claB&iso7816.CLA_MASK) != iso7816.CLA_MASK {
		return []byte{0x69, 0x87}
	}

	if t.sm != nil && (claB&iso7816.CLA_MASK) == iso7816.CLA_MASK {
		cmd, err := t.sm.UnwrapSmCommand(claB, insB, p1B, p2B, data)
		if err != nil {
			t.countRejectedAfterFault(insB, p1B, p2B)
			return []byte{0x69, 0x88}
		}
		return t.dispatchSM(cmd)
	}

	// BAC EXTERNAL AUTHENTICATE establishes chip-side secure messaging.
	if insB == iso7816.INS_EXTERNAL_AUTHENTICATE {
		rsp := t.bac.Transceive(cla, ins, p1, p2, data, le, encodedData)
		if len(rsp) >= 2 && rsp[len(rsp)-2] == 0x90 && rsp[len(rsp)-1] == 0x00 {
			if kIfd, rndIfd, rndIcc, kIcc, ok := t.bac.BacSessionMaterial(); ok {
				if sm, err := EstablishBacSm(kIfd, kIcc, rndIcc, rndIfd); err == nil {
					t.sm = sm
				}
			}
		}
		return rsp
	}

	if t.sm == nil && !t.serveAll && t.plainLDSAccess(insB, p1B, data) {
		return []byte{0x69, 0x82}
	}
	return t.dispatchPlain(claB, insB, p1B, p2B, data, le, encodedData)
}

// isLDSFile reports whether fid is an LDS file that needs access control: EF.COM, EF.SOD or a
// data group (EF.CardAccess and EF.DIR do not).
func isLDSFile(fid uint16) bool {
	return fid == fileIDEFCOM || fid == fileIDEFSOD || (fid >= 0x0101 && fid <= 0x0110)
}

// plainLDSAccess reports whether a command without secure messaging selects or reads an LDS file.
func (t *DocumentChip) plainLDSAccess(ins, p1 byte, data []byte) bool {
	switch ins {
	case iso7816.INS_SELECT:
		return p1 == 0x02 && len(data) == 2 && isLDSFile(binary.BigEndian.Uint16(data))
	case iso7816.INS_READ_BINARY:
		if p1&0x80 != 0 {
			return isLDSFile(uint16(0x0100) | uint16(p1&0x1F))
		}
		return t.haveFile && isLDSFile(t.selectedFile)
	}
	return false
}

func (t *DocumentChip) dispatchSM(cmd *PlainCommand) []byte {
	var rsp []byte
	switch {
	case cmd.INS == iso7816.INS_MANAGE_SE && cmd.P1 == 0x41 && (cmd.P2 == 0xA4 || cmd.P2 == 0xA6):
		t.caAttempts++
		if len(t.caSW) != 2 && t.trusted && t.caKey != nil && cmd.P2 == 0xA4 {
			t.caArmed = true
			rsp = []byte{0x90, 0x00}
		} else if len(t.caSW) != 2 && t.trusted && t.caKey != nil && cmd.P2 == 0xA6 {
			// MSE:Set KAT (Chip Authentication with 3DES, ICAO 9303-11 6.2): the terminal's
			// ephemeral key is in tag 91; answer under the old keys, then switch.
			return t.caSetKAT(cmd)
		} else {
			rsp = t.failOnce(t.caSW, t.caAttempts, &t.caAfter)
		}
	case cmd.INS == iso7816.INS_GENERAL_AUTHENTICATE && t.caArmed:
		return t.caGeneralAuthenticate(cmd)
	case cmd.INS == iso7816.INS_GENERAL_AUTHENTICATE && len(t.caSW) == 2 && t.caAttempts > 0:
		// A reader that goes on after the injected MSE failure sends Chip Authentication's General
		// Authenticate: a later command of the faulted mechanism, answered 6985 and counted, as for PACE.
		t.caAfter++
		rsp = []byte{0x69, 0x85}
	case cmd.INS == iso7816.INS_INTERNAL_AUTHENTICATE:
		t.aaAttempts++
		if len(t.aaSW) != 2 && t.trusted && t.aaKey != nil && len(cmd.Data) == 8 {
			sig := aaSign(t.aaKey, cmd.Data)
			if t.aaBadSig {
				sig[len(sig)/2] ^= 0xFF
			}
			rsp = append(sig, 0x90, 0x00)
		} else {
			rsp = t.failOnce(t.aaSW, t.aaAttempts, &t.aaAfter)
		}
	default:
		rsp = t.dispatchPlain(0x00, cmd.INS, cmd.P1, cmd.P2, cmd.Data, cmd.Le, nil)
	}
	if len(rsp) < 2 {
		rsp = []byte{0x6F, 0x00}
	}
	sw := uint16(rsp[len(rsp)-2])<<8 | uint16(rsp[len(rsp)-1])
	out, err := t.sm.WrapSmResponse(sw, rsp[:len(rsp)-2])
	if err != nil {
		return []byte{0x6F, 0x00}
	}
	return out
}

// countRejectedAfterFault counts a protected command of a faulted mechanism that fails the secure
// messaging check (answered 6988) as dispatchSM counts it when it verifies: a later command of the
// faulted mechanism is counted whether or not its secure messaging verifies, on both chips.
func (t *DocumentChip) countRejectedAfterFault(ins, p1, p2 byte) {
	switch {
	case ins == iso7816.INS_MANAGE_SE && p1 == 0x41 && (p2 == 0xA4 || p2 == 0xA6) && len(t.caSW) == 2 && t.caAttempts > 0:
		t.caAttempts++
		t.caAfter++
	case ins == iso7816.INS_GENERAL_AUTHENTICATE && len(t.caSW) == 2 && t.caAttempts > 0:
		t.caAfter++
	case ins == iso7816.INS_INTERNAL_AUTHENTICATE && len(t.aaSW) == 2 && t.aaAttempts > 0:
		t.aaAttempts++
		t.aaAfter++
	}
}

// caGeneralAuthenticate completes Chip Authentication on the trusted chip: it derives the new
// session keys from the terminal's ephemeral key, answers 7C00 under the old secure messaging,
// then switches to the new keys with SSC zero.
func (t *DocumentChip) caGeneralAuthenticate(cmd *PlainCommand) []byte {
	t.caArmed = false
	ksEnc, ksMac, err := caKeyAgreement(t.caKey, cmd.Data)
	if err != nil {
		out, _ := t.sm.WrapSmResponse(0x6A80, nil)
		return out
	}
	out, err := t.sm.WrapSmResponse(0x9000, []byte{0x7C, 0x00})
	if err != nil {
		return []byte{0x6F, 0x00}
	}
	if sm, err := NewChipSM3DES(ksEnc, ksMac); err == nil {
		t.sm = sm
	}
	return out
}

func (t *DocumentChip) caSetKAT(cmd *PlainCommand) []byte {
	pt, _, err := derTLV(cmd.Data, 0x91)
	var ksEnc, ksMac []byte
	if err == nil {
		ksEnc, ksMac, err = caKeysFromPoint(t.caKey, pt)
	}
	if err != nil {
		out, _ := t.sm.WrapSmResponse(0x6A80, nil)
		return out
	}
	out, err := t.sm.WrapSmResponse(0x9000, nil)
	if err != nil {
		return []byte{0x6F, 0x00}
	}
	if sm, err := NewChipSM3DES(ksEnc, ksMac); err == nil {
		t.sm = sm
	}
	return out
}

// failOr returns the configured failure status word, or 6D00 when the mechanism is not
// configured to fail (the chip has no real CA/AA key material to succeed with).
func (t *DocumentChip) failOr(sw []byte) []byte {
	if len(sw) == 2 {
		return bytesClone(sw)
	}
	return []byte{0x6D, 0x00}
}

// failOnce delivers the configured failure at the first attempt only. A later attempt is
// answered 6985 and counted in after, so the run is reported apart (see PaceBacTransceiver).
func (t *DocumentChip) failOnce(sw []byte, attempt int, after *int) []byte {
	if len(sw) == 2 && attempt > 1 {
		*after++
		return []byte{0x69, 0x85}
	}
	return t.failOr(sw)
}

func (t *DocumentChip) dispatchPlain(cla, ins, p1, p2 byte, data []byte, le int, encodedData []byte) []byte {
	switch ins {
	case iso7816.INS_SELECT:
		return t.selectFile(p1, data)
	case iso7816.INS_READ_BINARY:
		return t.readBinary(p1, p2, le)
	case iso7816.INS_MANAGE_SE, iso7816.INS_GENERAL_AUTHENTICATE,
		iso7816.INS_GET_CHALLENGE, iso7816.INS_EXTERNAL_AUTHENTICATE:
		return t.bac.Transceive(int(cla), int(ins), int(p1), int(p2), data, le, encodedData)
	default:
		return []byte{0x6D, 0x00}
	}
}

func (t *DocumentChip) selectFile(p1 byte, data []byte) []byte {
	if p1 == 0x00 && (len(data) == 0 || (len(data) == 2 && data[0] == 0x3f && data[1] == 0x00)) {
		t.haveFile = false
		return []byte{0x90, 0x00}
	}
	if p1 == 0x04 {
		t.haveFile = false
		return []byte{0x90, 0x00}
	}
	if p1 == 0x02 && len(data) == 2 {
		fid := binary.BigEndian.Uint16(data)
		if _, ok := t.files[fid]; ok {
			t.selectedFile = fid
			t.haveFile = true
			return []byte{0x90, 0x00}
		}
		t.haveFile = false
		return []byte{0x6A, 0x82}
	}
	return []byte{0x6A, 0x86}
}

func (t *DocumentChip) readBinary(p1, p2 byte, le int) []byte {
	offset := int(p1)<<8 | int(p2)
	// ISO 7816-4: P1 b8 set means P1 b5-b1 is a short EF identifier and P2 the offset; the EF
	// becomes the current file. Every file served here has FID 0x0100 | SFI (EF.CardAccess
	// 1C, EF.SOD 1D, EF.COM 1E, DG1-DG16 01-10).
	if p1&0x80 != 0 {
		fid := uint16(0x0100) | uint16(p1&0x1F)
		if _, ok := t.files[fid]; !ok {
			t.haveFile = false
			return []byte{0x6A, 0x82}
		}
		t.selectedFile, t.haveFile = fid, true
		offset = int(p2)
	}
	if !t.haveFile {
		return []byte{0x6A, 0x82}
	}
	body := t.files[t.selectedFile]
	if offset < 0 || offset > len(body) {
		return []byte{0x6A, 0x86}
	}
	if le <= 0 {
		le = 256
	}
	end := offset + le
	if end > len(body) {
		end = len(body)
	}
	return append(bytesClone(body[offset:end]), 0x90, 0x00)
}

// SecureMessagingEstablished reports whether BAC completed and chip SM is active.
func (t *DocumentChip) SecureMessagingEstablished() bool { return t.sm != nil }

// FaultDelivered reports whether the chip sent the injected failure for mechanism ("PACE",
// "CA" or "AA") to the reader, and no command of that mechanism followed it (AfterFault).
func (t *DocumentChip) FaultDelivered(mechanism string) bool {
	switch mechanism {
	case "PACE":
		return t.bac.PaceFailureDelivered()
	case "CA":
		return len(t.caSW) == 2 && t.caAttempts > 0 && t.caAfter == 0
	case "AA":
		return (len(t.aaSW) == 2 || (t.aaBadSig && t.trusted && t.aaKey != nil)) && t.aaAttempts > 0 && t.aaAfter == 0
	}
	return false
}

// AfterFault counts the commands of mechanism the reader sent after the injected failure. A run
// with a count above zero tested a second failure the profile did not configure: it is not
// counted as delivered and is reported apart.
func (t *DocumentChip) AfterFault(mechanism string) int {
	switch mechanism {
	case "PACE":
		return t.bac.PaceAfterFault()
	case "CA":
		return t.caAfter
	case "AA":
		return t.aaAfter
	}
	return 0
}

// TakeChannelHold returns "timeout" or "transport_abort" once, right after the command that
// carries that PACE channel fault: the transport then withholds the answer or closes the
// connection.
func (t *DocumentChip) TakeChannelHold() string { return t.bac.TakeChannelHold() }

// InheritFaults carries the fault state of the previous session into this one, so a reset or
// a new power-on does not deliver the injected failure a second time.
func (t *DocumentChip) InheritFaults(prev *DocumentChip) {
	if prev == nil {
		return
	}
	t.bac.paceFailed, t.bac.afterFault = prev.bac.paceFailed, prev.bac.afterFault
	t.caAttempts, t.caAfter = prev.caAttempts, prev.caAfter
	t.aaAttempts, t.aaAfter = prev.aaAttempts, prev.aaAfter
}

// CaAttempts and AaAttempts count how often the library tried each mechanism.
func (t *DocumentChip) CaAttempts() int { return t.caAttempts }
func (t *DocumentChip) AaAttempts() int { return t.aaAttempts }
