package simulator

import (
	"bytes"
	"fmt"

	"github.com/gmrtd/gmrtd/cryptoutils"
	"github.com/gmrtd/gmrtd/iso7816"
	"github.com/gmrtd/gmrtd/password"
	"github.com/gmrtd/gmrtd/utils"
)

// PaceBacTransceiver answers PACE and BAC for the harness chip. The chip implements BAC with
// real secure messaging but not the cryptography of PACE: PACE only ever fails here.
//
// paceFailOn selects the PACE command that carries the injected failure:
//   - "mse_set_at" (default): the MSE:Set AT that starts PACE (P1P2 C1A4).
//   - "general_authenticate": MSE:Set AT is accepted (9000) and the first General
//     Authenticate carries the failure.
//
// paceChannel selects how the failure is delivered:
//   - "sw": the configured status word.
//   - "no_response": an empty frame, a response without a status word.
//   - "timeout": no answer at all; the reader's own wait runs out (chip-serve does not answer;
//     in process the command returns nil, as gmrtd's transceiver interface has no other way).
//   - "transport_abort": the connection to the reader is closed (chip-serve closes it; in
//     process the command returns nil).
//
// The failure is delivered once per run. A later PACE command (a resend, or PACE started again)
// is answered 6985 and counted in AfterFault: such a run tests a second failure the profile did
// not configure, so it does not count as delivered and is reported apart. A chip whose profile
// configures no PACE failure refuses MSE:Set AT with 6A80 (it cannot run the offered
// parameters) without counting a delivered failure. Only MSE:Set AT for PACE is a PACE command;
// any other plain MSE is answered 6A86.
type PaceBacTransceiver struct {
	configured  bool // the profile configures a PACE failure
	paceFailed  bool
	afterFault  int
	channelHold string // "timeout" or "transport_abort" until the transport takes it
	paceSW      []byte
	paceFailOn  string
	paceChannel string
	pass        *password.Password
	rndIcc      []byte
	// Post-BAC session material (set on successful EXTERNAL AUTHENTICATE).
	lastKIfd   []byte
	lastRndIfd []byte
	bacSession bool
}

func NewPaceBacTransceiver(paceStatusWord string, pass *password.Password) *PaceBacTransceiver {
	return NewPaceBacTransceiverWithInjection(paceStatusWord, "mse_set_at", pass)
}

func NewPaceBacTransceiverWithInjection(paceStatusWord string, paceFailOn string, pass *password.Password) *PaceBacTransceiver {
	return NewPaceBacTransceiverWithChannel(paceStatusWord, paceFailOn, "", pass)
}

// NewPaceBacTransceiverWithChannel builds the transceiver. Profiles are validated when loaded
// (internal/profile), so paceFailOn and paceChannel are known values here; "" selects the
// defaults (mse_set_at, sw). An empty status word with the "sw" channel configures no failure.
func NewPaceBacTransceiverWithChannel(paceStatusWord, paceFailOn, paceChannel string, pass *password.Password) *PaceBacTransceiver {
	if paceFailOn == "" {
		paceFailOn = "mse_set_at"
	}
	if paceChannel == "" {
		paceChannel = "sw"
	}
	return &PaceBacTransceiver{
		configured:  paceChannel != "sw" || paceStatusWord != "",
		paceSW:      utils.HexToBytes(paceStatusWord),
		paceFailOn:  paceFailOn,
		paceChannel: paceChannel,
		pass:        pass,
		rndIcc:      utils.HexToBytes("4608F91988702212"), // ICAO 9303 Part 11 D.3
	}
}

var _ iso7816.Transceiver = (*PaceBacTransceiver)(nil)

func (t *PaceBacTransceiver) deliverPaceFailure() []byte {
	t.paceFailed = true
	switch t.paceChannel {
	case "no_response":
		return []byte{}
	case "timeout", "transport_abort":
		t.channelHold = t.paceChannel
		return nil
	default:
		return append([]byte(nil), t.paceSW...)
	}
}

// afterTheFault answers a PACE command that follows the delivered failure.
func (t *PaceBacTransceiver) afterTheFault() []byte {
	t.afterFault++
	return []byte{0x69, 0x85}
}

func (t *PaceBacTransceiver) Transceive(cla, ins, p1, p2 int, data []byte, le int, encodedData []byte) []byte {
	switch byte(ins) {
	case iso7816.INS_MANAGE_SE:
		if p1 != 0xC1 || p2 != 0xA4 {
			return []byte{0x6A, 0x86}
		}
		switch {
		case !t.configured:
			return []byte{0x6A, 0x80}
		case t.paceFailed:
			return t.afterTheFault()
		case t.paceFailOn == "mse_set_at":
			return t.deliverPaceFailure()
		}
		return []byte{0x90, 0x00} // general_authenticate: MSE:Set AT is accepted
	case iso7816.INS_GENERAL_AUTHENTICATE:
		switch {
		case t.paceFailed:
			return t.afterTheFault()
		case t.configured && t.paceFailOn == "general_authenticate":
			return t.deliverPaceFailure()
		}
		return []byte{0x69, 0x85} // no PACE started, or PACE not configured to fail
	case iso7816.INS_GET_CHALLENGE:
		return append(bytes.Clone(t.rndIcc), 0x90, 0x00)
	case iso7816.INS_EXTERNAL_AUTHENTICATE:
		rsp, err := t.bacMutualAuthResponse(encodedData)
		if err != nil {
			return []byte{0x6F, 0x00}
		}
		return append(rsp, 0x90, 0x00)
	}
	return []byte{0x6D, 0x00}
}

func (t *PaceBacTransceiver) bacMutualAuthResponse(cApdu []byte) ([]byte, error) {
	if len(cApdu) < 5 || cApdu[1] != iso7816.INS_EXTERNAL_AUTHENTICATE {
		return nil, fmt.Errorf("not external authenticate")
	}
	lc := int(cApdu[4])
	if lc != 40 || len(cApdu) < 5+lc {
		return nil, fmt.Errorf("unexpected command data length %d", lc)
	}
	cmd := cApdu[5 : 5+lc]

	kSeed, err := t.bacKseed()
	if err != nil {
		return nil, err
	}
	kEnc := cryptoutils.KDF(kSeed, cryptoutils.KDF_COUNTER_KSENC, cryptoutils.TDES, 112)
	kMac := cryptoutils.KDF(kSeed, cryptoutils.KDF_COUNTER_KSMAC, cryptoutils.TDES, 112)

	eIfd := cmd[0:32]
	mIfd := cmd[32:40]

	expMac, err := iso9797RetailMac(kMac, iso9797Pad(eIfd))
	if err != nil || !bytes.Equal(mIfd, expMac) {
		return nil, fmt.Errorf("mac verify failed")
	}

	block, err := cryptoutils.CipherForKey(cryptoutils.TDES, kEnc)
	if err != nil {
		return nil, err
	}
	plain, err := cryptoutils.CryptCBC(block, make([]byte, 8), eIfd, false)
	if err != nil {
		return nil, err
	}
	rndIfd := plain[0:8]
	_ = plain[8:16] // echoed RND.ICC
	kIfd := bytes.Clone(plain[16:32])

	kIcc := utils.HexToBytes("0B4F80323EB3191CB04970CB4052790B")
	s := make([]byte, 32)
	copy(s[0:8], t.rndIcc)
	copy(s[8:16], rndIfd)
	copy(s[16:32], kIcc)

	eIcc, err := cryptoutils.CryptCBC(block, make([]byte, 8), s, true)
	if err != nil {
		return nil, err
	}
	mIcc, err := iso9797RetailMac(kMac, iso9797Pad(eIcc))
	if err != nil {
		return nil, err
	}
	t.lastKIfd = kIfd
	t.lastRndIfd = bytes.Clone(rndIfd)
	t.bacSession = true
	return append(eIcc, mIcc...), nil
}

// PaceFailureDelivered reports whether the injected PACE failure was sent to the reader and was
// the last PACE answer of the run (no PACE command followed it).
func (t *PaceBacTransceiver) PaceFailureDelivered() bool { return t.paceFailed && t.afterFault == 0 }

// PaceAfterFault counts the PACE commands the reader sent after the injected failure.
func (t *PaceBacTransceiver) PaceAfterFault() int { return t.afterFault }

// TakeChannelHold returns "timeout" or "transport_abort" once, right after the command that
// carries that channel fault, so the transport can withhold the answer or close the connection.
func (t *PaceBacTransceiver) TakeChannelHold() string {
	h := t.channelHold
	t.channelHold = ""
	return h
}

// BacSessionMaterial returns K.IFD / RND.IFD after a successful EXTERNAL AUTHENTICATE.

func (t *PaceBacTransceiver) BacSessionMaterial() (kIfd, rndIfd, rndIcc, kIcc []byte, ok bool) {
	if !t.bacSession || len(t.lastKIfd) != 16 || len(t.lastRndIfd) != 8 {
		return nil, nil, nil, nil, false
	}
	return bytes.Clone(t.lastKIfd), bytes.Clone(t.lastRndIfd), bytes.Clone(t.rndIcc),
		utils.HexToBytes("0B4F80323EB3191CB04970CB4052790B"), true
}

func (t *PaceBacTransceiver) bacKseed() ([]byte, error) {
	key, err := t.pass.Key()
	if err != nil {
		return nil, err
	}
	return key[0:16], nil
}

func iso9797Pad(data []byte) []byte {
	return cryptoutils.ISO9797Method2Pad(data, cryptoutils.DES_BLOCK_SIZE_BYTES)
}

func iso9797RetailMac(kMac, data []byte) ([]byte, error) {
	return cryptoutils.ISO9797RetailMacDes(kMac, data)
}
