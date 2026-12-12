package simulator

// InProcessLink gives a reader that calls the harness chip in process (cmd/gmrtd-read) the channel
// faults cmd/chip-serve gives a reader on a socket. After the command that carries "timeout" the
// reader gets no answer (nil) and the chip goes on answering later commands; after "transport_abort"
// that command and every later one get no answer, as on a closed connection.
type InProcessLink struct {
	*DocumentChip
	closed bool
}

// NewInProcessLink wraps chip.
func NewInProcessLink(chip *DocumentChip) *InProcessLink { return &InProcessLink{DocumentChip: chip} }

// Transceive answers as the chip does, except where a channel fault withholds the answer.
func (l *InProcessLink) Transceive(cla, ins, p1, p2 int, data []byte, le int, encodedData []byte) []byte {
	if l.closed {
		return nil
	}
	rsp := l.DocumentChip.Transceive(cla, ins, p1, p2, data, le, encodedData)
	switch l.TakeChannelHold() {
	case "transport_abort":
		l.closed = true
		return nil
	case "timeout":
		return nil
	}
	return rsp
}
