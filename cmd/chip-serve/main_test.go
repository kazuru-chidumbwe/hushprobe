package main

import "testing"

func TestParseCommandMalformed(t *testing.T) {
	for _, b := range [][]byte{
		{0x00, 0xA4},                                     // shorter than a header
		{0x00, 0xA4, 0x02, 0x0C, 0x00, 0x01},             // extended marker, one byte
		{0x00, 0xA4, 0x02, 0x0C, 0x03, 0x01},             // Lc 3, one data byte
		{0x00, 0xA4, 0x02, 0x0C, 0x00, 0x00, 0x05, 0x01}, // extended Lc 5, one data byte
	} {
		if _, _, _, _, _, _, ok := parseCommand(b); ok {
			t.Errorf("% X: parsed, want malformed", b)
		}
	}
}

func TestParseCommandCases(t *testing.T) {
	cases := []struct {
		apdu    []byte
		dataLen int
		le      int
	}{
		{[]byte{0x00, 0x84, 0x00, 0x00}, 0, 0},
		{[]byte{0x00, 0x84, 0x00, 0x00, 0x08}, 0, 8},
		{[]byte{0x00, 0xB0, 0x00, 0x00, 0x00}, 0, 256},
		{[]byte{0x00, 0xA4, 0x02, 0x0C, 0x02, 0x01, 0x1E}, 2, 0},
		{[]byte{0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00}, 0, 65536},
		{[]byte{0x00, 0xA4, 0x02, 0x0C, 0x00, 0x00, 0x02, 0x01, 0x1E, 0x01, 0x00}, 2, 256},
	}
	for _, c := range cases {
		_, _, _, _, data, le, ok := parseCommand(c.apdu)
		if !ok || len(data) != c.dataLen || le != c.le {
			t.Errorf("% X: ok %v data %d le %d, want data %d le %d", c.apdu, ok, len(data), le, c.dataLen, c.le)
		}
	}
}
