package dns

import (
	"bytes"
	"fmt"
	"testing"
)

func TestHeaderFlags(t *testing.T) {
	testCases := []struct {
		desc      string
		hdr       Header
		wantFlags uint16
	}{
		{
			desc: "qr",
			hdr: Header{
				Qr: 1,
			},
			wantFlags: 0b1000000000000000,
		},
		{
			desc: "opcode",
			hdr: Header{
				OpCode: 1,
			},
			wantFlags: 0b0000100000000000,
		},
		{
			desc: "aa",
			hdr: Header{
				Aa: 1,
			},
			wantFlags: 0b0000010000000000,
		},
		{
			desc: "tc",
			hdr: Header{
				Tc: 1,
			},
			wantFlags: 0b0000001000000000,
		},
		{
			desc: "rd",
			hdr: Header{
				Rd: 1,
			},
			wantFlags: 0b0000000100000000,
		},
		{
			desc: "ra",
			hdr: Header{
				Ra: 1,
			},
			wantFlags: 0b0000000010000000,
		},
		{
			desc: "z",
			hdr: Header{
				Z: 1,
			},
			wantFlags: 0b0000000000010000,
		},
		{
			desc: "rcode",
			hdr: Header{
				RCode: 1,
			},
			wantFlags: 0b0000000000000001,
		},
	}
	for _, tC := range testCases {
		desc := fmt.Sprintf("flag %s", tC.desc)
		t.Run(desc, func(t *testing.T) {
			flags := tC.hdr.flags()
			if flags != tC.wantFlags {
				t.Fatalf("invalid flags, wanted: '%b', got: '%b'", tC.wantFlags, flags)
			}
		})
	}
}

func TestWriteHeaders(t *testing.T) {
	testCases := []struct {
		desc      string
		hdr       Header
		wantBytes []byte
	}{
		{
			desc:      "empty header",
			hdr:       Header{},
			wantBytes: []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		},
		{
			desc: "header with ID",
			hdr: Header{
				Id: 1,
			},
			wantBytes: []byte{0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		},
		{
			desc: "header with all flags",
			// bits -> 0b1000111110010001
			hdr: Header{
				Qr:     1,
				OpCode: 1,
				Aa:     1,
				Tc:     1,
				Rd:     1,
				Ra:     1,
				Z:      1,
				RCode:  1,
			},
			wantBytes: []byte{0, 0, 0b10001111, 0b10010001, 0, 0, 0, 0, 0, 0, 0, 0},
		},
		{
			desc: "header with QDCOUNT",
			hdr: Header{
				QdCount: 1,
			},
			wantBytes: []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0},
		},
		{
			desc: "header with ANCOUNT",
			hdr: Header{
				AnCount: 1,
			},
			wantBytes: []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0},
		},
		{
			desc: "header with NSCOUNT",
			hdr: Header{
				NsCount: 1,
			},
			wantBytes: []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0},
		},
		{
			desc: "header with ARCOUNT",
			hdr: Header{
				ArCount: 1,
			},
			wantBytes: []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		},
	}
	for _, tC := range testCases {
		t.Run(tC.desc, func(t *testing.T) {
			w := new(bytes.Buffer)
			msg := &Message{
				Hdr: tC.hdr,
			}

			_, err := Write(w, msg)

			buff := w.Bytes()
			if err != nil {
				t.Fatalf("wanted no error, got: %s", err)
			}
			if buffLen := len(buff); buffLen < 12 {
				t.Fatalf("expected at least 12 header bytes written, got: %d", buffLen)
			}
			for i, v := range tC.wantBytes {
				if buff[i] != v {
					t.Errorf("buff value differs at index = %d: value wanted %d, got %d", i, v, buff[i])
				}
			}
		})
	}
}
