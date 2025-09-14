package dns

import (
	"encoding/binary"
	"io"
)

type Message struct {
	Hdr Header
}

// Represents DNS header struct - source: https://datatracker.ietf.org/doc/html/rfc1035#section-4.1.1
type Header struct {
	Id      uint16 // Packet Identifier (ID)
	QdCount uint16 // Question Count (QDCOUNT)
	AnCount uint16 // Answer Record Count (ANCOUNT)
	NsCount uint16 // Authority Record Count (NSCOUNT)
	ArCount uint16 // Additional Record Count (ARCOUNT)
	OpCode  uint8  // Operation Code (OPCODE)
	RCode   uint8  // Response Code (RCODE)
	Z       uint8  // Reserved (Z)
	Qr      uint8  // Query/Response Indicator (QR)
	Aa      uint8  // Authoritative Answer (AA)
	Tc      uint8  // Truncation (TC)
	Rd      uint8  // Recursion Desired (RD)
	Ra      uint8  // Recursion Available (RA)
}

func Write(w io.Writer, msg *Message) (int64, error) {
	bo := binary.BigEndian
	bw := newBufferedWriter(w)
	total := int64(0)

	// header
	buff := make([]byte, 12)
	bo.PutUint16(buff[:2], msg.Hdr.Id)
	bo.PutUint16(buff[2:4], msg.Hdr.flags())
	bo.PutUint16(buff[4:6], msg.Hdr.QdCount)
	bo.PutUint16(buff[6:8], msg.Hdr.AnCount)
	bo.PutUint16(buff[8:10], msg.Hdr.NsCount)
	bo.PutUint16(buff[10:12], msg.Hdr.ArCount)

	n, err := bw.Write(buff)
	total += int64(n)
	if err != nil {
		return total, err
	}

	return total, bw.Flush()
}

// encodes header flags into packed uint16
func (hdr *Header) flags() uint16 {
	const (
		mask1b = 0b0001
		mask3b = 0b0111
		mask4b = 0b1111
	)

	flags := uint16(0)
	flags |= (uint16(hdr.Qr) & mask1b) << 15
	flags |= (uint16(hdr.OpCode & mask4b)) << 11
	flags |= (uint16(hdr.Aa & mask1b)) << 10
	flags |= (uint16(hdr.Tc) & mask1b) << 9
	flags |= (uint16(hdr.Rd) & mask1b) << 8
	flags |= (uint16(hdr.Ra) & mask1b) << 7
	flags |= (uint16(hdr.Z) & mask3b) << 4
	flags |= (uint16(hdr.RCode) & mask4b) << 0

	return flags
}
