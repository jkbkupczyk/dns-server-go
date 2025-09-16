package dns

import (
	"encoding/binary"
	"io"
	"strings"
)

type QuestionType uint8

const (
	_     QuestionType = iota // 0
	A                         // 1 a host address
	NS                        // 2 an authoritative name server
	MD                        // 3 a mail destination (Obsolete - use MX)
	MF                        // 4 a mail forwarder (Obsolete - use MX)
	CNAME                     // 5 the canonical name for an alias
	SOA                       // 6 marks the start of a zone of authority
	MB                        // 7 a mailbox domain name (EXPERIMENTAL)
	MG                        // 8 a mail group member (EXPERIMENTAL)
	MR                        // 9 a mail rename domain name (EXPERIMENTAL)
	NULL                      // 10 a null RR (EXPERIMENTAL)
	WKS                       // 11 a well known service description
	PTR                       // 12 a domain name pointer
	HINFO                     // 13 host information
	MINFO                     // 14 mailbox or mail list information
	MX                        // 15 mail exchange
	TXT                       // 16 text strings
)

type QuestionClass uint8

const (
	_  QuestionClass = iota // 0
	IN                      // 1 the Internet
	CS                      // 2 the CSNET class (Obsolete - used only for examples in some obsolete RFCs)
	CH                      // 3 the CHAOS class
	HS                      // 4 Hesiod [Dyer 87]
)

type Message struct {
	Hdr  Header
	Qsts []Question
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

type Question struct {
	Label string
	Type  QuestionType
	Class QuestionClass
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

	// Question
	if msg.Qsts != nil {
		const nullByte = 0x00

		typeClassBuff := make([]byte, 4)
		for _, q := range msg.Qsts {
			// labels
			for _, v := range strings.Split(q.Label, ".") {
				if err := bw.WriteByte(byte(len(v))); err != nil {
					return total, err
				}
				total += 1

				n, err := bw.WriteString(v)
				total += int64(n)
				if err != nil {
					return total, err
				}
			}
			if bw.WriteByte(nullByte) != nil {
				return total, err
			}
			total += 1

			// type and class buff
			bo.PutUint16(typeClassBuff[:2], uint16(q.Type))
			bo.PutUint16(typeClassBuff[2:], uint16(q.Class))
			n, err = bw.Write(typeClassBuff)
			total += int64(n)
			if err != nil {
				return total, err
			}
		}
	}

	return total, bw.Flush()
}
