// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package diam

import (
	"encoding/binary"
	"fmt"
	"io"
)

// Header is the header representation of a Diameter message.
type Header struct {
	Version       uint8
	MessageLength uint32
	CommandFlags  uint8
	CommandCode   uint32
	ApplicationID uint32
	HopByHopID    uint32
	EndToEndID    uint32
}

const (
	// HeaderLength is the length of a Diameter header data structure.
	HeaderLength = 20
	// MaxMessageLength is the largest value representable by the 24-bit
	// Diameter Message Length field defined by RFC 6733 Section 3.
	MaxMessageLength = 1<<24 - 1
	// MaxCommandCode is the largest value representable by the 24-bit
	// Diameter Command Code field defined by RFC 6733 Section 3.
	MaxCommandCode = 1<<24 - 1
)

// Command flags.
const (
	RequestFlag       = 1 << 7
	ProxiableFlag     = 1 << 6
	ErrorFlag         = 1 << 5
	RetransmittedFlag = 1 << 4
)

// DecodeHeader decodes the bytes of a Diameter Header.
func DecodeHeader(data []byte) (*Header, error) {
	p := &Header{}
	if err := p.DecodeFromBytes(data); err != nil {
		return nil, err
	}
	return p, nil
}

// DecodeFromBytes decodes the bytes of a Diameter Header.
func (h *Header) DecodeFromBytes(data []byte) error {
	if n := len(data); n < HeaderLength {
		return fmt.Errorf("not enough data to decode Header: %d", n)
	}
	h.Version = data[0]
	h.MessageLength = uint24to32(data[1:4])
	h.CommandFlags = data[4]
	h.CommandCode = uint24to32(data[5:8])
	h.ApplicationID = binary.BigEndian.Uint32(data[8:12])
	h.HopByHopID = binary.BigEndian.Uint32(data[12:16])
	h.EndToEndID = binary.BigEndian.Uint32(data[16:20])
	// RFC 6733 section 3 requires Diameter version 1 and a Message Length
	// covering the complete header and padded AVPs. Verified Errata 3805
	// clarifies that Message Length is measured in octets.
	if err := h.checkVersion(); err != nil {
		return err
	}
	if h.MessageLength < HeaderLength {
		return &MessageError{
			ResultCode: InvalidMessageLength,
			Fatal:      true,
			Err: fmt.Errorf("invalid Diameter message length %d: shorter than header length %d",
				h.MessageLength, HeaderLength),
		}
	}
	if h.MessageLength%4 != 0 {
		return &MessageError{
			ResultCode: InvalidMessageLength,
			Fatal:      true,
			Err:        fmt.Errorf("invalid Diameter message length %d: not a multiple of 4", h.MessageLength),
		}
	}
	return nil
}

// RFC 6733 §3 defines Diameter version 1 for both send and receive.
func (h *Header) checkVersion() error {
	if h.Version != 1 {
		return &MessageError{ResultCode: UnsupportedVersion, Fatal: true, Err: fmt.Errorf("unsupported Diameter version: %d", h.Version)}
	}
	return nil
}

// Serialize returns a byte sequence of the header in network byte order.
func (h *Header) Serialize() []byte {
	b := make([]byte, HeaderLength)
	h.SerializeTo(b)
	return b
}

// SerializeTo serializes the header to a byte sequence in network byte order.
func (h *Header) SerializeTo(b []byte) {
	b[0] = h.Version
	putUint24(b[1:4], h.MessageLength)
	b[4] = h.CommandFlags
	putUint24(b[5:8], h.CommandCode)
	binary.BigEndian.PutUint32(b[8:12], h.ApplicationID)
	binary.BigEndian.PutUint32(b[12:16], h.HopByHopID)
	binary.BigEndian.PutUint32(b[16:20], h.EndToEndID)
}

// SerializeToChecked validates the version, 24-bit header fields and destination capacity
// before serializing the header into b.
func (h *Header) SerializeToChecked(b []byte) error {
	if h == nil {
		return fmt.Errorf("nil Diameter header")
	}
	if err := h.checkVersion(); err != nil {
		return err
	}
	if h.MessageLength > MaxMessageLength {
		return fmt.Errorf("diameter message length %d exceeds 24-bit maximum %d", h.MessageLength, MaxMessageLength)
	}
	if h.CommandCode > MaxCommandCode {
		return fmt.Errorf("diameter command code %d exceeds 24-bit maximum %d", h.CommandCode, MaxCommandCode)
	}
	if len(b) < HeaderLength {
		return io.ErrShortBuffer
	}
	h.SerializeTo(b)
	return nil
}

func (h *Header) String() string {
	return fmt.Sprintf("{Code:%d,Flags:0x%x,Version:0x%x,Length:%d,ApplicationId:%d,HopByHopId:0x%x,EndToEndId:0x%x}",
		h.CommandCode,
		h.CommandFlags,
		h.Version,
		h.MessageLength,
		h.ApplicationID,
		h.HopByHopID,
		h.EndToEndID,
	)
}
