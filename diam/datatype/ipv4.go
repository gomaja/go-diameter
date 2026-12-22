// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package datatype

import (
	"errors"
	"fmt"
	"io"
	"net"
)

// IPv4 data type for Framed-IP-Address AVP.
type IPv4 net.IP

// DecodeIPv4 decodes an IPv4 data type from byte array.
func DecodeIPv4(b []byte) (Type, error) {
	if len(b) != 4 {
		return IPv4(nil), fmt.Errorf("%w: IPv4 expects 4 bytes, got %d", ErrInvalidLength, len(b))
	}
	d := make([]byte, len(b))
	copy(d, b)
	return IPv4(d), nil
}

// Valid reports whether ip holds a valid IPv4 address.
func (ip IPv4) Valid() error {
	if net.IP(ip).To4() == nil {
		return errors.New("invalid IPv4 address")
	}
	return nil
}

// Serialize implements the Type interface.
func (ip IPv4) Serialize() []byte {
	if ip4 := net.IP(ip).To4(); ip4 != nil {
		return ip4
	}
	return ip
}

// MarshalBinary returns the checked wire representation of ip.
func (ip IPv4) MarshalBinary() ([]byte, error) {
	b := make([]byte, ip.Len())
	if _, err := ip.SerializeTo(b); err != nil {
		return nil, err
	}
	return b, nil
}

// SerializeTo validates ip and writes its 4-byte wire representation into b.
func (ip IPv4) SerializeTo(b []byte) (int, error) {
	ip4 := net.IP(ip).To4()
	if ip4 == nil {
		return 0, errors.New("invalid IPv4 address")
	}
	if len(b) < 4 {
		return 0, io.ErrShortBuffer
	}
	copy(b[:4], ip4)
	return 4, nil
}

// Len implements the Type interface.
func (ip IPv4) Len() int {
	return 4
}

// Padding implements the Type interface.
func (ip IPv4) Padding() int {
	return 0
}

// Type implements the Type interface.
func (ip IPv4) Type() TypeID {
	return IPv4Type
}

// String implements the Type interface.
func (ip IPv4) String() string {
	return fmt.Sprintf("IPv4{%s}", net.IP(ip))
}
