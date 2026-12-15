// Copyright 2013-2019 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package datatype

import (
	"errors"
	"fmt"
	"io"
	"net"
)

// IPv6 data type for Framed-IPv6-Address AVP.
type IPv6 net.IP

// DecodeIPv6 decodes an IPv6 data type from byte array.
func DecodeIPv6(b []byte) (Type, error) {
	if len(b) != net.IPv6len {
		return IPv6(nil), fmt.Errorf("%w: IPv6 expects %d bytes, got %d", ErrInvalidLength, net.IPv6len, len(b))
	}
	d := make([]byte, len(b))
	copy(d, b)
	return IPv6(d), nil
}

// Valid reports whether ip holds a valid IPv6 address.
func (ip IPv6) Valid() error {
	if net.IP(ip).To16() == nil {
		return errors.New("invalid IPv6 address")
	}
	return nil
}

// Serialize implements the Type interface.
func (ip IPv6) Serialize() []byte {
	if ip6 := net.IP(ip).To16(); ip6 != nil {
		return ip6
	}
	return ip
}

// SerializeTo validates ip and writes its 16-byte wire representation into b.
func (ip IPv6) SerializeTo(b []byte) (int, error) {
	ip6 := net.IP(ip).To16()
	if ip6 == nil {
		return 0, errors.New("invalid IPv6 address")
	}
	if len(b) < net.IPv6len {
		return 0, io.ErrShortBuffer
	}
	copy(b[:net.IPv6len], ip6)
	return net.IPv6len, nil
}

// Len implements the Type interface.
func (ip IPv6) Len() int {
	return net.IPv6len
}

// Padding implements the Type interface.
func (ip IPv6) Padding() int {
	return 0
}

// Type implements the Type interface.
func (ip IPv6) Type() TypeID {
	return IPv6Type
}

// String implements the Type interface.
func (ip IPv6) String() string {
	return fmt.Sprintf("IPv6{%s}", net.IP(ip))
}
