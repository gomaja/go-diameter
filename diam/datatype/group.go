// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package datatype

import (
	"fmt"
	"io"
)

// Grouped data type.
type Grouped []byte

// DecodeGrouped decodes a Grouped data type from byte array.
func DecodeGrouped(b []byte) (Type, error) {
	d := make([]byte, len(b))
	copy(d, b)
	return Grouped(d), nil
}

// Valid reports whether raw grouped bytes are 32-bit aligned (RFC 6733 §4.4).
func (g Grouped) Valid() error {
	if len(g)%4 != 0 {
		return fmt.Errorf("%w: Grouped payload length %d is not a multiple of 4", ErrInvalidLength, len(g))
	}
	return nil
}

// Serialize implements the Type interface.
func (g Grouped) Serialize() []byte {
	return g
}

// SerializeTo validates alignment and writes g into b.
func (g Grouped) SerializeTo(b []byte) (int, error) {
	if err := g.Valid(); err != nil {
		return 0, err
	}
	if len(b) < len(g) {
		return 0, io.ErrShortBuffer
	}
	return copy(b, g), nil
}

// Len implements the Type interface.
func (g Grouped) Len() int {
	return len(g)
}

// Padding implements the Type interface.
func (g Grouped) Padding() int {
	return 0
}

// Type implements the Type interface.
func (g Grouped) Type() TypeID {
	return GroupedType
}

// String implements the Type interface.
func (g Grouped) String() string {
	return "Grouped{...}"
}
