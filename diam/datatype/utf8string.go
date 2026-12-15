// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package datatype

import (
	"fmt"
	"io"
)

// UTF8String data type.
type UTF8String OctetString

// DecodeUTF8String decodes an UTF8String data type from byte array.
func DecodeUTF8String(b []byte) (Type, error) {
	d := make([]byte, len(b))
	copy(d, b)
	return UTF8String(OctetString(d)), nil
}

// Serialize implements the Type interface.
func (s UTF8String) Serialize() []byte {
	return OctetString(s).Serialize()
}

// SerializeTo implements SerializerTo.
func (s UTF8String) SerializeTo(b []byte) (int, error) {
	if len(b) < len(s) {
		return 0, io.ErrShortBuffer
	}
	return copy(b, s), nil
}

// Len implements the Type interface.
func (s UTF8String) Len() int {
	return len(s)
}

// Padding implements the Type interface.
func (s UTF8String) Padding() int {
	l := len(s)
	return pad4(l) - l
}

// Type implements the Type interface.
func (s UTF8String) Type() TypeID {
	return UTF8StringType
}

// String implements the Type interface.
func (s UTF8String) String() string {
	return fmt.Sprintf("UTF8String{%s},Padding:%d", string(s), s.Padding())
}
