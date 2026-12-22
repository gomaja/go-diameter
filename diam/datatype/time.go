// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package datatype

import (
	"encoding/binary"
	"fmt"
	"io"
	"time"
)

// Time data type.
type Time time.Time

const rfc868offset = 2208988800 // Diff. between 1970 and 1900 in seconds.
// RFC 6733 §4.3.1 requires the Time extension to 2104 and attributes it to
// RFC 5905, which uses NTP era numbers instead (RFC 5905 §6). The bit-0 rule
// it requires is the one in obsolete RFC 4330 §3.
// The post-rollover Unix offset is 2^32 - 2208988800 seconds.
const postRolloverUnixOffset = 2085978496

const (
	// minTimeUnix is 1968-01-20 03:14:08 UTC, the earliest whole-second time
	// representable under RFC 6733 §4.3.1's 32-bit bit-0 rollover rule.
	minTimeUnix int64 = (1 << 31) - rfc868offset
	// maxTimeUnix is 2104-02-26 09:42:23 UTC, the latest whole-second time
	// representable under RFC 6733 §4.3.1's 32-bit bit-0 rollover rule.
	maxTimeUnix int64 = (1<<31 - 1) + postRolloverUnixOffset
)

var (
	// MinTime is the earliest UTC timestamp representable by Diameter Time.
	MinTime = time.Unix(minTimeUnix, 0).UTC()
	// MaxTime is the latest UTC timestamp representable by Diameter Time.
	MaxTime = time.Unix(maxTimeUnix, 0).UTC()
)

// NewTime validates t against Diameter Time's representable range
// [MinTime, MaxTime] and returns it as a Time value.
func NewTime(t time.Time) (Time, error) {
	v := Time(t)
	if err := v.Valid(); err != nil {
		return Time{}, err
	}
	return v, nil
}

// Valid reports whether t falls within the whole-second interval [MinTime, MaxTime]
// that round-trips without wrapping under RFC 6733 §4.3.1.
func (t Time) Valid() error {
	sec := time.Time(t).Unix()
	if sec < minTimeUnix || sec > maxTimeUnix {
		return fmt.Errorf("timestamp %s outside Diameter Time range [%s, %s]", time.Time(t).UTC().Format(time.RFC3339), MinTime.Format(time.RFC3339), MaxTime.Format(time.RFC3339))
	}
	return nil
}

// DecodeTime decodes a Time data type from byte array.
func DecodeTime(b []byte) (Type, error) {
	if len(b) != 4 {
		return Time{}, fmt.Errorf("%w: Time expects 4 bytes, got %d", ErrInvalidLength, len(b))
	}
	if (b[0] >> 7) == 0 {
		return Time(time.Unix(int64(binary.BigEndian.Uint32(b))+postRolloverUnixOffset, 0)), nil
	} else {
		return Time(time.Unix(int64(binary.BigEndian.Uint32(b))-rfc868offset, 0)), nil
	}

}

// Serialize implements the Type interface.
func (t Time) Serialize() []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(time.Time(t).Unix()+rfc868offset))
	return b
}

// MarshalBinary returns the checked wire representation of t.
func (t Time) MarshalBinary() ([]byte, error) {
	b := make([]byte, t.Len())
	if _, err := t.SerializeTo(b); err != nil {
		return nil, err
	}
	return b, nil
}

// SerializeTo validates t and writes its 4-byte wire representation into b.
func (t Time) SerializeTo(b []byte) (int, error) {
	if err := t.Valid(); err != nil {
		return 0, err
	}
	if len(b) < 4 {
		return 0, io.ErrShortBuffer
	}
	binary.BigEndian.PutUint32(b[:4], uint32(time.Time(t).Unix()+rfc868offset))
	return 4, nil
}

// Len implements the Type interface.
func (t Time) Len() int {
	return 4
}

// Padding implements the Type interface.
func (t Time) Padding() int {
	return 0
}

// Type implements the Type interface.
func (t Time) Type() TypeID {
	return TimeType
}

// String implements the Type interface.
func (t Time) String() string {
	return fmt.Sprintf("Time{%s}", time.Time(t))
}

// MarshalJSON implements the json.Marshaler interface.
func (t Time) MarshalJSON() ([]byte, error) {
	return time.Time(t).MarshalJSON()
}

// UnmarshalJSON implements the json.Unmarshaler interface.
func (t *Time) UnmarshalJSON(data []byte) error {
	var tt time.Time
	if err := tt.UnmarshalJSON(data); err != nil {
		return err
	}
	*t = Time(tt)
	return nil
}
