package datatype

import (
	"bytes"
	"encoding"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestCheckedMarshalBinary(t *testing.T) {
	type scalar interface {
		Type
		SerializerTo
		encoding.BinaryMarshaler
	}
	for _, value := range []scalar{
		Time(MinTime.Add(-time.Second)), Time(MaxTime.Add(time.Second)),
		IPv4(nil), IPv4{1, 2, 3}, IPv4(net.ParseIP("2001:db8::1")),
		Address{}, Address{Family: 65535}, Address{Family: AddressFamilyIPv4, Value: []byte{1, 2, 3}},
		Address{Family: AddressFamilyIPv6, Value: []byte{1, 2, 3, 4}},
	} {
		_, want := value.SerializeTo(make([]byte, value.Len()))
		b, err := value.MarshalBinary()
		if want == nil || err == nil || err.Error() != want.Error() || b != nil {
			t.Errorf("%v: MarshalBinary = %x, %v, want nil, %v", value, b, err, want)
		}
	}
	for _, tc := range []struct {
		value  scalar
		decode func([]byte) (Type, error)
	}{
		{Time(MinTime), DecodeTime}, {Time(MaxTime), DecodeTime},
		{Time(time.Unix(postRolloverUnixOffset-1, 0)), DecodeTime}, {Time(time.Unix(postRolloverUnixOffset, 0)), DecodeTime},
		{IPv4(net.ParseIP("192.0.2.1")), DecodeIPv4},
		{AddressFromIP(netip.MustParseAddr("192.0.2.1")), DecodeAddress},
		{AddressFromIP(netip.MustParseAddr("2001:db8::1")), DecodeAddress},
		{Address{Family: AddressFamilyE164, Value: []byte("123")}, DecodeAddress},
	} {
		want := make([]byte, tc.value.Len())
		if _, err := tc.value.SerializeTo(want); err != nil {
			t.Fatal(err)
		}
		wire, err := tc.value.MarshalBinary()
		if err != nil || !bytes.Equal(wire, want) {
			t.Fatalf("%v: wire = %x, %v, want %x", tc.value, wire, err, want)
		}
		decoded, err := tc.decode(wire)
		if err != nil || !bytes.Equal(decoded.Serialize(), wire) {
			t.Fatalf("%v: round trip = %v, %v", tc.value, decoded, err)
		}
		if original, ok := tc.value.(Time); ok && !time.Time(decoded.(Time)).Equal(time.Time(original)) {
			t.Errorf("decoded %v as %v", original, decoded)
		}
	}
}
