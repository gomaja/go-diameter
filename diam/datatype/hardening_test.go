package datatype

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestFixedWidthDecodersRejectWrongLengths(t *testing.T) {
	cases := []struct {
		name   string
		decode func([]byte) (Type, error)
		bad    [][]byte
	}{
		{"Integer32", DecodeInteger32, [][]byte{{}, {1, 2}, {1, 2, 3, 4, 5}}},
		{"Integer64", DecodeInteger64, [][]byte{{}, {1, 2, 3, 4}, {1, 2, 3, 4, 5, 6, 7, 8, 9}}},
		{"Unsigned32", DecodeUnsigned32, [][]byte{{}, {1, 2}, {1, 2, 3, 4, 5}}},
		{"Unsigned64", DecodeUnsigned64, [][]byte{{}, {1, 2, 3, 4}, {1, 2, 3, 4, 5, 6, 7, 8, 9}}},
		{"Float32", DecodeFloat32, [][]byte{{}, {1, 2, 3}, {1, 2, 3, 4, 5}}},
		{"Float64", DecodeFloat64, [][]byte{{}, {1, 2, 3, 4}, {1, 2, 3, 4, 5, 6, 7, 8, 9}}},
		{"Enumerated", DecodeEnumerated, [][]byte{{}, {1, 2}, {1, 2, 3, 4, 5}}},
		{"IPv4", DecodeIPv4, [][]byte{{}, {1, 2, 3}, {1, 2, 3, 4, 5}}},
		{"IPv6", DecodeIPv6, [][]byte{{}, {1, 2, 3, 4}, make([]byte, 15), make([]byte, 17)}},
		{"Time", DecodeTime, [][]byte{{}, {1, 2, 3}, {1, 2, 3, 4, 5}}},
	}
	for _, tc := range cases {
		for _, in := range tc.bad {
			if _, err := tc.decode(in); !errors.Is(err, ErrInvalidLength) {
				t.Errorf("%s(%d bytes): err = %v, want ErrInvalidLength", tc.name, len(in), err)
			}
		}
	}
}

func TestCheckedSerializeToAndValidation(t *testing.T) {
	if err := IPv4([]byte{1, 2}).Valid(); err == nil {
		t.Fatal("IPv4 accepted 2-byte slice")
	}
	if _, err := IPv4([]byte{1, 2}).SerializeTo(make([]byte, 4)); err == nil {
		t.Fatal("IPv4.SerializeTo accepted invalid IPv4")
	}
	if err := IPv6([]byte{1, 2, 3}).Valid(); err == nil {
		t.Fatal("IPv6 accepted 3-byte slice")
	}
	if _, err := IPv6([]byte{1, 2, 3}).SerializeTo(make([]byte, 16)); err == nil {
		t.Fatal("IPv6.SerializeTo accepted invalid IPv6")
	}
	if err := Grouped([]byte{1, 2, 3}).Valid(); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("Grouped(3 bytes).Valid() = %v, want ErrInvalidLength", err)
	}
	if _, err := Grouped([]byte{1, 2, 3}).SerializeTo(make([]byte, 4)); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("Grouped.SerializeTo accepted unaligned payload: %v", err)
	}

	// Time era boundaries (RFC 6733 §4.3.1)
	if _, err := NewTime(MinTime); err != nil {
		t.Fatalf("MinTime rejected: %v", err)
	}
	if _, err := NewTime(MaxTime); err != nil {
		t.Fatalf("MaxTime rejected: %v", err)
	}
	if _, err := NewTime(MinTime.Add(-time.Second)); err == nil {
		t.Fatal("time before MinTime accepted")
	}
	if _, err := NewTime(MaxTime.Add(time.Second)); err == nil {
		t.Fatal("time after MaxTime accepted")
	}
	if _, err := Time(MinTime.Add(-time.Second)).SerializeTo(make([]byte, 4)); err == nil {
		t.Fatal("Time.SerializeTo accepted pre-era timestamp")
	}

	// Short destination buffer check across SerializerTo implementations.
	serializers := []SerializerTo{
		Integer32(-7),
		Integer64(-99),
		Unsigned32(42),
		Unsigned64(999),
		Float32(1.5),
		Float64(2.5),
		Enumerated(3),
		Time(time.Unix(1700000000, 0)),
		IPv4(net.ParseIP("192.0.2.1")),
		IPv6(net.ParseIP("2001:db8::1")),
		AddressFromIP(netip.MustParseAddr("192.0.2.1")),
		OctetString("abc"),
		UTF8String("abc"),
		DiameterIdentity("peer.example"),
		DiameterURI("aaa://peer.example"),
		IPFilterRule("permit in ip from any to any"),
		QoSFilterRule("permit in ip from any to any"),
		Grouped([]byte{1, 2, 3, 4}),
		Unknown([]byte{1, 2, 3}),
	}
	for _, s := range serializers {
		dt := s.(Type)
		if _, err := s.SerializeTo(make([]byte, dt.Len()-1)); !errors.Is(err, io.ErrShortBuffer) {
			t.Errorf("%T.SerializeTo short buf = %v, want io.ErrShortBuffer", s, err)
		}
		buf := make([]byte, dt.Len())
		n, err := s.SerializeTo(buf)
		if err != nil || n != dt.Len() {
			t.Errorf("%T.SerializeTo = (%d, %v), want (%d, nil)", s, n, err, dt.Len())
		}
		if !bytes.Equal(buf, dt.Serialize()) {
			t.Errorf("%T.SerializeTo bytes %x != Serialize %x", s, buf, dt.Serialize())
		}
	}
}

func TestDiameterURIParseHardening(t *testing.T) {
	valid := []struct {
		uri       string
		secure    bool
		fqdn      string
		port      uint16
		transport string
		protocol  string
	}{
		{"aaas://[2001:db8::1]:5868;transport=sctp;protocol=tacacs+", true, "2001:db8::1", 5868, "sctp", "tacacs+"},
		{"aaa://[2001:db8::1]:3869", false, "2001:db8::1", 3869, "tcp", "diameter"},
		{"aaa://[2001:db8::1];transport=udp;protocol=radius", false, "2001:db8::1", 3868, "udp", "radius"},
		{"AAAS://host.example.com:6666;TRANSPORT=SCTP;PROTOCOL=TACACS+", true, "host.example.com", 6666, "sctp", "tacacs+"},
	}
	for _, tc := range valid {
		got, err := DiameterURI(tc.uri).Parse()
		if err != nil {
			t.Errorf("Parse(%q) unexpected error: %v", tc.uri, err)
			continue
		}
		if got.Secure != tc.secure || got.FQDN != tc.fqdn || got.Port != tc.port || got.Transport != tc.transport || got.Protocol != tc.protocol {
			t.Errorf("Parse(%q) = %+v, want secure=%v fqdn=%q port=%d transport=%q protocol=%q",
				tc.uri, got, tc.secure, tc.fqdn, tc.port, tc.transport, tc.protocol)
		}
	}

	invalid := []string{
		"aaa://[2001:db8::1]garbage",
		"aaa://[2001:db8::1]:",
		"aaa://[2001:db8::1]:0",
		"aaa://[2001:db8::1]:99999",
		"aaa://[not-ipv6]:3868",
		"aaa://[127.0.0.1]:3868",
		"aaa://host.example.com:0",
		"aaa://host.example.com:3868;transport=quic",
		"aaa://host.example.com:3868;protocol=tacacsplus",
		"aaa://host.example.com:3868;protocol=diameter;transport=tcp", // wrong ABNF order
		"aaa://host.example.com:3868;transport=tcp;transport=sctp",    // duplicate param
		"aaa://host.example.com:3868;unknown=1",
		"aaa://host.example.com:3868;",
		"aaa://bad host.example.com",
		"aaa://host.example.com/+123",
		"aaa://host.example.com;transport=udp",
		"aaa://host.example.com:3868;transport=udp;protocol=diameter",
		"aaas://host.example.com;transport=udp",
	}
	for _, in := range invalid {
		if got, err := DiameterURI(in).Parse(); err == nil {
			t.Errorf("Parse(%q) unexpectedly succeeded: %+v", in, got)
		}
	}
}
