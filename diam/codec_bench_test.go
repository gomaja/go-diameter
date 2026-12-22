package diam

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
)

func BenchmarkReadHeaderOnly(b *testing.B) {
	wire := NewRequest(DeviceWatchdog, 0, nil).Header.Serialize()
	var r bytes.Reader
	for b.Loop() {
		r.Reset(wire)
		if _, err := ReadMessage(&r, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStringPayload(b *testing.B) {
	payload := bytes.Repeat([]byte("example.net/"), 16)
	for _, id := range []datatype.TypeID{datatype.OctetStringType, datatype.UTF8StringType, datatype.DiameterIdentityType, datatype.DiameterURIType} {
		b.Run(datatype.TypeName(id), func(b *testing.B) {
			for b.Loop() {
				if _, err := datatype.Decode(id, payload); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkNestedAVPs(b *testing.B) {
	child := NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example"))
	for range dict.DefaultMaxGroupedDepth {
		child = NewAVP(avp.VendorSpecificApplicationID, avp.Mbit, 0, &GroupedAVP{AVP: []*AVP{child}})
	}
	m := NewRequest(CapabilitiesExchange, 0, nil)
	m.AddAVP(child)
	wire, err := m.Serialize()
	if err != nil {
		b.Fatal(err)
	}
	b.Run("Read", func(b *testing.B) {
		var r bytes.Reader
		for b.Loop() {
			r.Reset(wire)
			if _, err := ReadMessage(&r, nil); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Write", func(b *testing.B) {
		dst := make([]byte, len(wire))
		for b.Loop() {
			if err := m.SerializeTo(dst); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkUnknownCommandMux(b *testing.B) {
	mux := NewServeMux()
	msg := NewRequest(MaxCommandCode, 42, nil)
	for b.Loop() {
		if _, ok := mux.Handler(msg); ok {
			b.Fatal("unexpected match")
		}
	}
}

func BenchmarkGroupedSerializationDepth(b *testing.B) {
	for _, depth := range []int{8, 100, 500, 1000} {
		m, _ := nestedSerializationMessage(depth)
		dst := make([]byte, m.Len())
		b.Run(fmt.Sprintf("Length/%d", depth), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := m.SerializedLength(); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("SerializeTo/%d", depth), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := m.SerializeTo(dst); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
