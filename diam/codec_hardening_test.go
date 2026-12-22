package diam

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"
)

func TestSerializationBoundsAndCommandCodeValidation(t *testing.T) {
	testDict := newTestDictionary(dict.Base())
	m := NewRequest(CapabilitiesExchange, 0, testDict)
	m.AddAVP(NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example")))

	// Header checked serialization
	badHdr := &Header{Version: 1, MessageLength: HeaderLength, CommandCode: MaxCommandCode + 1}
	if err := badHdr.SerializeToChecked(make([]byte, HeaderLength)); err == nil {
		t.Fatal("Header.SerializeToChecked accepted >24-bit CommandCode")
	}
	goodHdr := &Header{Version: 1, MessageLength: HeaderLength, CommandCode: CapabilitiesExchange}
	if err := goodHdr.SerializeToChecked(make([]byte, HeaderLength-1)); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("Header.SerializeToChecked short buffer = %v, want io.ErrShortBuffer", err)
	}

	// Message.SerializeTo must fail with ErrShortBuffer without mutating destination.
	shortBuf := bytes.Repeat([]byte{0xAA}, m.Len()-1)
	if err := m.SerializeTo(shortBuf); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("Message.SerializeTo short buffer = %v, want io.ErrShortBuffer", err)
	}
	for i, b := range shortBuf {
		if b != 0xAA {
			t.Fatalf("Message.SerializeTo mutated short buffer at offset %d", i)
		}
	}

	// AppendTo round-trip
	prefix := []byte("HDR")
	out, err := m.AppendTo(prefix)
	if err != nil {
		t.Fatalf("AppendTo failed: %v", err)
	}
	want, err := m.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out[:3], prefix) || !bytes.Equal(out[3:], want) {
		t.Fatalf("AppendTo mismatch")
	}

	// CommandCode > 24-bit rejected on Message.Serialize
	badCmd := NewRequest(MaxCommandCode+1, 0, testDict)
	if _, err := badCmd.Serialize(); err == nil {
		t.Fatal("Message.Serialize accepted >24-bit CommandCode")
	}

	// AVP.SerializeTo short buffer and invalid datatypes
	a := NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example"))
	avpShort := bytes.Repeat([]byte{0xBB}, a.Len()-1)
	if err := a.SerializeTo(avpShort); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("AVP.SerializeTo short buffer = %v, want io.ErrShortBuffer", err)
	}
	for i, b := range avpShort {
		if b != 0xBB {
			t.Fatalf("AVP.SerializeTo mutated short buffer at offset %d", i)
		}
	}
	for _, bad := range []datatype.Type{
		datatype.IPv4([]byte{1, 2}),
		datatype.IPv6([]byte{1, 2, 3}),
		datatype.Grouped([]byte{1, 2, 3}),
		datatype.Time(datatype.MinTime.Add(-time.Second)),
	} {
		badAVP := NewAVP(avp.OriginHost, avp.Mbit, 0, bad)
		if _, err := badAVP.Serialize(); err == nil {
			t.Errorf("AVP.Serialize accepted invalid %T", bad)
		}
	}
}

func TestReadMessageWithLimits(t *testing.T) {
	testDict := newTestDictionary(dict.Base())
	m := NewRequest(CapabilitiesExchange, 0, testDict)
	m.AddAVP(NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example")))
	m.AddAVP(NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	m.AddAVP(NewAVP(avp.VendorSpecificApplicationID, avp.Mbit, 0, &GroupedAVP{
		AVP: []*AVP{
			NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(10415)),
			NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)),
		},
	}))
	wire, err := m.Serialize()
	if err != nil {
		t.Fatal(err)
	}

	// MaxMessageBytes rejected before reading body.
	if _, err := ReadMessageWithLimits(bytes.NewReader(wire), testDict, DecodeLimits{MaxMessageBytes: len(wire) - 4}); !errors.Is(err, ErrDecodeLimit) {
		t.Fatalf("MaxMessageBytes: err = %v, want ErrDecodeLimit", err)
	}
	// Exact MaxMessageBytes succeeds.
	if _, err := ReadMessageWithLimits(bytes.NewReader(wire), testDict, DecodeLimits{MaxMessageBytes: len(wire)}); err != nil {
		t.Fatalf("exact MaxMessageBytes failed: %v", err)
	}

	// MaxAVPs counts nested Grouped members too (3 top-level + 2 nested = 5 total).
	if _, err := ReadMessageWithLimits(bytes.NewReader(wire), testDict, DecodeLimits{MaxAVPs: 4}); !errors.Is(err, ErrDecodeLimit) {
		t.Fatalf("MaxAVPs=4: err = %v, want ErrDecodeLimit", err)
	}
	if _, err := ReadMessageWithLimits(bytes.NewReader(wire), testDict, DecodeLimits{MaxAVPs: 5}); err != nil {
		t.Fatalf("MaxAVPs=5 failed: %v", err)
	}
}

func TestMessagePinnedDictionarySnapshot(t *testing.T) {
	p := new(dict.Parser)
	xmlV1 := `<diameter><application id="0" name="Base">
		<command code="300" name="Custom" short="CU">
			<request><rule avp="Custom-AVP" required="true"/></request>
			<answer/>
		</command>
		<avp name="Custom-AVP" code="9001" must="M"><data type="Unsigned32"/></avp>
	</application></diameter>`
	xmlV2 := `<diameter><application id="0" name="Base">
		<command code="300" name="Custom" short="CU">
			<request><rule avp="Renamed-AVP" required="true"/></request>
			<answer/>
		</command>
		<avp name="Renamed-AVP" code="9001" must="M"><data type="Unsigned32"/></avp>
	</application></diameter>`
	if err := p.Load(strings.NewReader(xmlV1)); err != nil {
		t.Fatal(err)
	}
	orig := NewRequest(300, 0, p)
	orig.AddAVP(NewAVP(9001, avp.Mbit, 0, datatype.Unsigned32(7)))
	wire, err := orig.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ReadMessage(bytes.NewReader(wire), p)
	if err != nil {
		t.Fatal(err)
	}

	// Replace dictionary after decoding; decoded message retains v1 snapshot.
	if err := p.Replace(strings.NewReader(xmlV2)); err != nil {
		t.Fatal(err)
	}
	if _, err := decoded.FindAVPByName("Custom-AVP"); err != nil {
		t.Fatalf("pinned snapshot lost Custom-AVP after Replace: %v", err)
	}
	// Explicit RebindDictionary switches to v2.
	decoded.RebindDictionary(p)
	if _, err := decoded.FindAVPByName("Renamed-AVP"); err != nil {
		t.Fatalf("RebindDictionary did not pick up Renamed-AVP: %v", err)
	}
}

func TestValidationReverseEBitAndKnownDatatype(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())

	// 3xxx answer without E-bit fails RFC 6733 §7.1.3.
	ans := NewMessage(CreditControl, ProxiableFlag, 4, 1, 2, testDict)
	ans.AddAVP(NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("s1")))
	ans.AddAVP(NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(CommandUnsupported)))
	ans.AddAVP(NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("h.example")))
	ans.AddAVP(NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	ans.AddAVP(NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
	ans.AddAVP(NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(1)))
	ans.AddAVP(NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0)))
	if err := ans.Validate(); err == nil || err.ResultCode != InvalidHDRBits {
		t.Fatalf("3xxx without E bit: err = %v, want InvalidHDRBits", err)
	}

	// Wrong concrete datatype for known scalar (same width -> 5004, wrong width -> 5014) and Grouped AVPs.
	req := NewRequest(DeviceWatchdog, 0, testDict)
	req.AddAVP(NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("h.example")))
	req.AddAVP(NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	req.AddAVP(NewAVP(avp.OriginStateID, avp.Mbit, 0, datatype.UTF8String("four")))
	if err := req.Validate(); err == nil || err.ResultCode != InvalidAVPValue {
		t.Fatalf("wrong scalar datatype (4 bytes): err = %v, want InvalidAVPValue", err)
	}
	req.AVP[2].Data = datatype.UTF8String("wrong-length")
	if err := req.Validate(); err == nil || err.ResultCode != InvalidAVPLength {
		t.Fatalf("wrong scalar datatype (12 bytes): err = %v, want InvalidAVPLength", err)
	}

	badUTF8 := NewRequest(ReAuth, 0, testDict)
	badUTF8.AddAVP(NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("\xff\xfe")))
	badUTF8.AddAVP(NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("h.example")))
	badUTF8.AddAVP(NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	badUTF8.AddAVP(NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	badUTF8.AddAVP(NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity("d.example")))
	badUTF8.AddAVP(NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
	badUTF8.AddAVP(NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(0)))
	if err := badUTF8.Validate(); err == nil || err.ResultCode != InvalidAVPValue {
		t.Fatalf("invalid UTF-8: err = %v, want InvalidAVPValue", err)
	}

	badGrouped := NewRequest(CapabilitiesExchange, 0, testDict)
	badGrouped.AddAVP(NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("h.example")))
	badGrouped.AddAVP(NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	badGrouped.AddAVP(NewAVP(avp.HostIPAddress, avp.Mbit, 0, datatype.Address{Family: datatype.AddressFamilyIPv4, Value: []byte{127, 0, 0, 1}}))
	badGrouped.AddAVP(NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(1)))
	badGrouped.AddAVP(NewAVP(avp.ProductName, 0, 0, datatype.UTF8String("test")))
	badGrouped.AddAVP(NewAVP(avp.VendorSpecificApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
	if err := badGrouped.Validate(); err == nil || err.ResultCode != InvalidAVPValue {
		t.Fatalf("scalar in Grouped AVP: err = %v, want InvalidAVPValue", err)
	}
}

func TestReflectHardening(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())

	// 1. AVP value field inside Grouped AVP previously panicked on reflect.ValueOf(p).Elem().
	type VSAWithAVP struct {
		VendorID AVP `avp:"Vendor-Id"`
	}
	type Outer struct {
		VSA VSAWithAVP `avp:"Vendor-Specific-Application-Id"`
	}
	m := NewRequest(CapabilitiesExchange, 0, testDict)
	err := m.Marshal(&Outer{
		VSA: VSAWithAVP{
			VendorID: *NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(10415)),
		},
	})
	if err != nil {
		t.Fatalf("Marshal AVP inside Grouped failed: %v", err)
	}
	if len(m.AVP) != 1 || m.AVP[0].Length == 0 {
		t.Fatalf("unexpected marshaled AVP: %+v", m.AVP)
	}

	// 2. Nil interface destination must not panic.
	type IfaceDst struct {
		OriginHost any           `avp:"Origin-Host"`
		VendorID   datatype.Type `avp:"Vendor-Id"`
	}
	req := NewRequest(CapabilitiesExchange, 0, testDict)
	req.AddAVP(NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example")))
	req.AddAVP(NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(42)))
	req.AVP = append(req.AVP, nil) // nil AVP must not panic newIndex
	var idst IfaceDst
	if err := req.Unmarshal(&idst); err != nil {
		t.Fatalf("Unmarshal into interface fields failed: %v", err)
	}
	if idst.OriginHost != datatype.DiameterIdentity("peer.example") || idst.VendorID != datatype.Unsigned32(42) {
		t.Fatalf("unexpected interface unmarshal: %+v", idst)
	}

	// 3. Incompatible / lossy conversions must return errors (not silently truncate or no-op).
	type BadNeg struct {
		VendorID int `avp:"Vendor-Id"`
	}
	if err := NewRequest(CapabilitiesExchange, 0, testDict).Marshal(&BadNeg{VendorID: -1}); err == nil {
		t.Fatal("Marshal accepted negative int into Unsigned32")
	}
	type BadOverflow struct {
		VendorID uint64 `avp:"Vendor-Id"`
	}
	if err := NewRequest(CapabilitiesExchange, 0, testDict).Marshal(&BadOverflow{VendorID: 1 << 40}); err == nil {
		t.Fatal("Marshal accepted overflowing uint64 into Unsigned32")
	}
	type BadIntToString struct {
		VendorID string `avp:"Vendor-Id"`
	}
	var badStr BadIntToString
	if err := req.Unmarshal(&badStr); err == nil {
		t.Fatalf("Unmarshal silently converted Unsigned32 into string %q", badStr.VendorID)
	}
	type BadStructDst struct {
		OriginHost struct{ X int } `avp:"Origin-Host"`
	}
	var badStruct BadStructDst
	if err := req.Unmarshal(&badStruct); err == nil {
		t.Fatal("Unmarshal silently accepted incompatible struct destination")
	}

	// 4. IPv6 and QoSFilterRule marshal & unmarshal support.
	customXML := `<diameter><application id="999" name="Custom">
		<avp name="Test-IPv6" code="9901" must="M,P"><data type="IPv6"/></avp>
		<avp name="Test-QoS" code="9902" must="M"><data type="QoSFilterRule"/></avp>
	</application></diameter>`
	customDict := newTestDictionary(dict.Base())
	if err := customDict.Load(strings.NewReader(customXML)); err != nil {
		t.Fatal(err)
	}
	type CustomMsg struct {
		IP  net.IP `avp:"Test-IPv6"`
		QoS string `avp:"Test-QoS"`
	}
	cm := NewRequest(300, 999, customDict)
	if err := cm.Marshal(&CustomMsg{IP: net.ParseIP("2001:db8::42"), QoS: "permit in ip from any to any"}); err != nil {
		t.Fatalf("Marshal IPv6/QoSFilterRule failed: %v", err)
	}
	if cm.AVP[0].Flags&(avp.Mbit|avp.Pbit) != avp.Mbit|avp.Pbit {
		t.Fatalf("marshaled AVP missing required P bit: flags=0x%x", cm.AVP[0].Flags)
	}
	var decoded CustomMsg
	if err := cm.Unmarshal(&decoded); err != nil {
		t.Fatalf("Unmarshal IPv6/QoSFilterRule failed: %v", err)
	}
	if !decoded.IP.Equal(net.ParseIP("2001:db8::42")) || decoded.QoS != "permit in ip from any to any" {
		t.Fatalf("round-trip mismatch: %+v", decoded)
	}
}

func TestDeleteAVPClearsTailAndStringSiblingIndent(t *testing.T) {
	testDict := newTestDictionary(dict.Base())
	m := NewRequest(CapabilitiesExchange, 0, testDict)
	a1 := NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("h.example"))
	a2 := NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example"))
	m.AddAVP(a1)
	m.AddAVP(a2)
	backing := m.AVP
	if removed := m.DeleteAVP(avp.OriginHost, 0); removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	if backing[1] != nil {
		t.Fatalf("DeleteAVP retained stale pointer in backing array tail: %v", backing[1])
	}

	// Sibling nested Grouped AVPs must share identical indentation level.
	outer := NewRequest(CapabilitiesExchange, 0, testDict)
	outer.AddAVP(NewAVP(avp.FailedAVP, avp.Mbit, 0, &GroupedAVP{
		AVP: []*AVP{
			NewAVP(avp.ProxyInfo, avp.Mbit, 0, &GroupedAVP{
				AVP: []*AVP{NewAVP(avp.ProxyHost, avp.Mbit, 0, datatype.DiameterIdentity("a.example"))},
			}),
			NewAVP(avp.ProxyInfo, avp.Mbit, 0, &GroupedAVP{
				AVP: []*AVP{NewAVP(avp.ProxyHost, avp.Mbit, 0, datatype.DiameterIdentity("b.example"))},
			}),
		},
	}))
	s := outer.String()
	lines := strings.Split(s, "\n")
	var indents []int
	for _, line := range lines {
		if strings.Contains(line, "Proxy-Info") {
			indents = append(indents, len(line)-len(strings.TrimLeft(line, "\t")))
		}
	}
	if len(indents) != 2 || indents[0] != indents[1] {
		t.Fatalf("sibling Grouped AVP indents drifted: %v\n%s", indents, s)
	}
}

type overflowLenDatatype struct{}

func (overflowLenDatatype) Serialize() []byte     { return nil }
func (overflowLenDatatype) Len() int              { return math.MaxInt }
func (overflowLenDatatype) Padding() int          { return 0 }
func (overflowLenDatatype) Type() datatype.TypeID { return datatype.OctetStringType }
func (overflowLenDatatype) String() string        { return "overflow" }

type mismatchedLenDatatype struct{}

func (mismatchedLenDatatype) Serialize() []byte     { return []byte{1, 2} }
func (mismatchedLenDatatype) Len() int              { return 4 }
func (mismatchedLenDatatype) Padding() int          { return 0 }
func (mismatchedLenDatatype) Type() datatype.TypeID { return datatype.OctetStringType }
func (mismatchedLenDatatype) String() string        { return "mismatch" }

type embeddedCustomU32 struct {
	datatype.Unsigned32
}

func (embeddedCustomU32) Serialize() []byte { return []byte{0xDE, 0xAD, 0xBE, 0xEF} }

type nonComparableCustomIPv4 struct {
	datatype.IPv4
}

type nanCustomFloat64 struct {
	datatype.Float64
}

func TestSerializationOverflowNoMutationAndEmbeddedPromotion(t *testing.T) {
	// I4: integer overflow in hl + payloadLen must fail without panic or huge alloc.
	ov := &AVP{Code: avp.OriginHost, Flags: avp.Mbit, Data: overflowLenDatatype{}}
	if _, err := ov.Serialize(); err == nil {
		t.Fatal("AVP.Serialize accepted math.MaxInt payloadLen")
	}
	if err := ov.SerializeTo(make([]byte, 32)); err == nil {
		t.Fatal("AVP.SerializeTo accepted math.MaxInt payloadLen")
	}
	ovMsg := NewRequest(CapabilitiesExchange, 0, nil)
	ovMsg.AVP = append(ovMsg.AVP, ov)
	if _, err := ovMsg.Serialize(); err == nil {
		t.Fatal("Message.Serialize accepted math.MaxInt AVP")
	}

	// M1: failing grouped child or failing custom serializer must not mutate destination buffer.
	badGroup := NewAVP(avp.ProxyInfo, avp.Mbit, 0, &GroupedAVP{
		AVP: []*AVP{
			NewAVP(avp.ProxyHost, avp.Mbit, 0, datatype.DiameterIdentity("ok.example")),
			NewAVP(avp.HostIPAddress, avp.Mbit, 0, datatype.Address{Family: datatype.AddressFamilyIPv4, Value: []byte{1}}),
		},
	})
	dst := bytes.Repeat([]byte{0xCC}, badGroup.Len())
	if err := badGroup.SerializeTo(dst); err == nil {
		t.Fatal("AVP.SerializeTo accepted invalid grouped child")
	}
	for i, b := range dst {
		if b != 0xCC {
			t.Fatalf("AVP.SerializeTo mutated destination at byte %d before failing on grouped child", i)
		}
	}

	msgBadCustom := NewRequest(CapabilitiesExchange, 0, nil)
	msgBadCustom.AddAVP(NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("ok.example")))
	msgBadCustom.AddAVP(NewAVP(avp.OriginRealm, avp.Mbit, 0, mismatchedLenDatatype{}))
	msgDst := bytes.Repeat([]byte{0xDD}, msgBadCustom.Len())
	if err := msgBadCustom.SerializeTo(msgDst); err == nil {
		t.Fatal("Message.SerializeTo accepted mismatched custom serializer")
	}
	for i, b := range msgDst {
		if b != 0xDD {
			t.Fatalf("Message.SerializeTo mutated destination at byte %d before failing on second AVP", i)
		}
	}

	// I11: embedded built-in datatype overriding Serialize() must not be bypassed by SerializeTo promotion.
	wrapped := NewAVP(avp.VendorID, avp.Mbit, 0, embeddedCustomU32{Unsigned32: 1})
	wire, err := wrapped.Serialize()
	if err != nil {
		t.Fatalf("Serialize embedded wrapper failed: %v", err)
	}
	if !bytes.Equal(wire[8:12], []byte{0xDE, 0xAD, 0xBE, 0xEF}) {
		t.Fatalf("embedded wrapper Serialize() was bypassed: got %x, want deadbeef", wire[8:12])
	}
}

func TestTypedNilDatatypesDoNotPanic(t *testing.T) {
	testDict := newTestDictionary(dict.Base())
	var nilU32 *datatype.Unsigned32
	var nilUTF8 *datatype.UTF8String
	var nilAddr *datatype.Address

	for _, dt := range []datatype.Type{nilU32, nilUTF8, nilAddr, nil} {
		a := NewAVP(avp.OriginStateID, avp.Mbit, 0, dt)
		_ = a.Len()
		_ = a.String()
		if _, err := a.Serialize(); err == nil {
			t.Errorf("AVP.Serialize accepted typed nil %T", dt)
		}
		if err := a.SerializeTo(make([]byte, 32)); err == nil {
			t.Errorf("AVP.SerializeTo accepted typed nil %T", dt)
		}
		m := NewRequest(DeviceWatchdog, 0, testDict)
		if _, err := m.NewAVP(avp.OriginStateID, avp.Mbit, 0, dt); err == nil {
			t.Errorf("Message.NewAVP accepted typed nil %T", dt)
		}
		m.AddAVP(NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("h.example")))
		m.AddAVP(NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
		m.AddAVP(&AVP{Code: avp.OriginStateID, Flags: avp.Mbit, Data: dt})
		if err := m.Validate(); err == nil || err.ResultCode != InvalidAVPValue {
			t.Errorf("Validate(%T) = %v, want InvalidAVPValue", dt, err)
		}
		if err := m.ValidateOutgoing(); err == nil || err.ResultCode != InvalidAVPValue {
			t.Errorf("ValidateOutgoing(%T) = %v, want InvalidAVPValue", dt, err)
		}
		g := &GroupedAVP{AVP: []*AVP{{Code: avp.OriginStateID, Flags: avp.Mbit, Data: dt}}}
		_ = g.Serialize()
	}
}

func TestValidationPointerAndRawGroupedHardening(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())

	// I6: pointer forms of built-in datatypes cannot bypass reverse E-bit or UTF-8 validation.
	rc := datatype.Unsigned32(CommandUnsupported)
	ans := NewMessage(CreditControl, ProxiableFlag, 4, 1, 2, testDict)
	ans.AddAVP(NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("s1")))
	ans.AddAVP(NewAVP(avp.ResultCode, avp.Mbit, 0, &rc))
	ans.AddAVP(NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("h.example")))
	ans.AddAVP(NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	ans.AddAVP(NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
	ans.AddAVP(NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(1)))
	ans.AddAVP(NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0)))
	if err := ans.Validate(); err == nil || err.ResultCode != InvalidHDRBits {
		t.Fatalf("*Unsigned32(3001) bypassed reverse E-bit check: %v", err)
	}

	badUTF := datatype.UTF8String("\xff\xfe")
	req := NewRequest(ReAuth, 0, testDict)
	req.AddAVP(NewAVP(avp.SessionID, avp.Mbit, 0, &badUTF))
	req.AddAVP(NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("h.example")))
	req.AddAVP(NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	req.AddAVP(NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	req.AddAVP(NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity("d.example")))
	req.AddAVP(NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
	req.AddAVP(NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(0)))
	if err := req.Validate(); err == nil || err.ResultCode != InvalidAVPValue {
		t.Fatalf("*UTF8String invalid UTF-8 bypassed validation: %v", err)
	}

	// I6: datatype.Unknown for known fixed-width AVP rejected with 5014 (wrong len) or 5004 (matching len).
	dwr := NewRequest(DeviceWatchdog, 0, testDict)
	dwr.AddAVP(NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("h.example")))
	dwr.AddAVP(NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	dwr.AddAVP(NewAVP(avp.OriginStateID, avp.Mbit, 0, datatype.Unknown{1}))
	if err := dwr.ValidateOutgoing(); err == nil || err.ResultCode != InvalidAVPLength {
		t.Fatalf("1-byte Unknown for Unsigned32 = %v, want InvalidAVPLength", err)
	}
	dwr.AVP[2].Data = datatype.Unknown{0, 0, 0, 1}
	if err := dwr.ValidateOutgoing(); err == nil || err.ResultCode != InvalidAVPValue {
		t.Fatalf("4-byte Unknown for Unsigned32 = %v, want InvalidAVPValue", err)
	}

	// I7: raw datatype.Grouped must enforce outgoing flags AND decode structurally even without rules.
	badChildWire, err := (&AVP{Code: avp.OriginHost, Flags: avp.Mbit | 0x01, Data: datatype.DiameterIdentity("x.example")}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	rulelessXML := `<diameter><application id="616" name="RawGroup">
		<avp name="Open-Group" code="9616" must="M"><data type="Grouped"/></avp>
		<command code="316" name="Raw-Cmd" short="RG">
			<request><rule avp="Open-Group" required="true" max="1"/></request>
			<answer/>
		</command>
	</application></diameter>`
	rgDict := newTestDictionary(dict.Base())
	if err := rgDict.Load(strings.NewReader(rulelessXML)); err != nil {
		t.Fatal(err)
	}
	// Reserved flag bit on child inside raw datatype.Grouped must fail ValidateOutgoing.
	rgMsg := NewRequest(316, 616, rgDict)
	rgMsg.AddAVP(NewAVP(9616, avp.Mbit, 0, datatype.Grouped(badChildWire)))
	if err := rgMsg.ValidateOutgoing(); err == nil || err.ResultCode != InvalidAVPBits {
		t.Fatalf("raw datatype.Grouped with reserved child bit: err = %v, want InvalidAVPBits", err)
	}
	// Garbage 4-byte-aligned raw bytes (invalid child AVP header) must fail Validate even without member rules.
	rgMsg.AVP[0].Data = datatype.Grouped([]byte{0, 0, 0, 1, 0, 0, 0, 99})
	if err := rgMsg.Validate(); err == nil || err.ResultCode != InvalidAVPLength {
		t.Fatalf("malformed raw datatype.Grouped without rules: err = %v, want InvalidAVPLength", err)
	}
}

func TestExplicitMaxGroupedDepthReturnsErrDecodeLimit(t *testing.T) {
	testDict := newTestDictionary(dict.Base())
	testDict.SetStrict(false) // Even non-strict mode must report explicit DecodeLimits.MaxGroupedDepth.

	m := NewRequest(CapabilitiesExchange, 0, testDict)
	m.AddAVP(NewAVP(avp.ProxyInfo, avp.Mbit, 0, &GroupedAVP{
		AVP: []*AVP{
			NewAVP(avp.ProxyInfo, avp.Mbit, 0, &GroupedAVP{
				AVP: []*AVP{
					NewAVP(avp.ProxyHost, avp.Mbit, 0, datatype.DiameterIdentity("p.example")),
				},
			}),
		},
	}))
	wire, err := m.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadMessageWithLimits(bytes.NewReader(wire), testDict, DecodeLimits{MaxGroupedDepth: 1}); !errors.Is(err, ErrDecodeLimit) {
		t.Fatalf("explicit MaxGroupedDepth=1 (non-strict): err = %v, want ErrDecodeLimit", err)
	}
	if _, err := ReadMessageWithLimits(bytes.NewReader(wire), testDict, DecodeLimits{MaxGroupedDepth: 2}); err != nil {
		t.Fatalf("explicit MaxGroupedDepth=2 failed: %v", err)
	}
}

func TestPinnedSnapshotAcrossServeMuxAndLogValue(t *testing.T) {
	p := new(dict.Parser)
	xmlV1 := `<diameter><application id="0" name="Base">
		<command code="300" name="Old" short="OL">
			<request><rule avp="A" required="true"/></request>
			<answer/>
		</command>
		<avp name="A" code="9001" must="M"><data type="Unsigned32"/></avp>
	</application></diameter>`
	xmlV2 := `<diameter><application id="0" name="Base">
		<command code="300" name="New" short="NW">
			<request><rule avp="A" required="true"/></request>
			<answer/>
		</command>
		<avp name="A" code="9001" must="M"><data type="Unsigned32"/></avp>
	</application></diameter>`
	if err := p.Load(strings.NewReader(xmlV1)); err != nil {
		t.Fatal(err)
	}
	orig := NewRequest(300, 0, p)
	orig.AddAVP(NewAVP(9001, avp.Mbit, 0, datatype.Unsigned32(1)))
	wire, err := orig.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ReadMessage(bytes.NewReader(wire), p)
	if err != nil {
		t.Fatal(err)
	}

	if err := p.Replace(strings.NewReader(xmlV2)); err != nil {
		t.Fatal(err)
	}

	mux := NewServeMux()
	oldHandler := HandlerFunc(func(Conn, *Message) {})
	newHandler := HandlerFunc(func(Conn, *Message) {})
	mux.Handle("OLR", oldHandler)
	mux.Handle("NWR", newHandler)

	gotHandler, ok := mux.Handler(decoded)
	if !ok {
		t.Fatal("ServeMux.Handler did not find route for pinned v1 message")
	}
	// Verify ServeMux selected the v1 ("OLR") route rather than v2 ("NWR").
	var logCmd string
	for _, attr := range decoded.LogValue().Group() {
		if attr.Key == "command" && attr.Value.Kind() == slog.KindString {
			logCmd = attr.Value.String()
		}
	}
	if logCmd != "OLR" {
		t.Fatalf("LogValue command after Replace = %q, want OLR from pinned v1 snapshot", logCmd)
	}
	// Confirm ServeMux route matches OLR by registering only OLR on a clean mux.
	muxOldOnly := NewServeMux()
	muxOldOnly.Handle("OLR", oldHandler)
	if _, ok := muxOldOnly.Handler(decoded); !ok {
		t.Fatal("ServeMux.Handler consulted live v2 dictionary instead of pinned v1 snapshot")
	}
	// ReadMessageWithSnapshot preserves v1 snapshot even after Replace.
	redecoded, err := ReadMessageWithSnapshot(bytes.NewReader(wire), decoded.Dictionary(), decoded.DictionarySnapshot(), DecodeLimits{})
	if err != nil {
		t.Fatalf("ReadMessageWithSnapshot failed: %v", err)
	}
	if _, ok := muxOldOnly.Handler(redecoded); !ok {
		t.Fatal("ReadMessageWithSnapshot did not preserve pinned v1 snapshot")
	}
	_ = gotHandler
}

func TestReflectNamedByteSliceCyclesAndDestinationPreservation(t *testing.T) {
	testDict := newTestDictionary(dict.Base())

	// I9: named uint8 element slice ([]Octet) must not panic on Marshal or Unmarshal.
	type Octet uint8
	type Payload []Octet
	type OctetMsg struct {
		Host Payload `avp:"Origin-Host"`
	}
	om := NewRequest(DeviceWatchdog, 0, testDict)
	if err := om.Marshal(&OctetMsg{Host: Payload{'a', 'b', 'c'}}); err != nil {
		t.Fatalf("Marshal []Octet failed: %v", err)
	}
	var decodedOctet OctetMsg
	if err := om.Unmarshal(&decodedOctet); err != nil {
		t.Fatalf("Unmarshal []Octet failed: %v", err)
	}
	if string([]byte{byte(decodedOctet.Host[0]), byte(decodedOctet.Host[1]), byte(decodedOctet.Host[2])}) != "abc" {
		t.Fatalf("decoded []Octet = %v, want abc", decodedOctet.Host)
	}

	// I9: recursive destination types must return an error instead of overflowing stack.
	type Loop []Loop
	type LoopDst struct {
		Host Loop `avp:"Origin-Host"`
	}
	var loopDst LoopDst
	if err := om.Unmarshal(&loopDst); err == nil {
		t.Fatal("Unmarshal accepted recursive []Loop type")
	}
	type PtrLoop *PtrLoop
	type PtrLoopDst struct {
		Host PtrLoop `avp:"Origin-Host"`
	}
	var ptrLoopDst PtrLoopDst
	if err := om.Unmarshal(&ptrLoopDst); err == nil {
		t.Fatal("Unmarshal accepted recursive *PtrLoop type")
	}

	// I9: cyclic pointer during Marshal must return an error.
	type Cyclic struct {
		Next *Cyclic `avp:"Vendor-Specific-Application-Id"`
	}
	cyc := &Cyclic{}
	cyc.Next = cyc
	if err := NewRequest(CapabilitiesExchange, 0, testDict).Marshal(cyc); err == nil {
		t.Fatal("Marshal accepted cyclic pointer")
	}

	// I10: Unmarshal must preserve untagged fields, pre-populated optional AVP defaults,
	// and existing pointer identity.
	type GroupWithDefaults struct {
		VendorID uint32 `avp:"Vendor-Id"`
		AuthApp  uint32 `avp:"Auth-Application-Id"`
		Untagged string
	}
	type OuterDst struct {
		Inline  GroupWithDefaults  `avp:"Vendor-Specific-Application-Id"`
		Pointer *GroupWithDefaults `avp:"Vendor-Specific-Application-Id"`
	}
	existingPtr := &GroupWithDefaults{AuthApp: 99, Untagged: "keep-ptr"}
	dst := OuterDst{
		Inline:  GroupWithDefaults{AuthApp: 77, Untagged: "keep-inline"},
		Pointer: existingPtr,
	}
	gm := NewRequest(CapabilitiesExchange, 0, testDict)
	gm.AddAVP(NewAVP(avp.VendorSpecificApplicationID, avp.Mbit, 0, &GroupedAVP{
		AVP: []*AVP{
			NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(10415)),
		},
	}))
	if err := gm.Unmarshal(&dst); err != nil {
		t.Fatalf("Unmarshal into pre-populated grouped destination failed: %v", err)
	}
	if dst.Pointer != existingPtr {
		t.Fatal("Unmarshal replaced existing pointer identity")
	}
	if dst.Inline.VendorID != 10415 || dst.Inline.AuthApp != 77 || dst.Inline.Untagged != "keep-inline" {
		t.Fatalf("inline grouped destination lost pre-existing state: %+v", dst.Inline)
	}
	if dst.Pointer.VendorID != 10415 || dst.Pointer.AuthApp != 99 || dst.Pointer.Untagged != "keep-ptr" {
		t.Fatalf("pointer grouped destination lost pre-existing state: %+v", dst.Pointer)
	}

	// Self-referencing slice in Marshal must return an error without stack overflow.
	type SliceCycle struct {
		Items []any `avp:"Origin-Host"`
	}
	cycSlice := make([]any, 1)
	cycSlice[0] = cycSlice
	if err := NewRequest(DeviceWatchdog, 0, testDict).Marshal(&SliceCycle{Items: cycSlice}); err == nil {
		t.Fatal("Marshal accepted self-referencing slice")
	}
	// Acyclic overlapping sub-slice sharing backing array with different length must succeed.
	acyclic := []any{"host.example", nil}
	acyclic[1] = acyclic[:1]
	acyclicMsg := NewRequest(DeviceWatchdog, 0, testDict)
	if err := acyclicMsg.Marshal(&SliceCycle{Items: acyclic}); err != nil {
		t.Fatalf("Marshal rejected acyclic overlapping sub-slice: %v", err)
	}
	if len(acyclicMsg.AVP) != 2 {
		t.Fatalf("acyclic sub-slice marshaled %d AVPs, want 2", len(acyclicMsg.AVP))
	}
}

func TestIPv4NetParseIPCyclicGroupPointerDatatypesAndStringTypedNil(t *testing.T) {
	testDict := newTestDictionary(dict.Base())

	// 1. net.ParseIP("192.0.2.1") returns a 16-byte IPv4-mapped net.IP; datatype.IPv4 must serialize to 4 bytes.
	v4 := NewAVP(avp.HostIPAddress, avp.Mbit, 0, datatype.IPv4(net.ParseIP("192.0.2.1")))
	v4Wire, err := v4.Serialize()
	if err != nil {
		t.Fatalf("IPv4(net.ParseIP) Serialize failed: %v", err)
	}
	if len(v4Wire) != 12 || !bytes.Equal(v4Wire[8:12], []byte{192, 0, 2, 1}) {
		t.Fatalf("IPv4(net.ParseIP) wire = %x, want 4-byte 192.0.2.1 payload", v4Wire)
	}
	v4Buf := make([]byte, len(v4Wire))
	if err := v4.SerializeTo(v4Buf); err != nil || !bytes.Equal(v4Buf, v4Wire) {
		t.Fatalf("IPv4(net.ParseIP) SerializeTo = (%x, %v)", v4Buf, err)
	}
	v6 := NewAVP(avp.HostIPAddress, avp.Mbit, 0, datatype.IPv6(net.ParseIP("192.0.2.1")))
	v6Wire, err := v6.Serialize()
	if err != nil || len(v6Wire) != 24 {
		t.Fatalf("IPv6(net.ParseIP) Serialize = (%d bytes, %v), want 24 bytes", len(v6Wire), err)
	}

	// 2. Cyclic *GroupedAVP must fail cleanly without stack overflow in Serialize, SerializeTo, Message.Serialize.
	cycGroup := &GroupedAVP{}
	cycAVP := &AVP{Code: avp.ProxyInfo, Flags: avp.Mbit, Data: cycGroup}
	cycGroup.AVP = []*AVP{cycAVP}
	if _, err := cycAVP.Serialize(); err == nil {
		t.Fatal("AVP.Serialize accepted cyclic GroupedAVP")
	}
	if err := cycAVP.SerializeTo(make([]byte, 64)); err == nil {
		t.Fatal("AVP.SerializeTo accepted cyclic GroupedAVP")
	}
	cycMsg := NewRequest(CapabilitiesExchange, 0, testDict)
	cycMsg.AVP = []*AVP{cycAVP}
	if _, err := cycMsg.Serialize(); err == nil {
		t.Fatal("Message.Serialize accepted cyclic GroupedAVP")
	}
	if err := cycMsg.SerializeTo(make([]byte, 128)); err == nil {
		t.Fatal("Message.SerializeTo accepted cyclic GroupedAVP")
	}

	// 3. Pointer forms of Time, Grouped, IPv4 must still undergo checked serialization.
	badTime := datatype.Time(datatype.MinTime.Add(-time.Second))
	badGroup := datatype.Grouped([]byte{1, 2, 3})
	badV4 := datatype.IPv4([]byte{1, 2})
	for _, dt := range []datatype.Type{&badTime, &badGroup, &badV4} {
		a := NewAVP(avp.OriginHost, avp.Mbit, 0, dt)
		if _, err := a.Serialize(); err == nil {
			t.Errorf("AVP.Serialize accepted invalid pointer %T", dt)
		}
		if err := a.SerializeTo(make([]byte, 64)); err == nil {
			t.Errorf("AVP.SerializeTo accepted invalid pointer %T", dt)
		}
	}

	// 4. Message.String and PrettyDump must not panic on typed nil datatype pointers (known, unknown, grouped).
	var nilU32 *datatype.Unsigned32
	m := NewRequest(DeviceWatchdog, 0, testDict)
	m.AVP = []*AVP{
		{Code: avp.OriginStateID, Flags: avp.Mbit, Data: nilU32},
		{Code: 999999, Flags: 0, Data: nilU32},
		{Code: avp.ProxyInfo, Flags: avp.Mbit, Data: &GroupedAVP{
			AVP: []*AVP{{Code: avp.OriginStateID, Flags: avp.Mbit, Data: nilU32}},
		}},
	}
	_ = m.String()
	_ = m.PrettyDump()

	// 5. Non-comparable custom struct datatype and NaN float custom datatype must not panic or recurse infinitely.
	nc := NewAVP(avp.HostIPAddress, avp.Mbit, 0, nonComparableCustomIPv4{IPv4: datatype.IPv4(net.ParseIP("192.0.2.1"))})
	if b, err := nc.Serialize(); err != nil || len(b) != 12 {
		t.Fatalf("non-comparable custom IPv4 Serialize = (%d, %v)", len(b), err)
	}
	if err := nc.SerializeTo(make([]byte, 12)); err != nil {
		t.Fatalf("non-comparable custom IPv4 SerializeTo failed: %v", err)
	}
	nanAVP := NewAVP(avp.OriginStateID, avp.Mbit, 0, nanCustomFloat64{Float64: datatype.Float64(math.NaN())})
	if b, err := nanAVP.Serialize(); err != nil || len(b) != 16 {
		t.Fatalf("NaN custom Float64 Serialize = (%d, %v)", len(b), err)
	}
	if err := nanAVP.SerializeTo(make([]byte, 16)); err != nil {
		t.Fatalf("NaN custom Float64 SerializeTo failed: %v", err)
	}
}

func TestNewRequestPinsCommandAndAVPs(t *testing.T) {
	_, p := validationFixture(t)
	first := p.Snapshot()
	request := NewRequest(999, 0, p)
	next := strings.NewReplacer("Fixed", "Renamed", `proxiable="true"`, `proxiable="false"`).Replace(validationDictionary)
	done := make(chan error, 1)
	go func() {
		for range 20 {
			if err := p.Replace(strings.NewReader(next)); err != nil {
				done <- err
				return
			}
			if err := p.Replace(strings.NewReader(validationDictionary)); err != nil {
				done <- err
				return
			}
		}
		done <- p.Replace(strings.NewReader(next))
	}()
	for range 100 {
		m := NewRequest(999, 0, p)
		command, err := m.DictionarySnapshot().FindCommand(0, 999)
		if err != nil || command.Request.Proxiable == nil || *command.Request.Proxiable != (m.Header.CommandFlags&ProxiableFlag != 0) {
			t.Fatalf("request flags %#x disagree with pinned command %v: %v", m.Header.CommandFlags, command, err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if request.DictionarySnapshot() != first || request.Header.CommandFlags != RequestFlag|ProxiableFlag {
		t.Fatal("request lost its initial dictionary or P bit")
	}
	if _, err := request.NewAVPByName("Fixed", avp.Mbit, datatype.Unsigned32(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := request.FindAVPByName("Fixed"); err != nil {
		t.Fatal(err)
	}
	fields := struct {
		Fixed    uint32 `avp:"Fixed"`
		Required uint32 `avp:"Required"`
	}{1, 2}
	if err := request.Marshal(&fields); err != nil {
		t.Fatal(err)
	}
	if err := request.Validate(); err != nil {
		t.Fatal(err)
	}
	clone, err := request.CloneWithSnapshot(nil)
	if err != nil {
		t.Fatal(err)
	}
	if clone.DictionarySnapshot() != first || request.Answer(0).DictionarySnapshot() != first {
		t.Fatal("clone or answer changed revision")
	}
	fresh := NewRequest(999, 0, p)
	if fresh.DictionarySnapshot() != p.Snapshot() || fresh.Header.CommandFlags != RequestFlag {
		t.Fatal("new request missed replacement")
	}
}

func TestMessageCheckedScalarSerialization(t *testing.T) {
	badTime := datatype.Time(datatype.MaxTime.Add(time.Second))
	badIP := datatype.IPv4{192, 0, 2}
	badAddress := datatype.Address{Family: 65535}
	for _, value := range []datatype.Type{badTime, &badTime, badIP, &badIP, badAddress, &badAddress} {
		a := NewAVP(1, 0, 0, value)
		if _, err := a.Serialize(); err == nil {
			t.Errorf("AVP.Serialize accepted %T", value)
		}
		m := NewRequest(DeviceWatchdog, 0, nil)
		m.AddAVP(NewAVP(avp.ProxyInfo, avp.Mbit, 0, &GroupedAVP{AVP: []*AVP{a}}))
		if _, err := m.Answer(Success).Serialize(); err == nil {
			t.Errorf("Proxy-Info echo silently encoded invalid %T", value)
		}
		if _, err := m.Serialize(); err == nil {
			t.Errorf("Serialize accepted %T", value)
		}
		dst := bytes.Repeat([]byte{0xaa}, m.Len())
		before := bytes.Clone(dst)
		if err := m.SerializeTo(dst); err == nil || !bytes.Equal(dst, before) {
			t.Errorf("SerializeTo accepted %T or changed its destination", value)
		}
		var w bytes.Buffer
		if _, err := m.WriteTo(&w); err == nil || w.Len() != 0 {
			t.Errorf("WriteTo accepted %T or wrote invalid data", value)
		}
	}
}

func TestOutgoingVersion(t *testing.T) {
	m := NewRequest(DeviceWatchdog, 0, nil)
	m.AddAVP(NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example")))
	m.AddAVP(NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	if err := m.ValidateOutgoing(); err != nil {
		t.Fatal(err)
	}
	for _, v := range []uint8{0, 2, 255} {
		m.Header.Version = v
		if err := m.ValidateOutgoing(); err == nil || err.ResultCode != UnsupportedVersion {
			t.Fatalf("version %d: %v", v, err)
		}
		dst := bytes.Repeat([]byte{0xaa}, m.Len())
		before := bytes.Clone(dst)
		_, serialize := m.Serialize()
		_, appendErr := m.AppendTo(dst[:0])
		_, writeErr := m.WriteTo(io.Discard)
		for _, err := range []error{m.Header.SerializeToChecked(dst), m.SerializeTo(dst), serialize, appendErr, writeErr} {
			var protocolErr *MessageError
			if !errors.As(err, &protocolErr) || protocolErr.ResultCode != UnsupportedVersion {
				t.Fatalf("version %d: %v", v, err)
			}
		}
		if !bytes.Equal(dst, before) || m.Header.Serialize()[0] != v {
			t.Fatal("checked write mutated destination or raw header lost version")
		}
	}
}

func TestDeleteMutatedAVPRecomputesLength(t *testing.T) {
	m := NewRequest(DeviceWatchdog, 0, nil)
	drop := NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("a"))
	keep := NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("b"))
	m.AddAVP(drop)
	m.AddAVP(keep)
	drop.Data = datatype.DiameterIdentity(strings.Repeat("x", 1024))
	keep.Data = datatype.DiameterIdentity("example.net")
	if n := m.DeleteAVP(avp.OriginHost, 0); n != 1 || m.Header.MessageLength != uint32(HeaderLength+keep.Len()) {
		t.Fatalf("deleted %d, cached length %d, want %d", n, m.Header.MessageLength, m.Len())
	}
}

func TestStringDecodersOwnInput(t *testing.T) {
	const text = "aaa://peer.example.net"
	for _, id := range []datatype.TypeID{datatype.OctetStringType, datatype.UTF8StringType, datatype.DiameterIdentityType, datatype.DiameterURIType} {
		input := []byte(text)
		value, err := datatype.Decode(id, input)
		if err != nil {
			t.Fatal(err)
		}
		clear(input)
		if string(value.Serialize()) != text {
			t.Errorf("%s retained the pooled input", datatype.TypeName(id))
		}
	}
}

func nestedSerializationMessage(depth int) (*Message, *GroupedAVP) {
	m := NewRequest(DeviceWatchdog, 0, nil)
	leaf := &GroupedAVP{}
	group := leaf
	for range depth - 1 {
		group = &GroupedAVP{AVP: []*AVP{{Code: avp.ProxyInfo, Data: group}}}
	}
	m.AddAVP(NewAVP(avp.ProxyInfo, avp.Mbit, 0, group))
	return m, leaf
}

func TestDeepGroupedSerialization(t *testing.T) {
	const depth = 1000
	m, leaf := nestedSerializationMessage(depth)
	root := m.AVP[0]
	// Revisit the same subtree after unwinding the entire first path.
	m.AddAVP(root)
	want := HeaderLength + 2*depth*8
	if n, err := m.SerializedLength(); err != nil || n != want {
		t.Fatalf("shared length = %d, %v, want %d", n, err, want)
	}
	dst := make([]byte, want)
	if err := m.SerializeTo(dst); err != nil {
		t.Fatal(err)
	}
	wire, err := m.Serialize()
	if err != nil || !bytes.Equal(dst, wire) {
		t.Fatalf("shared serialization mismatch: %v", err)
	}
	for _, back := range []*AVP{root, {Code: avp.ProxyInfo, Data: leaf}} {
		leaf.AVP = []*AVP{back}
		if _, err := m.SerializedLength(); err == nil || !strings.Contains(err.Error(), "cyclic") {
			t.Fatalf("length accepted cycle: %v", err)
		}
		if err := m.SerializeTo(dst); err == nil || !strings.Contains(err.Error(), "cyclic") || !bytes.Equal(dst, wire) {
			t.Fatalf("checked serialization failed to reject cycle before writing: %v", err)
		}
	}
}
