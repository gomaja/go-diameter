package peer

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
)

func cloneFixture() (*Manager, *diam.Message) {
	msg := outboundRequest("peer.example.net", "example.net")
	m := &Manager{dictSnapshot: msg.DictionarySnapshot()}
	m.cfg.Settings.Dict = msg.Dictionary()
	msg.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("local.example.net;1;2")))
	msg.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
	msg.AddAVP(diam.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(1)))
	msg.AddAVP(diam.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0)))
	msg.AddAVP(diam.NewAVP(avp.SubscriptionID, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.SubscriptionIDType, avp.Mbit, 0, datatype.Enumerated(3)),
		diam.NewAVP(avp.SubscriptionIDData, avp.Mbit, 0, datatype.UTF8String("test@example.net")),
	}}))
	return m, msg
}

func cloneWire(t testing.TB, msg *diam.Message) []byte {
	t.Helper()
	wire, err := msg.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestCloneMessageWireAndOwnership(t *testing.T) {
	m, msg := cloneFixture()
	// Define dictionary AVPs for every built-in datatype so structural cloning
	// exercises the fast path directly; code 900000 stays intentionally unknown.
	const cloneTestXML = `<?xml version="1.0" encoding="UTF-8"?>
<diameter>
  <application id="4" type="auth" name="CreditControl">
    <vendor id="1234" name="TestVendor"/>
    <avp name="Clone-Address" code="900001" vendor-id="1234"><data type="Address"/></avp>
    <avp name="Clone-Identity" code="900002" vendor-id="1234"><data type="DiameterIdentity"/></avp>
    <avp name="Clone-URI" code="900003" vendor-id="1234"><data type="DiameterURI"/></avp>
    <avp name="Clone-Enumerated" code="900004" vendor-id="1234"><data type="Enumerated"/></avp>
    <avp name="Clone-Float32" code="900005" vendor-id="1234"><data type="Float32"/></avp>
    <avp name="Clone-Float64" code="900006" vendor-id="1234"><data type="Float64"/></avp>
    <avp name="Clone-Grouped" code="900007" vendor-id="1234"><data type="Grouped"><rule avp="Vendor-Id"/></data></avp>
    <avp name="Clone-IPFilterRule" code="900008" vendor-id="1234"><data type="IPFilterRule"/></avp>
    <avp name="Clone-IPv4" code="900009" vendor-id="1234"><data type="IPv4"/></avp>
    <avp name="Clone-Integer32" code="900010" vendor-id="1234"><data type="Integer32"/></avp>
    <avp name="Clone-Integer64" code="900011" vendor-id="1234"><data type="Integer64"/></avp>
    <avp name="Clone-OctetString" code="900012" vendor-id="1234"><data type="OctetString"/></avp>
    <avp name="Clone-QoSFilterRule" code="900013" vendor-id="1234"><data type="QoSFilterRule"/></avp>
    <avp name="Clone-Time" code="900014" vendor-id="1234"><data type="Time"/></avp>
    <avp name="Clone-UTF8String" code="900015" vendor-id="1234"><data type="UTF8String"/></avp>
    <avp name="Clone-Unsigned32" code="900016" vendor-id="1234"><data type="Unsigned32"/></avp>
    <avp name="Clone-Unsigned64" code="900017" vendor-id="1234"><data type="Unsigned64"/></avp>
    <avp name="Clone-IPv6" code="900018" vendor-id="1234"><data type="IPv6"/></avp>
  </application>
</diameter>`
	if err := m.cfg.Settings.Dict.Load(strings.NewReader(cloneTestXML)); err != nil {
		t.Fatal(err)
	}
	m.dictSnapshot = m.cfg.Settings.Dict.Snapshot()
	groupedWire, err := diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(7)).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	integer := datatype.Integer32(-123)
	data := []datatype.Type{
		datatype.Unknown{1, 2, 3}, datatype.Address{Family: datatype.AddressFamilyIPv4, Value: []byte{192, 0, 2, 1}},
		datatype.DiameterIdentity("test.example"), datatype.DiameterURI("aaa://test.example"),
		datatype.Enumerated(4), datatype.Float32(-1.25), datatype.Float64(1.75), datatype.Grouped(groupedWire),
		datatype.IPFilterRule("permit in ip from any to any"), datatype.IPv4{192, 0, 2, 2},
		&integer, datatype.Integer64(-456), datatype.OctetString("a\x00b"), datatype.QoSFilterRule("permit"),
		datatype.Time(time.Unix(1700000000, 0)), datatype.UTF8String("π"), datatype.Unsigned32(123),
		datatype.Unsigned64(1 << 63), datatype.IPv6(net.ParseIP("2001:db8::1")),
	}
	group := &diam.GroupedAVP{}
	for i, d := range data {
		group.AVP = append(group.AVP, diam.NewAVP(uint32(900000+i), avp.Mbit|avp.Vbit, 1234, d))
	}
	outer := &diam.GroupedAVP{AVP: []*diam.AVP{diam.NewAVP(avp.VendorSpecificApplicationID, avp.Mbit, 0, group)}}
	msg.AddAVP(diam.NewAVP(avp.VendorSpecificApplicationID, avp.Mbit, 0, outer))
	msg.Header.MessageLength = 20
	msg.DecodeErr = errors.New("retained diagnostic")
	want := cloneWire(t, msg)
	got, err := m.cloneRequest(msg)
	if err != nil {
		t.Fatal(err)
	}
	if got.Header == msg.Header || got.DictionarySnapshot() != m.dictSnapshot || got.Dictionary() != msg.Dictionary() ||
		!errors.Is(got.DecodeErr, msg.DecodeErr) || int(got.Header.MessageLength) != len(want) || !bytes.Equal(cloneWire(t, got), want) {
		t.Fatal("wire, header, decoder or diagnostic changed")
	}
	copied := got.AVP[len(got.AVP)-1].Data.(*diam.GroupedAVP).AVP[0].Data.(*diam.GroupedAVP)
	for i, child := range group.AVP {
		wantType := child.Data.Type()
		if _, isRawGrouped := child.Data.(datatype.Grouped); isRawGrouped {
			wantType = diam.GroupedAVPType
		}
		if copied.AVP[i] == child || copied.AVP[i].Data.Type() != wantType {
			t.Fatalf("index %d: got type %v, want %v", i, copied.AVP[i].Data.Type(), wantType)
		}
		switch v := child.Data.(type) {
		case datatype.Address:
			v.Value[0]++
		case datatype.Unknown:
			v[0]++
		case datatype.Grouped:
			v[0]++
		case datatype.IPv4:
			v[0]++
		case datatype.IPv6:
			v[0]++
		}
		child.Code++
	}
	integer++
	msg.Header.HopByHopID++
	outer.AVP[0] = nil
	if !bytes.Equal(cloneWire(t, got), want) {
		t.Fatal("clone aliases caller memory")
	}
	round, err := diam.ReadMessageWithSnapshot(bytes.NewReader(want), got.Dictionary(), m.dictSnapshot, diam.DecodeLimits{})
	if err != nil || !bytes.Equal(cloneWire(t, round), want) {
		t.Fatalf("round trip: %v", err)
	}
}

func TestCloneMessageDecodeError(t *testing.T) {
	p := newTestDictionary(dict.Base())
	p.SetStrict(false)
	msg := diam.NewRequest(diam.CapabilitiesExchange, 0, p)
	msg.AddAVP(diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unknown{7}))
	wire := cloneWire(t, msg)
	decoded, err := diam.ReadMessage(bytes.NewReader(wire), p)
	if err != nil || decoded.DecodeErr == nil {
		t.Fatalf("malformed fixture: %v", err)
	}
	got, err := decoded.CloneWithSnapshot(nil)
	if err != nil || got.DecodeErr == nil || got.DecodeErr.Error() != decoded.DecodeErr.Error() || !bytes.Equal(cloneWire(t, got), wire) {
		t.Fatalf("lost decode error or raw bytes: %v", err)
	}
	decoded.AVP[0].Data.(datatype.Unknown)[0]++
	if !bytes.Equal(cloneWire(t, got), wire) {
		t.Fatal("aliased malformed value")
	}
	p.SetStrict(true)
	var me *diam.MessageError
	if _, err = msg.CloneWithSnapshot(p.Snapshot()); !errors.As(err, &me) || me.FailedAVP == nil {
		t.Fatalf("strict clone: %v", err)
	}
}

func TestCloneMessageRejectsInvalidInput(t *testing.T) {
	m, msg := cloneFixture()
	g := &diam.GroupedAVP{}
	a := diam.NewAVP(avp.SubscriptionID, 0, 0, g)
	msg.AddAVP(a)
	g.AVP = []*diam.AVP{a}
	if _, err := m.cloneRequest(msg); err == nil {
		t.Fatal("cycle")
	}
	g.AVP = nil
	a.Data = datatype.IPv4{1}
	if _, err := m.cloneRequest(msg); err == nil {
		t.Fatal("invalid IPv4")
	}
}

func BenchmarkCloneMessage(b *testing.B) {
	m, msg := cloneFixture()
	b.Run("Structural", func(b *testing.B) {
		for b.Loop() {
			if _, err := m.cloneRequest(msg); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("SerializeDecode", func(b *testing.B) {
		for b.Loop() {
			wire, err := msg.Serialize()
			if err != nil {
				b.Fatal(err)
			}
			if _, err = diam.ReadMessageWithSnapshot(bytes.NewReader(wire), msg.Dictionary(), m.dictSnapshot, diam.DecodeLimits{}); err != nil {
				b.Fatal(err)
			}
		}
	})
}
