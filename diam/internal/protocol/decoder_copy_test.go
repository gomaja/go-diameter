package protocol

import (
	"bytes"
	"testing"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/internal/base"
)

type copiedValue struct{ datatype.Unknown }

func (copiedValue) Type() datatype.TypeID { return datatype.OctetStringType }

func TestPinnedDecoderCopies(t *testing.T) {
	t.Parallel()
	p, err := dict.New(dict.Base())
	if err != nil {
		t.Fatal(err)
	}
	key := dict.AVPKey{Code: avp.ProxyState}
	if err := p.RegisterAVPDecoder(key, func(b []byte) (datatype.Type, error) { return copiedValue{bytes.Clone(b)}, nil }); err != nil {
		t.Fatal(err)
	}
	m := diam.NewRequest(diam.CapabilitiesExchange, 0, p)
	child := diam.NewAVP(avp.ProxyState, 0, 0, datatype.OctetString("test"))
	m.AddAVP(diam.NewAVP(avp.ProxyInfo, 0, 0, &diam.GroupedAVP{AVP: []*diam.AVP{child}}))
	wire, err := m.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	m, err = diam.ReadMessage(bytes.NewReader(wire), p)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.RegisterAVPDecoder(key, datatype.DecodeOctetString); err != nil {
		t.Fatal(err)
	}
	held := copyMessage(m)
	if held.DictionarySnapshot() != m.DictionarySnapshot() {
		t.Fatal("lost pinned snapshot")
	}
	for _, a := range []*diam.AVP{held.AVP[0], base.CloneAVP(m.AVP[0]), m.Answer(0).AVP[0]} {
		v, ok := a.Data.(*diam.GroupedAVP).AVP[0].Data.(copiedValue)
		if !ok || string(v.Unknown) != "test" {
			t.Fatalf("lost override: %v", a)
		}
		v.Unknown[0] = 'X'
	}
	if string(m.AVP[0].Data.(*diam.GroupedAVP).AVP[0].Data.Serialize()) != "test" {
		t.Fatal("aliased original")
	}
}
