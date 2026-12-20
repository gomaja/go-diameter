package peer

import (
	"testing"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
)

func TestPinnedDecoderCloneRequest(t *testing.T) {
	t.Parallel()
	p, err := dict.New(dict.Base())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.RegisterDecoder(datatype.Unsigned32Type, datatype.DecodeInteger32); err != nil {
		t.Fatal(err)
	}
	manager := &Manager{dictSnapshot: p.Snapshot()}
	manager.cfg.Settings.Dict = p
	if err := p.SetDecoders(datatype.BuiltinDecoders()); err != nil {
		t.Fatal(err)
	}
	m := diam.NewRequest(diam.CapabilitiesExchange, 0, p)
	m.AddAVP(diam.NewAVP(avp.VendorID, 0, 0, datatype.Unsigned32(7)))
	for range 2 {
		m, err = manager.cloneRequest(m)
		if err != nil {
			t.Fatal(err)
		}
		if m.DictionarySnapshot() != manager.dictSnapshot || m.AVP[0].Data != datatype.Integer32(7) {
			t.Fatal("clone lost negotiated decoder")
		}
	}
}
