package diam

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
)

type profileValue struct {
	datatype.OctetString
	id datatype.TypeID
}

func (v profileValue) Type() datatype.TypeID { return v.id }

func TestPinnedDecoderProfile(t *testing.T) {
	t.Parallel()
	const xml = `<diameter><application id="0">
 <command code="257" name="Example" short="EX"><request><rule avp="Proxy-Info"/></request><answer/></command>
 <avp code="284" name="Proxy-Info"><data type="Grouped"/></avp>
 <avp code="33" name="Proxy-State"><data type="%s"/></avp>
 </application></diameter>`
	p := new(dict.Parser)
	profiles := make([]dict.Update, 2)
	for i, name := range []string{"FirstCodec", "SecondCodec"} {
		id := datatype.TypeID(100 + i)
		r, err := datatype.BuiltinDecoders().WithType(id, name, func(b []byte) (datatype.Type, error) {
			return profileValue{datatype.OctetString(b), id}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		profiles[i].Decoders = r
	}
	reload := func(i int) error {
		u := profiles[i]
		name, _ := u.Decoders.TypeName(datatype.TypeID(100 + i))
		u.Files = []io.Reader{strings.NewReader(fmt.Sprintf(xml, name))}
		return p.ReplaceProfile(u)
	}
	if err := reload(0); err != nil {
		t.Fatal(err)
	}
	leaf := rawAVP(avp.ProxyState, []byte("test"))
	wire := testFramedMessage(t, RequestFlag, rawAVP(avp.ProxyInfo, append(leaf, rawAVP(avp.ProxyInfo, leaf)...)))
	check := func(m *Message) error {
		s := m.DictionarySnapshot()
		d, err := s.FindAVP(0, avp.ProxyState, 0)
		if err != nil {
			return err
		}
		g := m.AVP[0].Data.(*GroupedAVP)
		nested := g.AVP[1].Data.(*GroupedAVP)
		for _, a := range []*AVP{g.AVP[0], nested.AVP[0]} {
			v, ok := a.Data.(profileValue)
			if !ok || v.Type() != d.Data.Type || string(v.OctetString) != "test" {
				return fmt.Errorf("mixed profile: %T %v, want %s", a.Data, a.Data, d.Data.TypeName)
			}
		}
		if !strings.Contains(m.PrettyDump(), d.Data.TypeName) {
			return fmt.Errorf("missing %s in dump", d.Data.TypeName)
		}
		return nil
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 4 {
		wg.Go(func() {
			<-start
			for range 100 {
				m, err := ReadMessage(bytes.NewReader(wire), p)
				if err != nil {
					t.Error(err)
					return
				}
				a := m.Answer(0)
				if a.DictionarySnapshot() != m.DictionarySnapshot() {
					t.Error("answer changed profile")
					return
				}
				for _, message := range []*Message{m, a} {
					if err := check(message); err != nil {
						t.Error(err)
						return
					}
				}
			}
		})
	}
	close(start)
	for i := range 100 {
		if err := reload(i % 2); err != nil {
			t.Error(err)
			break
		}
	}
	wg.Wait()
}
