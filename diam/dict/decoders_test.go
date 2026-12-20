package dict_test

import (
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
)

func constant(n datatype.Unsigned32) datatype.DecoderFunc {
	return func([]byte) (datatype.Type, error) { return n, nil }
}

func TestIndependentDecoderRegistries(t *testing.T) {
	for i := 1; i <= 8; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			p := newTestParser(t, dict.Base())
			before := p.Snapshot()
			want := datatype.Unsigned32(i)
			if err := p.RegisterDecoder(datatype.Unsigned32Type, constant(want)); err != nil {
				t.Fatal(err)
			}
			for range 500 {
				got, err := p.Snapshot().Decode(datatype.Unsigned32Type, nil)
				if err != nil || got != want {
					t.Fatal(got, err)
				}
			}
			if _, err := before.Decode(datatype.Unsigned32Type, nil); err == nil {
				t.Fatal("previous registry changed")
			}
		})
	}
}

func TestDecoderProfileTransactions(t *testing.T) {
	t.Parallel()
	const xml = `<diameter><application id="0"><avp name="Count" code="123"><data type="Counter"/></avp></application></diameter>`
	p := new(dict.Parser)
	if err := p.RegisterType(100, "Counter", constant(7)); err != nil {
		t.Fatal(err)
	}
	if err := p.Load(strings.NewReader(xml)); err != nil {
		t.Fatal(err)
	}
	p.SetStrict(false)
	p.SetMaxGroupedDepth(3)
	if err := p.Replace(strings.NewReader(xml)); err != nil {
		t.Fatal(err)
	}
	before := p.Snapshot()
	other, err := datatype.BuiltinDecoders().WithType(101, "Counter", constant(8))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []datatype.DecoderRegistry{{}, other} {
		if err := p.SetDecoders(r); err == nil {
			t.Fatal("dropped a referenced ID")
		}
		requireUnchanged(t, p, before)
	}
	for _, u := range []dict.Update{
		{Files: []io.Reader{strings.NewReader(xml)}},
		{Decoders: other, Files: []io.Reader{strings.NewReader(xml), strings.NewReader("<")}},
	} {
		if err := p.ReplaceProfile(u); err == nil {
			t.Fatal("invalid update published")
		}
		requireUnchanged(t, p, before)
	}
	if err := p.ReplaceProfile(dict.Update{Decoders: other, Files: []io.Reader{strings.NewReader(xml)}}); err != nil {
		t.Fatal(err)
	}
	if p.Version() != before.Version()+1 || p.Strict() || p.MaxGroupedDepth() != 3 {
		t.Fatal("lost policy or wrong version")
	}
	a, err := p.FindAVP(0, 123, 0)
	if err != nil || a.Data.Type != 101 {
		t.Fatal(a, err)
	}
	mustRegister(t, p, 0, vendorAVP("Custom", 999, "Counter"))
	before = p.Snapshot()
	if err := p.ReplaceProfile(dict.Update{}); err == nil {
		t.Fatal("lost registered binding")
	}
	requireUnchanged(t, p, before)
}

func TestExactAVPDecoder(t *testing.T) {
	t.Parallel()
	p := newTestParser(t, dict.Base())
	mustRegister(t, p, 0, vendorAVP("Vendor-Counter", 266, "Unsigned32"))
	key := dict.AVPKey{Code: 266}
	check := func(s *dict.Snapshot, app, vendor uint32, want datatype.Unsigned32) {
		t.Helper()
		a, err := s.FindAVP(app, 266, vendor)
		if err != nil {
			t.Fatal(err)
		}
		got, err := s.DecodeAVP(a, []byte{0, 0, 0, 1})
		if err != nil || got != want {
			t.Fatal(app, vendor, got, err)
		}
	}
	before := p.Snapshot()
	for _, err := range []error{
		p.RegisterAVPDecoder(key, nil),
		p.RegisterAVPDecoder(dict.AVPKey{Code: 284}, constant(2)),
		p.RegisterAVPDecoder(dict.AVPKey{Code: 99999}, constant(2)),
		p.RegisterDecoder(datatype.GroupedType, constant(2)),
	} {
		if err == nil {
			t.Fatal("invalid override")
		}
	}
	requireUnchanged(t, p, before)
	if err := p.RegisterAVPDecoder(key, constant(3)); err != nil {
		t.Fatal(err)
	}
	if err := p.RegisterDecoder(datatype.Unsigned32Type, constant(2)); err != nil {
		t.Fatal(err)
	}
	check(before, 0, 0, 1)
	check(p.Snapshot(), 0, 0, 3)
	check(p.Snapshot(), 0, testVendor, 2)
	check(p.Snapshot(), 111, 0, 2)
	key.ApplicationID = 111
	if err := p.RegisterAVPDecoder(key, constant(4)); err != nil {
		t.Fatal(err)
	}
	check(p.Snapshot(), 111, 0, 4)
	check(p.Snapshot(), 222, 0, 2)
	check(p.Snapshot(), 0, 0, 3)
}

func TestDecoderProfileReaderOutsideLock(t *testing.T) {
	t.Parallel()
	p, err := dict.NewParserWithDecoders(datatype.BuiltinDecoders(), "base.xml")
	if err != nil {
		t.Fatal(err)
	}
	reader := &profileReader{Reader: strings.NewReader("<diameter/>"), beforeRead: func() { p.SetMaxGroupedDepth(5) }}
	if err := p.ReplaceProfile(dict.Update{Files: []io.Reader{reader}}); err != nil {
		t.Fatal(err)
	}
	if p.MaxGroupedDepth() != 5 {
		t.Fatal("writer during XML read was lost")
	}
}

type profileReader struct {
	io.Reader
	beforeRead func()
}

func (r *profileReader) Read(b []byte) (int, error) {
	r.beforeRead()
	return r.Reader.Read(b)
}
