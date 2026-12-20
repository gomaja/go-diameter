package diam

import (
	"bytes"
	"testing"

	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"
)

func BenchmarkReadMessageParallel(b *testing.B) {
	testDict := newTestDictionary(creditcontrol.Dictionary())

	b.RunParallel(func(pb *testing.PB) {
		reader := bytes.NewReader(testMessage)
		for pb.Next() {
			if _, err := ReadMessage(reader, testDict); err != nil {
				b.Error(err)
				return
			}
			reader.Reset(testMessage)
		}
	})
}

func BenchmarkReadMessageAVPOverride(b *testing.B) {
	p := newTestDictionary(creditcontrol.Dictionary())
	if err := p.RegisterAVPDecoder(dict.AVPKey{Code: avp.OriginHost}, datatype.DecodeDiameterIdentity); err != nil {
		b.Fatal(err)
	}
	reader := bytes.NewReader(testMessage)
	snapshot := p.Snapshot()
	b.ReportAllocs()
	for b.Loop() {
		reader.Reset(testMessage)
		if _, err := ReadMessageWithSnapshot(reader, p, snapshot, DecodeLimits{}); err != nil {
			b.Fatal(err)
		}
	}
}
