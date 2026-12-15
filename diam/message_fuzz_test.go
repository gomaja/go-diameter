// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package diam

import (
	"bytes"
	"errors"
	"testing"

	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"

	"github.com/gomaja/go-diameter/diam/avp"

	"github.com/gomaja/go-diameter/diam/dict"
)

var malformedAVPMessages = []struct {
	name string
	wire []byte
}{
	{
		name: "truncated AVP header",
		wire: []byte{
			0x01, 0x00, 0x00, 0x18,
			0x80, 0x00, 0x01, 0x01,
			0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x01,
			0x00, 0x00, 0x00, 0x01,
			0x00, 0x00, 0x01, 0x0a,
		},
	},
	{
		name: "AVP length exceeds body",
		wire: []byte{
			0x01, 0x00, 0x00, 0x1c,
			0x80, 0x00, 0x01, 0x01,
			0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x01,
			0x00, 0x00, 0x00, 0x01,
			0x00, 0x00, 0x01, 0x0a,
			0x00, 0x00, 0x00, 0x09,
		},
	},
	{
		name: "zero AVP length",
		wire: []byte{
			0x01, 0x00, 0x00, 0x1c,
			0x80, 0x00, 0x01, 0x01,
			0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x01,
			0x00, 0x00, 0x00, 0x01,
			0x00, 0x00, 0x01, 0x0a,
			0x00, 0x00, 0x00, 0x00,
		},
	},
	{
		name: "short vendor header",
		wire: []byte{
			0x01, 0x00, 0x00, 0x1c,
			0x80, 0x00, 0x01, 0x01,
			0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x01,
			0x00, 0x00, 0x00, 0x01,
			0x00, 0x00, 0x00, 0x01,
			0x80, 0x00, 0x00, 0x08,
		},
	},
	{
		name: "grouped child missing padding",
		wire: []byte{
			0x01, 0x00, 0x00, 0x28,
			0x80, 0x00, 0x01, 0x01,
			0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x01,
			0x00, 0x00, 0x00, 0x01,
			0x00, 0x00, 0x01, 0x04,
			0x40, 0x00, 0x00, 0x11,
			0x00, 0x00, 0x01, 0x08,
			0x40, 0x00, 0x00, 0x09,
			'x', 0x00, 0x00, 0x00,
		},
	},
}

func TestReadMessageRejectsMalformedAVPFraming(t *testing.T) {
	testDict := newTestDictionary(dict.Base())

	permissive := newTestDictionary(dict.Base())
	permissive.SetStrict(false)
	parsers := []struct {
		name       string
		dictionary *dict.Parser
	}{
		{name: "strict", dictionary: testDict},
		{name: "permissive", dictionary: permissive},
	}

	for _, parser := range parsers {
		t.Run(parser.name, func(t *testing.T) {
			for _, tt := range malformedAVPMessages {
				t.Run(tt.name, func(t *testing.T) {
					_, err := ReadMessage(bytes.NewReader(tt.wire), parser.dictionary)
					if err == nil {
						t.Fatal("ReadMessage accepted malformed AVP framing")
					}
					var messageErr *MessageError
					if !errors.As(err, &messageErr) || messageErr.ResultCode != InvalidAVPLength {
						t.Fatalf("ReadMessage error = %T(%v), want MessageError %d", err, err, InvalidAVPLength)
					}
				})
			}
		})
	}
}

func TestDecodeAVPsRejectsMissingPadding(t *testing.T) {
	testDict := newTestDictionary(dict.Base())

	body := []byte{
		0x00, 0x00, 0x01, 0x08,
		0x40, 0x00, 0x00, 0x09,
		'x',
	}
	m := NewRequest(CapabilitiesExchange, 0, testDict)
	if err := m.decodeAVPs(body, testDict.Snapshot(), DecodeLimits{}); err == nil {
		t.Fatal("decodeAVPs accepted an AVP without its required padding")
	}
	if len(m.AVP) != 0 {
		t.Fatalf("decoded AVPs = %d, want 0", len(m.AVP))
	}
}

func FuzzReadMessage(f *testing.F) {
	testDict := newTestDictionary(creditcontrol.Dictionary())

	for _, digits := range []string{"12", "12345678901234"} {
		payload := rawAVP(avp.HostIPAddress, append([]byte{0, 8}, []byte(digits)...))
		f.Add(append(testMessageHeader(1, uint32(HeaderLength+len(payload)), RequestFlag), payload...))
	}
	for _, payload := range payloadFailureSeeds() {
		f.Add(append(testMessageHeader(1, uint32(HeaderLength+len(payload)), RequestFlag), payload...))
		f.Add(append(testMessageHeader(1, uint32(HeaderLength+len(payload)), 0), payload...))
	}
	f.Add(testMessage)
	f.Add(testMessageWithVendorID)
	f.Add(testMismatchMessage)
	for _, seed := range malformedAVPMessages {
		f.Add(seed.wire)
	}
	f.Add([]byte{
		0x01, 0x00, 0x00, 0x01,
		0x80, 0x00, 0x01, 0x01,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x01,
	})

	f.Fuzz(func(t *testing.T, wire []byte) {
		_, err := ReadMessage(bytes.NewReader(wire), testDict)
		var messageErr *MessageError
		if !errors.As(err, &messageErr) || messageErr.FailedAVP == nil {
			return
		}
		if got := messageErr.FailedAVP.Len(); got > 1<<24-1 {
			t.Fatalf("FailedAVP length = %d, exceeds Diameter's 24-bit message limit", got)
		}
	})
}

func FuzzDecodeGroupedFromBytes(f *testing.F) {
	testDict := newTestDictionary(dict.Base())

	for _, payload := range payloadFailureSeeds() {
		f.Add(payload)
	}
	f.Add(testGroupedAVP[8:])
	f.Add([]byte{
		0x00, 0x00, 0x01, 0x08,
		0x40, 0x00, 0x00, 0x09,
		'x',
	})
	f.Add([]byte{0x00, 0x00, 0x01})

	f.Fuzz(func(t *testing.T, payload []byte) {
		_, _ = DecodeGroupedFromBytes(payload, 0, testDict)
	})
}

func payloadFailureSeeds() [][]byte {
	length := rawAVP(avp.InbandSecurityID, []byte{1, 2})
	value := rawAVP(avp.HostIPAddress, []byte{255, 255, 1})
	nested := rawAVP(avp.VendorSpecificApplicationID, append(append([]byte(nil), value...), length...))
	deep := rawAVP(avp.OriginHost, []byte("peer.example"))
	for range dict.DefaultMaxGroupedDepth + 1 {
		deep = rawAVP(avp.VendorSpecificApplicationID, deep)
	}
	return [][]byte{length, value, nested, deep, rawAVP(avp.FailedAVP, length), rawAVP(avp.FailedAVP, value), rawAVP(avp.FailedAVP, nested), rawAVP(avp.FailedAVP, deep)}
}
