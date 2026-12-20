package base_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/internal/base"
)

func TestCERSecurityChecksEveryAVP(t *testing.T) {
	testDict := newTestDictionary(dict.Base())

	for _, security := range []diam.SecurityState{
		{}, {Kind: diam.SecurityExternalIPsec}, {Kind: diam.SecurityExternalIPsec, HandshakeComplete: true}, {Kind: diam.SecurityTLS}, {Kind: diam.SecurityDTLS},
		{Kind: diam.SecurityTLS, HandshakeComplete: true}, {Kind: diam.SecurityDTLS, HandshakeComplete: true},
	} {
		supportsOne := security.HandshakeComplete && (security.Kind == diam.SecurityTLS || security.Kind == diam.SecurityDTLS)
		for _, values := range [][]datatype.Type{
			nil, {datatype.Unsigned32(0)}, {datatype.Unsigned32(1)}, {datatype.Unsigned32(42)},
			{datatype.Unsigned32(1), datatype.Unsigned32(0)},
			{datatype.Unsigned32(42), datatype.Unsigned32(1)},
			{datatype.Unsigned32(0), datatype.Unknown{0, 1}},
			{datatype.Unknown{0, 1}, datatype.Unsigned32(0)},
		} {
			request, err := base.BuildCER(testDict, fixtureSettings())
			if err != nil {
				t.Fatal(err)
			}
			wantSecurity, malformed := len(values) != 0, false
			for _, v := range values {
				request.AddAVP(diam.NewAVP(avp.InbandSecurityID, avp.Mbit, 0, v))
				if n, ok := v.(datatype.Unsigned32); ok {
					if n == 0 || n == 1 && supportsOne {
						wantSecurity = false
					}
				} else {
					malformed = true
				}
			}
			failed, err := new(base.CER).Parse(request, base.ParseOptions{Role: base.Server, Security: security})
			answer, buildErr := base.BuildCEA(request, fixtureSettings(), diam.Success)
			if buildErr != nil {
				t.Fatal(buildErr)
			}
			for _, v := range values {
				answer.AddAVP(diam.NewAVP(avp.InbandSecurityID, avp.Mbit, 0, v))
			}
			ceaErr := new(base.CEA).Parse(answer, base.ParseOptions{Role: base.Client, Security: security})
			var messageErr *diam.MessageError
			if malformed {
				if !errors.As(ceaErr, &messageErr) || messageErr.ResultCode != diam.InvalidAVPLength {
					t.Fatalf("malformed CEA: %v", ceaErr)
				}
			} else if wantSecurity && !errors.Is(ceaErr, base.ErrNoCommonSecurity) || !wantSecurity && ceaErr != nil {
				t.Fatalf("CEA %v %v: %v", security.Kind, values, ceaErr)
			}
			switch {
			case malformed:
				if !errors.As(err, &messageErr) || messageErr.ResultCode != diam.InvalidAVPLength || failed != messageErr.FailedAVP {
					t.Fatalf("%v values %v: failed=%v error=%v, want 5014", security.Kind, values, failed, err)
				}
			case wantSecurity:
				if !errors.Is(err, base.ErrNoCommonSecurity) {
					t.Fatalf("%v values %v: error=%v, want no common security", security.Kind, values, err)
				}
			default:
				if err != nil {
					t.Fatalf("%v values %v: %v", security.Kind, values, err)
				}
			}
		}
	}
}

func FuzzCERSecurityLength(f *testing.F) {
	for _, seed := range [][]byte{{}, {0, 1}, {0, 0, 0, 0}, {0, 0, 0, 1}, {1, 2, 3, 4, 5}} {
		f.Add(seed)
	}
	dictionary := newTestDictionary(dict.Base())
	dictionary.SetStrict(false)
	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) > 64 {
			return
		}
		request, err := base.BuildCER(dictionary, fixtureSettings())
		if err != nil {
			t.Fatal(err)
		}
		request.AddAVP(diam.NewAVP(avp.InbandSecurityID, avp.Mbit, 0, datatype.Unknown(payload)))
		wire, err := request.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := diam.ReadMessage(bytes.NewReader(wire), dictionary)
		if err != nil {
			t.Fatal(err)
		}
		failed, err := new(base.CER).Parse(decoded, base.ParseOptions{Role: base.Server, Security: diam.SecurityState{Kind: diam.SecurityTLS, HandshakeComplete: true}})
		if len(payload) == 4 {
			if binary.BigEndian.Uint32(payload) > 1 {
				if !errors.Is(err, base.ErrNoCommonSecurity) {
					t.Fatalf("unknown security: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			return
		}
		var messageErr *diam.MessageError
		if !errors.As(err, &messageErr) || messageErr.ResultCode != diam.InvalidAVPLength || failed == nil {
			t.Fatalf("length %d: failed=%v error=%v, want 5014", len(payload), failed, err)
		}
	})
}
