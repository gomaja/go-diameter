package base_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/gomaja/go-diameter/diam/dict/all"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/internal/base"
)

// RFC 6733 §6.2 applies to every answer, including all error classes.
// Iterate every effective command, including inherited common commands.
func TestErrorAnswerEveryCommand(t *testing.T) {
	testDict := newTestDictionary(all.Dictionary())

	codes := map[uint32]bool{}
	apps := map[uint32]bool{}
	for _, a := range testDict.Apps() {
		apps[a.ID] = true
		for _, c := range a.Command {
			codes[c.Code] = true
		}
	}
	seen := 0
	for app := range apps {
		for code := range codes {
			c, err := testDict.FindCommand(app, code)
			if err != nil || len(c.Answer.Rule) == 0 {
				continue
			}
			seen++
			for _, result := range []uint32{diam.UnableToDeliver, diam.AuthenticationRejected, diam.AVPUnsupported, diam.MissingAVP, diam.InvalidAVPLength} {
				for _, kind := range []string{"absent", "undecodable", "present"} {
					t.Run(fmt.Sprintf("%d/%d/%d/%s", app, code, result, kind), func(t *testing.T) {
						flags := uint8(diam.RequestFlag)
						if c.Request.Proxiable != nil && *c.Request.Proxiable {
							flags |= diam.ProxiableFlag
						}
						r := diam.NewMessage(code, flags, app, 0x12345678, 0x87654321, testDict)
						if kind == "present" {
							r.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("original")))
						}
						if kind == "undecodable" {
							r.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.Unknown{}))
						}
						// Supply real command identifiers so this matrix exercises
						// Session-Id policy under the application answer grammar.
						switch code {
						case diam.CreditControl:
							r.AddAVP(diam.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(1)))
							r.AddAVP(diam.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0)))
						case diam.Accounting:
							r.AddAVP(diam.NewAVP(avp.AccountingRecordType, avp.Mbit, 0, datatype.Enumerated(1)))
						case diam.AA:
							r.AddAVP(diam.NewAVP(avp.AuthRequestType, avp.Mbit, 0, datatype.Enumerated(1)))
						}
						a, err := base.BuildErrorAnswer(r, fixtureSettings(), result, nil, result >= 3000 && result < 4000)
						if err != nil {
							t.Fatal(err)
						}
						sid := a.FindAVPsWithPath(diam.AVPRef{Code: avp.SessionID})
						if kind == "present" {
							if len(sid) != 1 || sid[0].Data != datatype.UTF8String("original") {
								t.Fatalf("lost session: %v", sid)
							}
						} else if len(sid) != 0 {
							t.Fatalf("invented Session-Id: %v", sid)
						}
						if len(a.FindAVPsWithPath(diam.AVPRef{Code: avp.FailedAVP})) != 0 {
							t.Fatal("invented Failed-AVP")
						}
						requiresSession := false
						for _, rule := range c.Answer.Rule {
							if rule.AVP == "Session-Id" && (rule.Required || rule.Min > 0) {
								requiresSession = true
							}
						}
						strictErr := a.ValidateOutgoing()
						if kind != "present" && result >= 4000 && requiresSession {
							if strictErr == nil || strictErr.ResultCode != diam.MissingAVP || strictErr.FailedAVP == nil || strictErr.FailedAVP.Code != avp.SessionID {
								t.Fatalf("public outgoing check relaxed: %v", strictErr)
							}
						} else if strictErr != nil {
							t.Fatal(strictErr)
						}
						wire, err := a.Serialize()
						if err != nil {
							t.Fatal(err)
						}
						got, err := diam.ReadMessage(bytes.NewReader(wire), testDict)
						if err != nil {
							t.Fatal(err)
						}
						if err := got.Validate(); err != nil {
							t.Fatal(err)
						}
					})
				}
			}
		}
	}
	t.Logf("%d effective commands across %d applications", seen, len(apps))
}

// RFC 6733 §6.2 requires the proxy chain in both protocol and application errors.
func TestErrorAnswerProxyInfo(t *testing.T) {
	testDict := newTestDictionary(all.Dictionary())

	r := diam.NewRequest(diam.SessionTermination, 0, testDict)
	for _, state := range []string{"first", "second"} {
		r.AddAVP(diam.NewAVP(avp.ProxyInfo, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{diam.NewAVP(avp.ProxyHost, avp.Mbit, 0, datatype.DiameterIdentity("proxy.example")), diam.NewAVP(avp.ProxyState, avp.Mbit, 0, datatype.OctetString(state))}}))
	}
	for _, result := range []uint32{diam.UnableToDeliver, diam.AVPUnsupported} {
		t.Run(fmt.Sprint(result), func(t *testing.T) {
			a, err := base.BuildErrorAnswer(r, fixtureSettings(), result, nil, result == diam.UnableToDeliver)
			if err != nil {
				t.Fatal(err)
			}
			proxies := a.FindAVPsWithPath(diam.AVPRef{Code: avp.ProxyInfo})
			if len(proxies) != 2 {
				t.Fatalf("Proxy-Info count=%d", len(proxies))
			}
			for i, p := range proxies {
				if !bytes.Equal(p.Data.Serialize(), r.AVP[i].Data.Serialize()) {
					t.Fatal("proxy order or contents changed")
				}
			}
		})
	}
}

func TestCreditControlErrorApplicationID(t *testing.T) {
	d := newTestDictionary(all.Dictionary())
	for _, missing := range []bool{true, false} {
		req := diam.NewRequest(diam.CreditControl, 4, d)
		req.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("session")))
		req.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example")))
		req.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
		req.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
		req.AddAVP(diam.NewAVP(avp.ServiceContextID, avp.Mbit, 0, datatype.UTF8String("service")))
		req.AddAVP(diam.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(1)))
		req.AddAVP(diam.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(7)))
		wantCode, wantEvidence := uint32(diam.MissingAVP), datatype.Unsigned32(0)
		if !missing {
			wantCode, wantEvidence = diam.InvalidAVPValue, 9
			req.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, wantEvidence))
		}
		rejected := base.ValidateRequest(req, []uint32{4}, true, false)
		if rejected == nil || rejected.Code != wantCode {
			t.Fatalf("request rejection: %+v", rejected)
		}
		answer, err := base.BuildErrorAnswer(req, fixtureSettings(), rejected.Code, rejected.Failed, false)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := answer.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		got, err := diam.ReadMessage(bytes.NewReader(wire), d)
		if err != nil {
			t.Fatal(err)
		}
		id := diam.AVPRef{Code: avp.AuthApplicationID}
		top := got.FindAVPsWithPath(id)
		evidence := got.FindAVPsWithPath(diam.AVPRef{Code: avp.FailedAVP}, id)
		if got.Header.ApplicationID != 4 || len(top) != 1 || top[0].Data != datatype.Unsigned32(4) || len(evidence) != 1 || evidence[0].Data != wantEvidence {
			t.Fatalf("header %v top %v evidence %v", got.Header, top, evidence)
		}
		if validation := got.ValidateOutgoing(); validation != nil {
			t.Fatal(validation)
		}
		top[0].Data = datatype.Unsigned32(0)
		for _, v := range []*diam.ValidationError{got.Validate(), got.ValidateOutgoing()} {
			if v == nil || v.ResultCode != diam.InvalidAVPValue || v.FailedAVP != top[0] {
				t.Fatalf("inconsistent CCA: %v", v)
			}
		}
	}
}

func TestCreditControlErrorMissingIdentifier(t *testing.T) {
	d := newTestDictionary(all.Dictionary())
	for _, tc := range []struct {
		name             string
		missing, present uint32
		evidence, value  datatype.Type
	}{
		{"CC-Request-Type", avp.CCRequestType, avp.CCRequestNumber, datatype.Enumerated(0), datatype.Unsigned32(7)},
		{"CC-Request-Number", avp.CCRequestNumber, avp.CCRequestType, datatype.Unsigned32(0), datatype.Enumerated(2)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := diam.NewRequest(diam.CreditControl, 4, d)
			req.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("session")))
			req.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example")))
			req.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
			req.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
			req.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
			req.AddAVP(diam.NewAVP(avp.ServiceContextID, avp.Mbit, 0, datatype.UTF8String("service")))
			req.AddAVP(diam.NewAVP(tc.present, avp.Mbit, 0, tc.value))
			rejected := base.ValidateRequest(req, []uint32{4}, true, false)
			if rejected == nil || rejected.Code != diam.MissingAVP {
				t.Fatalf("request rejection: %+v", rejected)
			}
			answer, err := base.BuildErrorAnswer(req, fixtureSettings(), rejected.Code, rejected.Failed, false)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := answer.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			got, err := diam.ReadMessage(bytes.NewReader(wire), d)
			if err != nil {
				t.Fatal(err)
			}
			id := diam.AVPRef{Code: tc.missing}
			top := got.FindAVPsWithPath(id)
			evidence := got.FindAVPsWithPath(diam.AVPRef{Code: avp.FailedAVP}, id)
			present := got.FindAVPsWithPath(diam.AVPRef{Code: tc.present})
			if len(top) != 0 || len(evidence) != 1 || evidence[0].Data != tc.evidence || len(present) != 1 || present[0].Data != tc.value {
				t.Fatalf("top %v evidence %v present %v", top, evidence, present)
			}
			result := got.FindAVPsWithPath(diam.AVPRef{Code: avp.ResultCode})
			if got.Header.CommandFlags != diam.ErrorFlag|diam.ProxiableFlag || len(result) != 1 || result[0].Data != datatype.Unsigned32(diam.MissingAVP) {
				t.Fatalf("invalid generic error: %v", got)
			}
			for _, invalid := range []*diam.ValidationError{got.Validate(), got.ValidateOutgoing()} {
				if invalid != nil {
					t.Fatal(invalid)
				}
			}
		})
	}
}

func TestErrorAnswerMissingRequiredEnum(t *testing.T) {
	d := newTestDictionary(all.Dictionary())
	req := diam.NewRequest(diam.Accounting, 3, d)
	req.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("session")))
	answer, err := base.BuildErrorAnswer(req, fixtureSettings(), diam.MissingAVP, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Header.CommandFlags&diam.ErrorFlag == 0 || len(answer.FindAVPsWithPath(diam.AVPRef{Code: avp.AccountingRecordType})) != 0 {
		t.Fatalf("invented Accounting-Record-Type: %v", answer)
	}
	if invalid := answer.ValidateOutgoing(); invalid != nil {
		t.Fatal(invalid)
	}
	// The generic permanent-error exception cannot be used for a 4xxx result.
	if _, err := base.BuildErrorAnswer(req, fixtureSettings(), diam.AuthenticationRejected, nil, false); err == nil {
		t.Fatal("synthesized a reserved record type for a transient failure")
	}
}

func TestErrorAnswerExplicitlyReservedZero(t *testing.T) {
	d := newTestDictionary(all.Dictionary())
	if err := d.Load(strings.NewReader(`<diameter><application id="444" name="Example">
		<avp name="Example-Type" code="9444" must="M"><data type="Enumerated">
			<item code="0" name="Reserved"/><item code="1" name="First"/>
		</data></avp>
		<command code="344" name="Example" short="EX">
			<request><rule avp="Example-Type" required="true" max="1"/></request>
			<answer><rule avp="Result-Code" required="true" max="1"/>
				<rule avp="Origin-Host" required="true" max="1"/>
				<rule avp="Origin-Realm" required="true" max="1"/>
				<rule avp="Example-Type" required="true" max="1"/><rule avp="AVP"/>
			</answer>
		</command>
	</application></diameter>`)); err != nil {
		t.Fatal(err)
	}
	req := diam.NewRequest(344, 444, d)
	answer, err := base.BuildErrorAnswer(req, fixtureSettings(), diam.MissingAVP, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Header.CommandFlags&diam.ErrorFlag == 0 || len(answer.FindAVPsWithPath(diam.AVPRef{Code: 9444})) != 0 {
		t.Fatal("reserved enum appeared in the answer body")
	}
}

func TestCreditControlErrorReservedRequestTypeAndMissingNumber(t *testing.T) {
	d := newTestDictionary(all.Dictionary())
	req := diam.NewRequest(diam.CreditControl, 4, d)
	req.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("session")))
	req.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example")))
	req.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	req.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	req.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
	req.AddAVP(diam.NewAVP(avp.ServiceContextID, avp.Mbit, 0, datatype.UTF8String("service")))
	req.AddAVP(diam.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(0)))
	rejected := base.ValidateRequest(req, []uint32{4}, true, false)
	if rejected == nil || rejected.Code != diam.MissingAVP {
		t.Fatalf("request rejection: %+v", rejected)
	}
	answer, err := base.BuildErrorAnswer(req, fixtureSettings(), rejected.Code, rejected.Failed, false)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := answer.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	got, err := diam.ReadMessage(bytes.NewReader(wire), d)
	if err != nil {
		t.Fatal(err)
	}
	if got.Header.CommandFlags != diam.ErrorFlag|diam.ProxiableFlag {
		t.Fatalf("expected generic error answer flags, got %#x", got.Header.CommandFlags)
	}
	if top := got.FindAVPsWithPath(diam.AVPRef{Code: avp.CCRequestType}); len(top) != 0 {
		t.Fatalf("reserved CC-Request-Type=0 escaped into answer body: %v", top)
	}
	if top := got.FindAVPsWithPath(diam.AVPRef{Code: avp.CCRequestNumber}); len(top) != 0 {
		t.Fatalf("missing CC-Request-Number appeared in answer body: %v", top)
	}
	if evidence := got.FindAVPsWithPath(diam.AVPRef{Code: avp.FailedAVP}, diam.AVPRef{Code: avp.CCRequestNumber}); len(evidence) != 1 || evidence[0].Data != datatype.Unsigned32(0) {
		t.Fatalf("expected Failed-AVP evidence for CC-Request-Number, got %v", evidence)
	}
	for _, invalid := range []*diam.ValidationError{got.Validate(), got.ValidateOutgoing()} {
		if invalid != nil {
			t.Fatal(invalid)
		}
	}
}
