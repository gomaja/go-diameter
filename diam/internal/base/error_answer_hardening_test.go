package base_test

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"
	"github.com/gomaja/go-diameter/diam/internal/base"
)

func TestBuildErrorAnswerInvalidUTF8SessionIDAndRequiredField(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	cfg := fixtureSettings()

	// Invalid UTF-8 Session-Id must not be echoed into the top-level answer
	// (which would fail outgoing validation and close the connection), while
	// remaining preserved inside Failed-AVP evidence.
	badSID := diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("\xff\xfe"))
	req := diam.NewRequest(diam.CreditControl, 4, testDict)
	req.AddAVP(badSID)
	req.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example")))
	req.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	req.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	req.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
	req.AddAVP(diam.NewAVP(avp.ServiceContextID, avp.Mbit, 0, datatype.UTF8String("svc@example")))
	req.AddAVP(diam.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(1)))
	req.AddAVP(diam.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0)))

	// Permanent error (5004) with invalid UTF-8 Session-Id in Failed-AVP.
	ans, err := base.BuildErrorAnswer(req, cfg, diam.InvalidAVPValue, []*diam.AVP{badSID}, false)
	if err != nil {
		t.Fatalf("BuildErrorAnswer(5004) failed: %v", err)
	}
	if len(ans.FindAVPsWithPath(diam.AVPRef{Code: avp.SessionID})) != 0 {
		t.Fatal("invalid UTF-8 Session-Id was copied into top-level answer")
	}
	failedAVPs := ans.FindAVPsWithPath(diam.AVPRef{Code: avp.FailedAVP}, diam.AVPRef{Code: avp.SessionID})
	if len(failedAVPs) != 1 || string(failedAVPs[0].Data.(datatype.UTF8String)) != "\xff\xfe" {
		t.Fatalf("Failed-AVP did not retain offending Session-Id evidence: %+v", failedAVPs)
	}

	// Protocol error (3001) carrying invalid UTF-8 Session-Id must also succeed.
	protoAns, err := base.BuildErrorAnswer(req, cfg, diam.CommandUnsupported, nil, true)
	if err != nil {
		t.Fatalf("BuildErrorAnswer(3001) failed: %v", err)
	}
	if len(protoAns.FindAVPsWithPath(diam.AVPRef{Code: avp.SessionID})) != 0 {
		t.Fatal("invalid UTF-8 Session-Id was copied into protocol error answer")
	}
	if err := protoAns.ValidateOutgoing(); err != nil {
		t.Fatalf("protocol error answer failed ValidateOutgoing: %v", err)
	}

	// Invalid UTF-8 in a non-Session-Id field also required in the answer must
	// not be reused verbatim; builder must synthesize a valid zero-filled fallback.
	customXML := `<diameter><application id="444" name="Custom">
		<avp name="Required-Note" code="9444" must="M"><data type="UTF8String"/></avp>
		<command code="344" name="Note-Cmd" short="NT">
			<request>
				<rule avp="Session-Id" required="true" max="1" fixed="true"/>
				<rule avp="Origin-Host" required="true" max="1"/>
				<rule avp="Origin-Realm" required="true" max="1"/>
				<rule avp="Origin-State-Id" required="false" max="1"/>
				<rule avp="Required-Note" required="true" max="1"/>
			</request>
			<answer>
				<rule avp="Session-Id" required="true" max="1" fixed="true"/>
				<rule avp="Result-Code" required="true" max="1"/>
				<rule avp="Origin-Host" required="true" max="1"/>
				<rule avp="Origin-Realm" required="true" max="1"/>
				<rule avp="Origin-State-Id" required="false" max="1"/>
				<rule avp="Required-Note" required="true" max="1"/>
				<rule avp="Failed-AVP" required="false" max="1"/>
			</answer>
		</command>
	</application></diameter>`
	customDict := newTestDictionary(dict.Base())
	if err := customDict.Load(strings.NewReader(customXML)); err != nil {
		t.Fatal(err)
	}
	badNote := diam.NewAVP(9444, avp.Mbit, 0, datatype.UTF8String("\xff\xfe"))
	customReq := diam.NewRequest(344, 444, customDict)
	customReq.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("ok-sess")))
	customReq.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example")))
	customReq.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	customReq.AddAVP(badNote)

	customAns, err := base.BuildErrorAnswer(customReq, cfg, diam.InvalidAVPValue, []*diam.AVP{badNote}, false)
	if err != nil {
		t.Fatalf("BuildErrorAnswer for invalid required answer AVP failed: %v", err)
	}
	if err := customAns.ValidateOutgoing(); err != nil {
		t.Fatalf("customAns failed ValidateOutgoing: %v", err)
	}
	topNotes := customAns.FindAVPsWithPath(diam.AVPRef{Code: 9444})
	if len(topNotes) != 1 || string(topNotes[0].Data.(datatype.UTF8String)) != "" {
		t.Fatalf("top-level Required-Note = %+v, want single empty synthesized fallback", topNotes)
	}
	failedNotes := customAns.FindAVPsWithPath(diam.AVPRef{Code: avp.FailedAVP}, diam.AVPRef{Code: 9444})
	if len(failedNotes) != 1 || string(failedNotes[0].Data.(datatype.UTF8String)) != "\xff\xfe" {
		t.Fatalf("Failed-AVP did not preserve offending Required-Note: %+v", failedNotes)
	}
}

func TestBuildErrorAnswerSynthesisBoundary31_32_33(t *testing.T) {
	cfg := fixtureSettings()
	for _, count := range []int{31, 32, 33} {
		t.Run(fmt.Sprintf("missing=%d", count), func(t *testing.T) {
			var sb strings.Builder
			sb.WriteString(`<diameter><application id="555" name="Synth">`)
			for i := 1; i <= count; i++ {
				fmt.Fprintf(&sb, `<avp name="Synth-%d" code="%d" must="M"><data type="Unsigned32"/></avp>`, i, 9500+i)
			}
			sb.WriteString(`<command code="355" name="Synth-Cmd" short="SY"><request>`)
			sb.WriteString(`<rule avp="Session-Id" required="true" max="1" fixed="true"/>`)
			sb.WriteString(`<rule avp="Origin-Host" required="true" max="1"/>`)
			sb.WriteString(`<rule avp="Origin-Realm" required="true" max="1"/>`)
			sb.WriteString(`<rule avp="Origin-State-Id" required="false" max="1"/>`)
			sb.WriteString(`</request><answer>`)
			sb.WriteString(`<rule avp="Session-Id" required="true" max="1" fixed="true"/>`)
			sb.WriteString(`<rule avp="Result-Code" required="true" max="1"/>`)
			sb.WriteString(`<rule avp="Origin-Host" required="true" max="1"/>`)
			sb.WriteString(`<rule avp="Origin-Realm" required="true" max="1"/>`)
			sb.WriteString(`<rule avp="Origin-State-Id" required="false" max="1"/>`)
			for i := 1; i <= count; i++ {
				fmt.Fprintf(&sb, `<rule avp="Synth-%d" required="true" max="1"/>`, i)
			}
			sb.WriteString(`</answer></command></application></diameter>`)

			d := newTestDictionary(dict.Base())
			if err := d.Load(strings.NewReader(sb.String())); err != nil {
				t.Fatal(err)
			}
			req := diam.NewRequest(355, 555, d)
			req.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("s-boundary")))
			req.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example")))
			req.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))

			ans, err := base.BuildErrorAnswer(req, cfg, diam.MissingAVP, nil, false)
			if count <= 32 {
				if err != nil {
					t.Fatalf("BuildErrorAnswer(%d missing) failed: %v", count, err)
				}
				if err := ans.ValidateOutgoing(); err != nil {
					t.Fatalf("synthesized answer (%d) failed ValidateOutgoing: %v", count, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "too many missing AVPs") {
				t.Fatalf("BuildErrorAnswer(33 missing) = %v, want too many missing AVPs error", err)
			}
		})
	}
}

func TestBuildErrorAnswerUsesPinnedSnapshotAcrossReplace(t *testing.T) {
	cfg := fixtureSettings()
	baseBytes, err := os.ReadFile("../../dict/base.xml")
	if err != nil {
		t.Fatal(err)
	}
	v1XML := `<diameter><application id="777" type="acct" name="V1">
		<avp name="Carry-AVP" code="9777" must="M"><data type="Unsigned32"/></avp>
		<command code="377" name="V1-Cmd" short="V1">
			<request>
				<rule avp="Session-Id" required="true" max="1" fixed="true"/>
				<rule avp="Origin-Host" required="true" max="1"/>
				<rule avp="Origin-Realm" required="true" max="1"/>
				<rule avp="Carry-AVP" required="true" max="1"/>
			</request>
			<answer>
				<rule avp="Session-Id" required="true" max="1" fixed="true"/>
				<rule avp="Result-Code" required="true" max="1"/>
				<rule avp="Origin-Host" required="true" max="1"/>
				<rule avp="Origin-Realm" required="true" max="1"/>
				<rule avp="Origin-State-Id" required="false" max="1"/>
				<rule avp="Vendor-Specific-Application-Id" required="true" max="1"/>
				<rule avp="Carry-AVP" required="true" max="1"/>
			</answer>
		</command>
	</application></diameter>`
	v2XML := `<diameter><application id="888" type="auth" name="V2">
		<avp name="Other-AVP" code="9888" must="M"><data type="UTF8String"/></avp>
	</application></diameter>`

	p := new(dict.Parser)
	if err := p.Load(bytes.NewReader(baseBytes), strings.NewReader(v1XML)); err != nil {
		t.Fatal(err)
	}
	orig := diam.NewRequest(377, 777, p)
	orig.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("s-snap")))
	orig.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example")))
	orig.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	orig.AddAVP(diam.NewAVP(9777, avp.Mbit, 0, datatype.Unsigned32(99)))
	wire, err := orig.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := diam.ReadMessage(bytes.NewReader(wire), p)
	if err != nil {
		t.Fatal(err)
	}

	// Replace dictionary removing app 777 completely before building the error answer.
	if err := p.Replace(bytes.NewReader(baseBytes), strings.NewReader(v2XML)); err != nil {
		t.Fatal(err)
	}

	ans, err := base.BuildErrorAnswer(decoded, cfg, diam.UnableToComply, nil, false)
	if err != nil {
		t.Fatalf("BuildErrorAnswer failed after Replace: %v", err)
	}
	// VSAI must synthesize Acct-Application-Id (777) from the pinned v1 snapshot (type="acct").
	acctApps := ans.FindAVPsWithPath(diam.AVPRef{Code: avp.VendorSpecificApplicationID}, diam.AVPRef{Code: avp.AcctApplicationID})
	if len(acctApps) != 1 || acctApps[0].Data != datatype.Unsigned32(777) {
		t.Fatalf("synthesized VSAI did not use pinned acct app from v1 snapshot: %+v", acctApps)
	}
	carry, err := ans.FindAVP(9777, 0)
	if err != nil || carry.Data != datatype.Unsigned32(99) {
		t.Fatalf("Carry-AVP not preserved using pinned snapshot: %v, %v", carry, err)
	}
}

func TestBuildErrorAnswerSynthesizesRequiredAddressAndGroupedAddress(t *testing.T) {
	cfg := fixtureSettings()
	baseBytes, err := os.ReadFile("../../dict/base.xml")
	if err != nil {
		t.Fatal(err)
	}
	customXML := `<diameter><application id="778" type="auth" name="AddrTest">
		<avp name="Required-Peer-Address" code="9781" must="M"><data type="Address"/></avp>
		<avp name="Nested-Peer-Address" code="9782" must="M"><data type="Address"/></avp>
		<avp name="Address-Envelope" code="9783" must="M">
			<data type="Grouped">
				<rule avp="Nested-Peer-Address" required="true" max="1"/>
			</data>
		</avp>
		<command name="Address-Test" code="378" short="AT">
			<request>
				<rule avp="Session-Id" required="true" max="1" fixed="true"/>
				<rule avp="Origin-Host" required="true" max="1"/>
				<rule avp="Origin-Realm" required="true" max="1"/>
				<rule avp="Required-Peer-Address" required="true" max="1"/>
				<rule avp="Address-Envelope" required="true" max="1"/>
			</request>
			<answer>
				<rule avp="Session-Id" required="true" max="1" fixed="true"/>
				<rule avp="Result-Code" required="true" max="1"/>
				<rule avp="Origin-Host" required="true" max="1"/>
				<rule avp="Origin-Realm" required="true" max="1"/>
				<rule avp="Origin-State-Id" required="false" max="1"/>
				<rule avp="Failed-AVP" required="false"/>
				<rule avp="Required-Peer-Address" required="true" max="1"/>
				<rule avp="Address-Envelope" required="true" max="1"/>
			</answer>
		</command>
	</application></diameter>`

	p := new(dict.Parser)
	if err := p.Load(bytes.NewReader(baseBytes), strings.NewReader(customXML)); err != nil {
		t.Fatal(err)
	}

	// Request omits both required Address AVP and required Grouped AVP containing Address.
	req := diam.NewRequest(378, 778, p)
	req.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("s-addr")))
	req.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example")))
	req.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))

	valErr := req.Validate()
	if valErr == nil || valErr.ResultCode != diam.MissingAVP || valErr.FailedAVP == nil {
		t.Fatalf("req.Validate() = %+v, want DIAMETER_MISSING_AVP with FailedAVP", valErr)
	}
	// RFC 6733 §7.5: Failed-AVP evidence for missing Address keeps minimum zero-filled family bytes.
	if got := valErr.FailedAVP.Data.Serialize(); !bytes.Equal(got, []byte{0, 0}) {
		t.Fatalf("Failed-AVP missing Address evidence = %x, want 0000", got)
	}

	ans, err := base.BuildErrorAnswer(req, cfg, valErr.ResultCode, []*diam.AVP{valErr.FailedAVP}, false)
	if err != nil {
		t.Fatalf("BuildErrorAnswer failed for required Address AVPs: %v", err)
	}
	if err := ans.ValidateOutgoing(); err != nil {
		t.Fatalf("ValidateOutgoing failed: %v", err)
	}
	wire, err := ans.Serialize()
	if err != nil {
		t.Fatalf("Serialize failed: %v", err)
	}
	decoded, err := diam.ReadMessage(bytes.NewReader(wire), p)
	if err != nil {
		t.Fatalf("ReadMessage round-trip failed: %v", err)
	}
	topAddrs := decoded.FindAVPsWithPath(diam.AVPRef{Code: 9781})
	if len(topAddrs) != 1 {
		t.Fatalf("top-level synthesized Address AVPs = %d, want 1", len(topAddrs))
	}
	if addr, ok := topAddrs[0].Data.(datatype.Address); !ok || addr.Family != datatype.AddressFamilyIPv4 || !bytes.Equal(addr.Value, []byte{0, 0, 0, 0}) {
		t.Fatalf("top-level synthesized Address = %#v, want IPv4 0.0.0.0", topAddrs[0].Data)
	}
	nestedAddrs := decoded.FindAVPsWithPath(diam.AVPRef{Code: 9783}, diam.AVPRef{Code: 9782})
	if len(nestedAddrs) != 1 {
		t.Fatalf("nested synthesized Address AVPs = %d, want 1", len(nestedAddrs))
	}
	if addr, ok := nestedAddrs[0].Data.(datatype.Address); !ok || addr.Family != datatype.AddressFamilyIPv4 || !bytes.Equal(addr.Value, []byte{0, 0, 0, 0}) {
		t.Fatalf("nested synthesized Address = %#v, want IPv4 0.0.0.0", nestedAddrs[0].Data)
	}
	// Verify Failed-AVP evidence stayed untouched on the wire.
	failedAddrs := decoded.FindAVPsWithPath(diam.AVPRef{Code: avp.FailedAVP}, diam.AVPRef{Code: 9781})
	if len(failedAddrs) != 1 || !bytes.Equal(failedAddrs[0].Data.Serialize(), []byte{0, 0}) {
		t.Fatalf("Failed-AVP missing Address evidence mutated: %+v", failedAddrs)
	}
}
