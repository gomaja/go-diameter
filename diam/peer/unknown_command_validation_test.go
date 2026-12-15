package peer

import (
	"fmt"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"
	"github.com/gomaja/go-diameter/diam/internal/logtest"
)

// TestValidateRequestsUnknownCommandParity verifies #179 on peer.Manager:
// an unknown command for a supported application produces identical wire
// answers, OnProtocolError classification, Warn logs, and OnPeerEvent notices
// whether ValidateRequests is false or true.
func TestValidateRequestsUnknownCommandParity(t *testing.T) {
	for _, validate := range []bool{false, true} {
		t.Run(fmt.Sprintf("validate=%t", validate), func(t *testing.T) {
			testDict := newTestDictionary(creditcontrol.Dictionary())
			events := make(chan diam.ProtocolErrorEvent, 8)
			peerEvents := make(chan PeerEvent, 16)
			records := logtest.New()
			settings := testSettings("local.example.net", testDict)
			settings.ValidateRequests = validate
			settings.OnProtocolError = func(e diam.ProtocolErrorEvent) { events <- e }

			m, err := New(Config{
				Settings:    settings,
				Logger:      records.Logger(),
				OnPeerEvent: func(e PeerEvent) { peerEvents <- e },
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := m.AddPeer(PeerConfig{Host: "known.example.net"}); err != nil {
				t.Fatal(err)
			}
			l, srv := startReceiverWithHandlers(t, m, 8, func(s *diam.Server) {
				s.Logger = records.Logger()
			})
			t.Cleanup(func() { closeManager(t, m, srv) })

			c, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })

			write(t, c, capabilitiesExchangeRequest(t))
			if code(t, read(t, c)) != diam.Success {
				t.Fatal("handshake failed")
			}

			req := diam.NewRequest(999, 4, testDict)
			req.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("sess-179")))
			req.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("known.example.net")))
			req.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
			req.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
			write(t, c, req)

			ans := read(t, c)
			if got := code(t, ans); got != diam.CommandUnsupported {
				t.Fatalf("answer Result-Code = %d, want %d", got, diam.CommandUnsupported)
			}
			if ans.Header.CommandFlags&diam.ErrorFlag == 0 {
				t.Fatalf("answer missing E bit: flags=0x%x", ans.Header.CommandFlags)
			}

			e := protocolErrorReceive(t, events)
			if e.Err == nil || e.Err.Kind() != diam.ProtocolUnsupportedCommand || e.Err.ResultCode() != diam.CommandUnsupported {
				t.Fatalf("event = %+v, want kind=%s result=%d", e, diam.ProtocolUnsupportedCommand, diam.CommandUnsupported)
			}

			// Connection must remain healthy after the 3001 answer.
			write(t, c, watchdogRequest(t))
			if got := code(t, read(t, c)); got != diam.Success {
				t.Fatalf("follow-up DWA Result-Code = %d, want 2001", got)
			}

			// Manager logs and OnPeerEvent must match identically across validate=false and validate=true.
			logs := records.Records()
			if len(logs) != 1 || logs[0].Level != slog.LevelWarn || logs[0].Message != "peer: protocol error" {
				t.Fatalf("logs = %+v, want single Warn 'peer: protocol error'", logs)
			}
			foundUnhandledNotice := false
			deadline := time.After(time.Second)
			for !foundUnhandledNotice {
				select {
				case pe := <-peerEvents:
					if pe.Reason != nil && pe.Reason.Error() == "peer: unhandled message 4/999" {
						foundUnhandledNotice = true
					}
				case <-deadline:
					t.Fatal("missing OnPeerEvent notification for unhandled message 4/999")
				}
			}
		})
	}
}

// TestInvalidUTF8SessionIDKeepsConnectionOpen verifies that a request with an
// invalid UTF-8 Session-Id receives a valid 5004 answer with Failed-AVP
// evidence and leaves the connection open for subsequent requests.
func TestInvalidUTF8SessionIDKeepsConnectionOpen(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	events := make(chan diam.ProtocolErrorEvent, 8)
	records := logtest.New()
	settings := testSettings("local.example.net", testDict)
	settings.ValidateRequests = true
	settings.OnProtocolError = func(e diam.ProtocolErrorEvent) { events <- e }

	m, err := New(Config{Settings: settings, Logger: records.Logger()})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{Host: "known.example.net"}); err != nil {
		t.Fatal(err)
	}
	l, srv := startReceiverWithHandlers(t, m, 8, func(s *diam.Server) {
		s.Logger = records.Logger()
	})
	t.Cleanup(func() { closeManager(t, m, srv) })

	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })

	write(t, c, capabilitiesExchangeRequest(t))
	if code(t, read(t, c)) != diam.Success {
		t.Fatal("handshake failed")
	}

	req := diam.NewRequest(diam.CreditControl, 4, testDict)
	req.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("\xff\xfe")))
	req.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("known.example.net")))
	req.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	req.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	req.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
	req.AddAVP(diam.NewAVP(avp.ServiceContextID, avp.Mbit, 0, datatype.UTF8String("svc@example")))
	req.AddAVP(diam.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(1)))
	req.AddAVP(diam.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0)))
	write(t, c, req)

	ans := read(t, c)
	if got := code(t, ans); got != diam.InvalidAVPValue {
		t.Fatalf("answer Result-Code = %d, want %d", got, diam.InvalidAVPValue)
	}
	if len(ans.FindAVPsWithPath(diam.AVPRef{Code: avp.SessionID})) != 0 {
		t.Fatal("invalid UTF-8 Session-Id echoed at top level")
	}
	failed := ans.FindAVPsWithPath(diam.AVPRef{Code: avp.FailedAVP}, diam.AVPRef{Code: avp.SessionID})
	if len(failed) != 1 || string(failed[0].Data.(datatype.UTF8String)) != "\xff\xfe" {
		t.Fatalf("Failed-AVP evidence missing invalid Session-Id: %+v", failed)
	}

	e := protocolErrorReceive(t, events)
	if e.Closing || e.Err == nil || e.Err.ResultCode() != diam.InvalidAVPValue {
		t.Fatalf("event = %+v, want non-closing 5004", e)
	}

	// Subsequent request on the same connection must still succeed.
	write(t, c, watchdogRequest(t))
	if got := code(t, read(t, c)); got != diam.Success {
		t.Fatalf("follow-up DWA Result-Code = %d, want 2001", got)
	}
}
