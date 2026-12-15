package protocol_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/internal/base"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
	"github.com/gomaja/go-diameter/diam/internal/watchdog"
)

func stagedTestSettings(host string) base.Settings {
	return base.Settings{
		OriginHost:        datatype.DiameterIdentity(host),
		OriginRealm:       "example.net",
		VendorID:          13,
		ProductName:       "protocol-staged-test",
		HostIPAddresses:   []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		AuthApplicationID: []*diam.AVP{diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4))},
	}
}

func TestPublishOnWriteCompleteStagesResponderCEAAndWatchdogDWR(t *testing.T) {
	conn := protocol.Connection{Instance: 1, Generation: 1}
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	local := stagedTestSettings("server.example.net")
	core, err := protocol.New(protocol.Config{
		Connection:                   conn,
		Role:                         protocol.Responder,
		Local:                        local,
		QueueWrites:                  true,
		PublishOnWriteComplete:       true,
		HandshakeTimeout:             5 * time.Second,
		ClosingTimeout:               5 * time.Second,
		Watchdog:                     true,
		WatchdogInterval:             6 * time.Second,
		CandidateDeadlineOwnedByPeer: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = core.Handle(protocol.Input{Kind: protocol.Start, Connection: conn, At: t0})

	remote := stagedTestSettings("client.example.net")
	cer, err := base.BuildCER(nil, remote)
	if err != nil {
		t.Fatal(err)
	}
	es := core.Handle(protocol.Input{Kind: protocol.Receive, Connection: conn, At: t0, Sequence: 1, Message: cer})
	var candToken uint64
	for _, e := range es {
		if e.Kind == protocol.ValidatedCER {
			candToken = e.Token
		}
	}
	if candToken == 0 {
		t.Fatal("expected ValidatedCER token")
	}

	// Activate must enter SendingCEA and re-arm HandshakeTimer rather than opening immediately.
	es = core.Handle(protocol.Input{Kind: protocol.Activate, Connection: conn, At: t0, Token: candToken, Message: cer})
	if core.Snapshot().Phase() != protocol.SendingCEA {
		t.Fatalf("phase after Activate = %v, want SendingCEA", core.Snapshot().Phase())
	}
	if core.Snapshot().Timer(protocol.HandshakeTimer).Token == 0 {
		t.Fatal("SendingCEA did not arm HandshakeTimer")
	}
	var ceaSend protocol.Effect
	for _, e := range es {
		if e.Kind == protocol.Publish || e.Kind == protocol.HandshakeReady {
			t.Fatalf("unexpected early publication effect %v before CEA WrittenStage", e.Kind)
		}
		if e.Kind == protocol.Send {
			ceaSend = e
		}
	}
	if ceaSend.Token == 0 {
		t.Fatal("Activate did not emit CEA Send effect")
	}

	// QueueStage must NOT open or publish the connection.
	es = core.Handle(protocol.Input{
		Kind:       protocol.WriteResult,
		Connection: conn,
		At:         t0.Add(time.Millisecond),
		Token:      ceaSend.Token,
		Stage:      protocol.QueueStage,
		ReplyCode:  diam.Success,
	})
	if core.Snapshot().Phase() != protocol.SendingCEA {
		t.Fatalf("phase after CEA QueueStage = %v, want SendingCEA", core.Snapshot().Phase())
	}
	for _, e := range es {
		if e.Kind == protocol.Publish || e.Kind == protocol.HandshakeReady {
			t.Fatalf("CEA QueueStage prematurely emitted %v", e.Kind)
		}
	}

	// Messages received during SendingCEA must be Held.
	dwr, err := base.BuildDWR(nil, remote)
	if err != nil {
		t.Fatal(err)
	}
	es = core.Handle(protocol.Input{Kind: protocol.Receive, Connection: conn, At: t0.Add(2 * time.Millisecond), Sequence: 2, Message: dwr})
	if len(es) != 1 || es[0].Kind != protocol.Hold {
		t.Fatalf("receive during SendingCEA effects = %+v, want single Hold", es)
	}

	// WrittenStage transitions SendingCEA -> Open and emits Publish + HandshakeReady.
	es = core.Handle(protocol.Input{
		Kind:          protocol.WriteResult,
		Connection:    conn,
		At:            t0.Add(3 * time.Millisecond),
		Token:         ceaSend.Token,
		Stage:         protocol.WrittenStage,
		Bytes:         int64(ceaSend.Message.Len()),
		ExpectedBytes: int64(ceaSend.Message.Len()),
		ReplyCode:     diam.Success,
	})
	if core.Snapshot().Phase() != protocol.Open {
		t.Fatalf("phase after CEA WrittenStage = %v, want Open", core.Snapshot().Phase())
	}
	var pubToken uint64
	var sawPublish, sawReady bool
	for _, e := range es {
		if e.Kind == protocol.Publish {
			sawPublish = true
		}
		if e.Kind == protocol.HandshakeReady {
			sawReady = true
			pubToken = e.Token
		}
	}
	if !sawPublish || !sawReady || pubToken == 0 {
		t.Fatalf("CEA WrittenStage missing Publish/HandshakeReady: publish=%v ready=%v", sawPublish, sawReady)
	}

	// ReleaseAdmission opens watchdog in OKAY and arms Tw.
	_ = core.Handle(protocol.Input{Kind: protocol.ReleaseAdmission, Connection: conn, At: t0.Add(4 * time.Millisecond), Token: pubToken, Interval: 6 * time.Second})
	if core.Snapshot().Watchdog().State != watchdog.Okay {
		t.Fatalf("watchdog state = %s, want OKAY", core.Snapshot().Watchdog().State)
	}
	twTimer := core.Snapshot().Timer(protocol.WatchdogTimer)
	if twTimer.Token == 0 {
		t.Fatal("ReleaseAdmission did not arm WatchdogTimer")
	}

	// Watchdog expiry reserves and queues DWR; Pending must wait for WrittenStage.
	es = core.Handle(protocol.Input{Kind: protocol.TimerExpired, Connection: conn, Timer: protocol.WatchdogTimer, Token: twTimer.Token, At: twTimer.Deadline, AfterReceive: 1})
	var resToken uint64
	for _, e := range es {
		if e.Kind == protocol.ReserveIDs {
			resToken = e.Token
		}
	}
	if resToken == 0 {
		t.Fatal("WatchdogTimer expiry did not reserve DWR IDs")
	}
	es = core.Handle(protocol.Input{Kind: protocol.ReserveResult, Connection: conn, At: twTimer.Deadline, Token: resToken, Reservation: protocol.Reservation{Token: resToken, Hop: 42, End: 99}})
	var dwrSend protocol.Effect
	for _, e := range es {
		if e.Kind == protocol.Send {
			dwrSend = e
		}
	}
	if dwrSend.Token == 0 {
		t.Fatal("ReserveResult did not emit DWR Send")
	}
	// QueueStage must NOT mark Pending or arm Tw.
	_ = core.Handle(protocol.Input{Kind: protocol.WriteResult, Connection: conn, At: twTimer.Deadline, Token: dwrSend.Token, Stage: protocol.QueueStage})
	if core.Snapshot().Watchdog().Pending {
		t.Fatal("DWR QueueStage prematurely marked Pending")
	}
	if core.Snapshot().Timer(protocol.WatchdogTimer).Token != 0 {
		t.Fatal("DWR QueueStage prematurely armed WatchdogTimer")
	}

	// WrittenStage marks Pending and arms Tw from write completion time.
	writtenAt := twTimer.Deadline.Add(50 * time.Millisecond)
	_ = core.Handle(protocol.Input{
		Kind:          protocol.WriteResult,
		Connection:    conn,
		At:            writtenAt,
		Interval:      6 * time.Second,
		Token:         dwrSend.Token,
		Stage:         protocol.WrittenStage,
		Bytes:         int64(dwrSend.Message.Len()),
		ExpectedBytes: int64(dwrSend.Message.Len()),
	})
	if !core.Snapshot().Watchdog().Pending {
		t.Fatal("DWR WrittenStage did not mark Pending")
	}
	if got := core.Snapshot().Timer(protocol.WatchdogTimer).Deadline; !got.Equal(writtenAt.Add(6 * time.Second)) {
		t.Fatalf("WatchdogTimer deadline = %v, want %v", got, writtenAt.Add(6*time.Second))
	}

	// Observational error replies still report ProtocolReplyQueued on QueueStage.
	badReq := diam.NewMessage(999, diam.RequestFlag, 0, 77, 88, nil)
	es = core.Handle(protocol.Input{Kind: protocol.Receive, Connection: conn, At: writtenAt.Add(time.Millisecond), Sequence: 3, Message: badReq, Unhandled: true})
	var errSend protocol.Effect
	for _, e := range es {
		if e.Kind == protocol.Send {
			errSend = e
		}
	}
	if errSend.Token == 0 {
		t.Fatal("unhandled request did not emit error answer Send")
	}
	es = core.Handle(protocol.Input{Kind: protocol.WriteResult, Connection: conn, At: writtenAt.Add(2 * time.Millisecond), Token: errSend.Token, Stage: protocol.QueueStage, ReplyCode: diam.CommandUnsupported})
	var sawQueued bool
	for _, e := range es {
		if e.Kind == protocol.Notify && e.Notification.Reply == diam.ProtocolReplyQueued {
			sawQueued = true
		}
	}
	if !sawQueued {
		t.Fatal("error reply QueueStage did not emit ProtocolReplyQueued")
	}
}
