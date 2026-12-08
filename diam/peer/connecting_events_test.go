package peer

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/internal/logtest"
	"github.com/gomaja/go-diameter/diam/sm"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

type observedTransition struct {
	state      PeerState
	generation uint64
	hasReason  bool
	dynamic    bool
}

func collectTransitions(t *testing.T, events <-chan PeerEvent, stop func(PeerEvent) bool) []PeerEvent {
	t.Helper()
	deadline := time.After(3 * time.Second)
	var out []PeerEvent
	for {
		select {
		case e := <-events:
			out = append(out, e)
			if stop(e) {
				return out
			}
		case <-deadline:
			t.Fatalf("timed out waiting for peer event; collected %d events: %+v", len(out), summarizeTransitions(out))
		}
	}
}

func summarizeTransitions(events []PeerEvent) []observedTransition {
	out := make([]observedTransition, 0, len(events))
	for _, e := range events {
		out = append(out, observedTransition{
			state:      e.Peer.State,
			generation: e.Peer.Generation,
			hasReason:  e.Reason != nil,
			dynamic:    e.Peer.Dynamic,
		})
	}
	return out
}

func serveOnePeerHandshake(t *testing.T, remoteHost string, respondCEA bool) (string, <-chan net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
			if !respondCEA {
				continue
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				for {
					msg, err := diam.ReadMessage(conn, dict.Default)
					if err != nil {
						return
					}
					switch msg.Header.CommandCode {
					case diam.CapabilitiesExchange:
						ans := msg.Answer(diam.Success)
						ans.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(remoteHost)))
						ans.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
						ans.AddAVP(diam.NewAVP(avp.HostIPAddress, avp.Mbit, 0, datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))))
						ans.AddAVP(diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(1)))
						ans.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
						ans.AddAVP(diam.NewAVP(avp.ProductName, 0, 0, datatype.UTF8String("peer-test")))
						_, _ = ans.WriteTo(conn)
					case diam.DeviceWatchdog:
						ans := msg.Answer(diam.Success)
						ans.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(remoteHost)))
						ans.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
						_, _ = ans.WriteTo(conn)
					case diam.DisconnectPeer:
						ans := msg.Answer(diam.Success)
						ans.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(remoteHost)))
						ans.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
						_, _ = ans.WriteTo(conn)
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String(), accepted
}

func TestOnPeerEventExposesFastFailedDialConnectingTransition(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var manager *Manager
	events := make(chan PeerEvent, 16)
	failed := make(chan struct{}, 1)
	during := make(chan PeerSnapshot, 1)

	dialErr := errors.New("synthetic dial refused")
	var err error
	manager, err = New(Config{
		Settings: testSettings("local.example.net"),
		Logger:   slog.New(slog.DiscardHandler),
		Dial: func(context.Context, Endpoint) (net.Conn, error) {
			during <- manager.Peers()[0]
			return nil, dialErr
		},
		OnPeerEvent: func(ev PeerEvent) {
			events <- ev
			if ev.Reason != nil {
				select {
				case failed <- struct{}{}:
				default:
				}
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeManager(t, manager, nil)

	if err := manager.AddPeer(PeerConfig{
		Host:            "remote.example.net",
		Endpoints:       []Endpoint{{Network: "tcp", Address: "127.0.0.1:3868"}},
		NoAutoReconnect: true,
	}); err != nil {
		t.Fatal(err)
	}
	before := manager.Peers()[0]
	if before.State != Closed || before.Generation != 0 {
		t.Fatalf("before Start = %+v, want Closed gen 0", before)
	}
	if err := manager.Start(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-failed:
	case <-ctx.Done():
		t.Fatal("timed out waiting for dial failure event")
	}
	inDial := <-during
	if inDial.State != WaitConnAck || inDial.Generation != 1 {
		t.Fatalf("snapshot during Dial = state=%s gen=%d, want Wait-Conn-Ack gen 1", inDial.State, inDial.Generation)
	}
	after := manager.Peers()[0]
	if after.State != Closed || after.Generation != 1 {
		t.Fatalf("after dial failure = %+v, want Closed gen 1", after)
	}

	got := collectTransitions(t, events, func(e PeerEvent) bool { return e.Reason != nil })
	want := []observedTransition{
		{state: Closed, generation: 0, hasReason: false},
		{state: WaitConnAck, generation: 1, hasReason: false},
		{state: Closed, generation: 1, hasReason: true},
	}
	if !slices.Equal(summarizeTransitions(got), want) {
		t.Fatalf("transitions = %+v, want %+v", summarizeTransitions(got), want)
	}
	if !errors.Is(got[len(got)-1].Reason, dialErr) {
		t.Fatalf("final reason = %v, want %v", got[len(got)-1].Reason, dialErr)
	}
}

func TestOnPeerEventExposesOutboundLifecycleAndClosing(t *testing.T) {
	addr, _ := serveOnePeerHandshake(t, "remote.example.net", true)

	events := make(chan PeerEvent, 32)
	m, err := New(Config{
		Settings: testSettings("local.example.net"),
		Logger:   slog.New(slog.DiscardHandler),
		Timers:   Timers{TwInit: time.Hour, Connect: 2 * time.Second, CER: 2 * time.Second, Closing: 2 * time.Second},
		OnPeerEvent: func(ev PeerEvent) {
			events <- ev
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{
		Host:            "remote.example.net",
		Endpoints:       []Endpoint{{Network: "tcp", Address: addr}},
		NoAutoReconnect: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	openEvents := collectTransitions(t, events, func(e PeerEvent) bool {
		return e.Peer.State == IOpen && e.Peer.Watchdog == WatchdogOkay && e.Reason == nil
	})
	wantOpen := []observedTransition{
		{state: Closed, generation: 0, hasReason: false},
		{state: WaitConnAck, generation: 1, hasReason: false},
		{state: WaitICEA, generation: 1, hasReason: false},
		{state: IOpen, generation: 1, hasReason: true},
		{state: IOpen, generation: 1, hasReason: false},
	}
	if !slices.Equal(summarizeTransitions(openEvents), wantOpen) {
		t.Fatalf("open transitions = %+v, want %+v", summarizeTransitions(openEvents), wantOpen)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := m.Close(ctx, sm.DisconnectRebooting); err != nil {
		t.Fatal(err)
	}

	// Drain any events enqueued before Close finished.
	var closeEvents []PeerEvent
	deadline := time.After(time.Second)
	for {
		select {
		case ev := <-events:
			closeEvents = append(closeEvents, ev)
			if ev.Peer.State == Closed {
				goto done
			}
		case <-deadline:
			t.Fatalf("timed out waiting for Closing/Closed events; got %+v", summarizeTransitions(closeEvents))
		}
	}
done:
	var sawClosing, sawClosed bool
	for _, ev := range closeEvents {
		if ev.Peer.State == Closing {
			if ev.Peer.Generation != 1 {
				t.Fatalf("Closing generation = %d, want 1", ev.Peer.Generation)
			}
			sawClosing = true
		}
		if ev.Peer.State == Closed {
			if !sawClosing {
				t.Fatalf("Closed preceded Closing: %+v", summarizeTransitions(closeEvents))
			}
			if ev.Peer.Generation != 1 {
				t.Fatalf("Closed generation = %d, want 1", ev.Peer.Generation)
			}
			sawClosed = true
		}
	}
	if !sawClosing || !sawClosed {
		t.Fatalf("close events = %+v, want Closing then Closed", summarizeTransitions(closeEvents))
	}
}

func TestOnPeerEventExposesReconnectGenerations(t *testing.T) {
	addr, _ := serveOnePeerHandshake(t, "remote.example.net", true)
	clock := &fakeClock{}
	events := make(chan PeerEvent, 32)
	var mu sync.Mutex
	attempt := 0
	m, err := New(Config{
		Settings: testSettings("local.example.net"),
		Clock:    clock,
		Logger:   slog.New(slog.DiscardHandler),
		Timers:   Timers{Tc: time.Second, TwInit: time.Hour, Connect: 2 * time.Second, CER: 2 * time.Second, Closing: 2 * time.Second},
		Dial: func(ctx context.Context, ep Endpoint) (net.Conn, error) {
			mu.Lock()
			attempt++
			n := attempt
			mu.Unlock()
			if n == 1 {
				return nil, errors.New("first attempt refused")
			}
			var d net.Dialer
			return d.DialContext(ctx, ep.Network, ep.Address)
		},
		OnPeerEvent: func(ev PeerEvent) { events <- ev },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeManager(t, m, nil)
	if err := m.AddPeer(PeerConfig{
		Host:      "remote.example.net",
		Endpoints: []Endpoint{{Network: "tcp", Address: addr}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	first := collectTransitions(t, events, func(e PeerEvent) bool {
		return e.Peer.State == Closed && e.Reason != nil
	})
	wantFirst := []observedTransition{
		{state: Closed, generation: 0, hasReason: false},
		{state: WaitConnAck, generation: 1, hasReason: false},
		{state: Closed, generation: 1, hasReason: true},
	}
	if !slices.Equal(summarizeTransitions(first), wantFirst) {
		t.Fatalf("first attempt = %+v, want %+v", summarizeTransitions(first), wantFirst)
	}

	deadline := time.Now().Add(time.Second)
	for clock.timerCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	clock.fire()

	second := collectTransitions(t, events, func(e PeerEvent) bool {
		return e.Peer.State == IOpen && e.Peer.Watchdog == WatchdogOkay && e.Reason == nil
	})
	wantSecond := []observedTransition{
		{state: WaitConnAck, generation: 2, hasReason: false},
		{state: WaitICEA, generation: 2, hasReason: false},
		{state: IOpen, generation: 2, hasReason: true},
		{state: IOpen, generation: 2, hasReason: false},
	}
	if !slices.Equal(summarizeTransitions(second), wantSecond) {
		t.Fatalf("reconnect attempt = %+v, want %+v", summarizeTransitions(second), wantSecond)
	}
}

func TestOnPeerEventExposesElectionStatesAndSkipsDuplicateSelfTransitions(t *testing.T) {
	t.Run("WaitConnAckElect_rDisc_back_to_WaitConnAck_and_dup_CER", func(t *testing.T) {
		events := make(chan PeerEvent, 32)
		m, err := New(Config{
			Settings:    testSettings("local.example.net"),
			Clock:       &fakeClock{},
			Logger:      slog.New(slog.DiscardHandler),
			OnPeerEvent: func(e PeerEvent) { events <- e },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)

		a := &actor{
			m:          m,
			cfg:        PeerConfig{Host: "remote.example.net", NoAutoReconnect: true},
			state:      WaitConnAck,
			dialing:    true,
			pendingGen: 1,
			nextGen:    1,
			events:     make(chan event, 16),
			done:       make(chan struct{}),
		}
		a.publish(nil)

		// Inbound CER transitions WaitConnAck (gen 1) -> WaitConnAckElect (gen 2).
		rConn := newFakeConn()
		defer rConn.Close()
		rSess := &session{m: m, c: rConn, inbound: true, writes: make(chan writeRequest, 8), closed: make(chan struct{})}
		if err := rSess.initProtocol(); err != nil {
			t.Fatal(err)
		}
		meta := &smpeer.Metadata{OriginHost: "remote.example.net", OriginRealm: "example.net"}
		a.onCER(event{kind: rConnCER, s: rSess, msg: capabilitiesExchangeRequest(t), meta: meta})
		if a.state != WaitConnAckElect {
			t.Fatalf("state = %s, want Wait-Conn-Ack/Elect", a.state)
		}

		// Duplicate CER in WaitConnAckElect stays in WaitConnAckElect and must NOT emit a state transition.
		dupConn := newFakeConn()
		defer dupConn.Close()
		dupSess := &session{m: m, c: dupConn, inbound: true, writes: make(chan writeRequest, 8), closed: make(chan struct{})}
		a.onCER(event{kind: rConnCER, s: dupSess, msg: capabilitiesExchangeRequest(t), meta: meta})
		if a.state != WaitConnAckElect {
			t.Fatalf("state after dup CER = %s, want Wait-Conn-Ack/Elect", a.state)
		}

		// Responder disconnects -> WaitConnAckElect (gen 2) -> WaitConnAck (gen 1, pending dial).
		a.onGone(rSess)
		if a.state != WaitConnAck {
			t.Fatalf("state after rDisc = %s, want Wait-Conn-Ack", a.state)
		}

		got := collectTransitions(t, events, func(e PeerEvent) bool {
			return e.Peer.State == WaitConnAck && len(events) == 0 && e.Peer.Generation == 1
		})
		// We may have stopped on the initial WaitConnAck; wait for the 3rd event explicitly.
		for len(got) < 3 {
			select {
			case e := <-events:
				got = append(got, e)
			case <-time.After(time.Second):
				t.Fatalf("only got %d events: %+v", len(got), summarizeTransitions(got))
			}
		}
		// Ensure no spurious 4th event arrived from duplicate CER.
		select {
		case extra := <-events:
			t.Fatalf("unexpected extra event after duplicate CER: %+v", summarizeTransitions([]PeerEvent{extra}))
		case <-time.After(50 * time.Millisecond):
		}
		want := []observedTransition{
			{state: WaitConnAck, generation: 1, hasReason: false},
			{state: WaitConnAckElect, generation: 2, hasReason: false},
			{state: WaitConnAck, generation: 1, hasReason: false},
		}
		if !slices.Equal(summarizeTransitions(got), want) {
			t.Fatalf("transitions = %+v, want %+v", summarizeTransitions(got), want)
		}
	})

	t.Run("WaitICEA_to_WaitReturns_dup_CER_and_rDisc", func(t *testing.T) {
		events := make(chan PeerEvent, 32)
		// Local host < remote host so election stays in WaitReturns (loser waits for iCEA).
		m, err := New(Config{
			Settings:    testSettings("aaa.example.net"),
			Clock:       &fakeClock{},
			Logger:      slog.New(slog.DiscardHandler),
			OnPeerEvent: func(e PeerEvent) { events <- e },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)

		iConn := newFakeConn()
		defer iConn.Close()
		iSess := &session{m: m, c: iConn, gen: 1, writes: make(chan writeRequest, 8), closed: make(chan struct{})}
		a := &actor{
			m:       m,
			cfg:     PeerConfig{Host: "zzz.example.net", NoAutoReconnect: true},
			state:   WaitICEA,
			i:       iSess,
			nextGen: 1,
			events:  make(chan event, 16),
			done:    make(chan struct{}),
		}
		iSess.actor = a
		a.publish(nil)

		rConn := newFakeConn()
		defer rConn.Close()
		rSess := &session{m: m, c: rConn, inbound: true, writes: make(chan writeRequest, 8), closed: make(chan struct{})}
		if err := rSess.initProtocol(); err != nil {
			t.Fatal(err)
		}
		meta := &smpeer.Metadata{OriginHost: "zzz.example.net", OriginRealm: "example.net"}
		a.onCER(event{kind: rConnCER, s: rSess, msg: capabilitiesExchangeRequest(t), meta: meta})
		if a.state != WaitReturns {
			t.Fatalf("state = %s, want Wait-Returns", a.state)
		}

		// Duplicate CER in WaitReturns stays in WaitReturns and emits no duplicate event.
		dupConn := newFakeConn()
		defer dupConn.Close()
		dupSess := &session{m: m, c: dupConn, inbound: true, writes: make(chan writeRequest, 8), closed: make(chan struct{})}
		a.onCER(event{kind: rConnCER, s: dupSess, msg: capabilitiesExchangeRequest(t), meta: meta})
		if a.state != WaitReturns {
			t.Fatalf("state after dup CER = %s, want Wait-Returns", a.state)
		}

		// Responder disconnects -> WaitReturns (gen 2) -> WaitICEA (gen 1, surviving initiator).
		a.onGone(rSess)
		if a.state != WaitICEA {
			t.Fatalf("state after rDisc = %s, want Wait-I-CEA", a.state)
		}

		var got []PeerEvent
		for len(got) < 3 {
			select {
			case e := <-events:
				got = append(got, e)
			case <-time.After(time.Second):
				t.Fatalf("only got %d events: %+v", len(got), summarizeTransitions(got))
			}
		}
		select {
		case extra := <-events:
			t.Fatalf("unexpected extra event after duplicate CER: %+v", summarizeTransitions([]PeerEvent{extra}))
		case <-time.After(50 * time.Millisecond):
		}
		want := []observedTransition{
			{state: WaitICEA, generation: 1, hasReason: false},
			{state: WaitReturns, generation: 2, hasReason: false},
			{state: WaitICEA, generation: 1, hasReason: false},
		}
		if !slices.Equal(summarizeTransitions(got), want) {
			t.Fatalf("transitions = %+v, want %+v", summarizeTransitions(got), want)
		}
	})
}

func TestOnPeerEventExposesDiscoveredConnectingTransitions(t *testing.T) {
	addr, _ := serveOnePeerHandshake(t, "dyn.example.net", true)
	events := make(chan PeerEvent, 32)
	m, err := New(Config{
		Settings:    testSettings("local.example.net"),
		Logger:      slog.New(slog.DiscardHandler),
		Timers:      Timers{TwInit: time.Hour, Connect: 2 * time.Second, CER: 2 * time.Second, Closing: 2 * time.Second},
		OnPeerEvent: func(e PeerEvent) { events <- e },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeManager(t, m, nil)
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	lease, err := m.AcquireDiscovered(ctx, Discovery{
		Peer: PeerConfig{
			Host:            "dyn.example.net",
			Endpoints:       []Endpoint{{Network: "tcp", Address: addr}},
			NoAutoReconnect: true,
		},
		Realm:          "example.net",
		ApplicationIDs: []uint32{4},
		ExpiresAt:      time.Now().Add(time.Hour),
		Validate: func(diam.Conn, *smpeer.Metadata) (time.Time, error) {
			return time.Now().Add(time.Hour), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease.Release(context.Background()) }()

	got := collectTransitions(t, events, func(e PeerEvent) bool {
		return e.Peer.State == IOpen && e.Peer.Watchdog == WatchdogOkay && e.Reason == nil
	})
	want := []observedTransition{
		{state: Closed, generation: 0, hasReason: false, dynamic: true},
		{state: WaitConnAck, generation: 1, hasReason: false, dynamic: true},
		{state: WaitICEA, generation: 1, hasReason: false, dynamic: true},
		{state: IOpen, generation: 1, hasReason: true, dynamic: true},
		{state: IOpen, generation: 1, hasReason: false, dynamic: true},
	}
	if !slices.Equal(summarizeTransitions(got), want) {
		t.Fatalf("discovered transitions = %+v, want %+v", summarizeTransitions(got), want)
	}
}

func TestOnPeerEventConnectingQueueOverflowLogsAndDoesNotBlock(t *testing.T) {
	records := logtest.New()
	blocked := make(chan struct{})
	entered := make(chan struct{}, 1)
	m, err := New(Config{
		Settings: testSettings("local.example.net"),
		Logger:   records.Logger(),
		Limits:   Limits{Events: 1},
		Dial: func(context.Context, Endpoint) (net.Conn, error) {
			return nil, errors.New("refused")
		},
		OnPeerEvent: func(PeerEvent) {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-blocked
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		close(blocked)
		closeManager(t, m, nil)
	}()

	if err := m.AddPeer(PeerConfig{
		Host:            "remote.example.net",
		Endpoints:       []Endpoint{{Network: "tcp", Address: "127.0.0.1:3868"}},
		NoAutoReconnect: true,
	}); err != nil {
		t.Fatal(err)
	}
	<-entered
	// Fill the 1-slot queue so subsequent connecting/closed notifications overflow.
	m.notify(PeerEvent{Peer: PeerSnapshot{Host: "filler.example.net"}})

	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snap := m.Peers()[0]
		if snap.State == Closed && snap.Generation == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	snap := m.Peers()[0]
	if snap.State != Closed || snap.Generation != 1 {
		t.Fatalf("actor blocked on full event queue: snapshot=%+v", snap)
	}
	drops := records.RecordsWithMessage("peer: event queue full; event dropped")
	if len(drops) == 0 {
		t.Fatal("expected dropped connecting/closed event warning")
	}
}

func TestStepIAckFailureDoesNotEmitDuplicateNilReasonClosed(t *testing.T) {
	events := make(chan PeerEvent, 16)
	m, err := New(Config{
		Settings:    testSettings("local.example.net"),
		Clock:       &fakeClock{},
		Logger:      slog.New(slog.DiscardHandler),
		OnPeerEvent: func(e PeerEvent) { events <- e },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeManager(t, m, nil)

	// Invalid HostIPAddresses makes synchronous CER build fail inside step(iAck).
	m.cfg.Settings.HostIPAddresses = []datatype.Address{{}}
	c := newFakeConn()
	defer c.Close()
	s := &session{m: m, c: c, gen: 1, writes: make(chan writeRequest, 8), closed: make(chan struct{})}
	a := &actor{
		m:          m,
		cfg:        PeerConfig{Host: "remote.example.net", NoAutoReconnect: true},
		state:      WaitConnAck,
		dialing:    false,
		pendingGen: 1,
		nextGen:    1,
		i:          s,
		events:     make(chan event, 16),
		done:       make(chan struct{}),
	}
	s.actor = a
	if err := s.initProtocol(); err != nil {
		t.Fatal(err)
	}
	a.publish(nil)

	a.step(iAck, s, nil)
	if a.state != Closed {
		t.Fatalf("state = %s, want Closed", a.state)
	}
	var got []PeerEvent
	for len(got) < 2 {
		select {
		case e := <-events:
			got = append(got, e)
		case <-time.After(time.Second):
			t.Fatalf("got %d events: %+v", len(got), summarizeTransitions(got))
		}
	}
	select {
	case extra := <-events:
		t.Fatalf("spurious trailing event after iAck failure: %+v", summarizeTransitions([]PeerEvent{extra}))
	case <-time.After(50 * time.Millisecond):
	}
	want := []observedTransition{
		{state: WaitConnAck, generation: 1, hasReason: false},
		{state: Closed, generation: 1, hasReason: true},
	}
	if !slices.Equal(summarizeTransitions(got), want) {
		t.Fatalf("transitions = %+v, want %+v", summarizeTransitions(got), want)
	}
}
