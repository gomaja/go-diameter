package peer

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/internal/base"
	"github.com/gomaja/go-diameter/diam/sm"
)

func TestRuntimeAddPeerInitialDial(t *testing.T) {
	for _, concurrent := range []bool{false, true} {
		t.Run(map[bool]string{false: "started", true: "concurrent"}[concurrent], func(t *testing.T) {
			clock := &fakeClock{}
			var attempts atomic.Int32
			events := make(chan PeerEvent, 16)
			m, err := New(Config{Settings: testSettings("local.example.net"), Clock: clock, OnPeerEvent: func(e PeerEvent) { events <- e }, Dial: func(context.Context, Endpoint) (net.Conn, error) {
				attempts.Add(1)
				return nil, errors.New("dial failed")
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer closeManager(t, m, nil)
			started := make(chan error, 1)
			startManager := func() { started <- m.Start(context.Background()) }
			if concurrent {
				go startManager()
			} else {
				startManager()
			}
			cfg := PeerConfig{Host: "known.example.net", Endpoints: []Endpoint{{Address: "example.net:3868"}}, NoAutoReconnect: true}
			if err := m.AddPeer(cfg); err != nil {
				t.Fatal(err)
			}
			if err := <-started; err != nil {
				t.Fatal(err)
			}
			for _, state := range []PeerState{Closed, WaitConnAck, Closed} {
				select {
				case e := <-events:
					if e.Peer.State != state {
						t.Fatalf("event=%+v want %s", e, state)
					}
				case <-time.After(time.Second):
					t.Fatalf("missing %s event", state)
				}
			}
			clock.fire()
			a := m.peers["known.example.net"]
			barrier := make(chan struct{})
			a.post(event{testHook: func() { close(barrier) }})
			<-barrier
			if attempts.Load() != 1 || clock.timerCount() != 1 {
				t.Fatalf("attempts=%d timers=%d", attempts.Load(), clock.timerCount())
			}
		})
	}
}

const staticHost = "known.example.net"

func staticManager(t *testing.T, cfg Config) *Manager {
	t.Helper()
	cfg.Settings = testSettings("local.example.net")
	m, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := &diam.Server{Dict: m.dictionary()}
	if err := m.BindServer(srv); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeManager(t, m, srv) })
	return m
}

func staticResult[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for peer operation")
	}
	var zero T
	return zero
}

func removeAsync(m *Manager, ctx context.Context, opts ...RemovePeerOptions) <-chan error {
	done := make(chan error, 1)
	go func() { done <- m.RemovePeer(ctx, staticHost, opts...) }()
	return done
}

// Exercise the native request gate, codec, and reader without a listener.
func staticInbound(t *testing.T, m *Manager, host string, want uint32) net.Conn {
	t.Helper()
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = remote.Close() })
	c, err := m.server.NewConn(local)
	if err != nil {
		t.Fatal(err)
	}
	if m.acceptConnection(c) == nil {
		t.Fatal("accept failed")
	}
	cer, err := base.BuildCER(m.dictionary(), testBase(host))
	if err != nil {
		t.Fatal(err)
	}
	write(t, remote, cer)
	if got := code(t, read(t, remote)); got != want {
		t.Fatalf("CEA result %d, want %d", got, want)
	}
	if want == diam.Success {
		// DWA proves the actor has processed the CEA write completion.
		dwr, err := base.BuildDWR(m.dictionary(), testBase(host))
		if err != nil {
			t.Fatal(err)
		}
		write(t, remote, dwr)
		if code(t, read(t, remote)) != diam.Success {
			t.Fatal("DWR rejected")
		}
	}
	return remote
}

func staticDPR(t *testing.T, c net.Conn, want sm.DisconnectCause) *diam.Message {
	t.Helper()
	dpr := read(t, c)
	cause, err := base.ValidateDPR(dpr)
	if err != nil || dpr.Header.CommandCode != diam.DisconnectPeer || dpr.Header.CommandFlags&diam.RequestFlag == 0 || cause != uint32(want) {
		t.Fatalf("DPR=%+v cause=%d want %d err=%v", dpr.Header, cause, want, err)
	}
	return dpr
}

func staticDPA(t *testing.T, c net.Conn, dpr *diam.Message) {
	t.Helper()
	answer, err := base.BuildDPA(dpr, testBase(staticHost))
	if err != nil {
		t.Fatal(err)
	}
	write(t, c, answer)
}

func TestRuntimeAddPeerValidation(t *testing.T) {
	dial := make(chan Endpoint, 1)
	m := staticManager(t, Config{Dial: func(_ context.Context, e Endpoint) (net.Conn, error) { dial <- e; return nil, net.ErrClosed }})
	bad := []PeerConfig{
		{}, {Host: "bad host"}, {Host: "LOCAL.example.net"}, {Host: staticHost, ConnectTimeout: -1},
		{Host: staticHost, ClosingTimeout: -1}, {Host: staticHost, CERTimeout: -1},
		{Host: staticHost, Watchdog: &PeerWatchdogConfig{Interval: time.Millisecond}},
		{Host: staticHost, Endpoints: []Endpoint{{}}},
		{Host: staticHost, Endpoints: []Endpoint{{Network: "udp", Address: "example.net"}}},
		{Host: staticHost, Endpoints: []Endpoint{{Network: "sctp", Address: "example.net", TLSConfig: &tls.Config{}}}},
	}
	for range 2 {
		for _, cfg := range bad {
			if err := m.AddPeer(cfg); err == nil {
				t.Fatalf("accepted invalid peer %+v", cfg)
			}
		}
		if !m.hasStarted() {
			if err := m.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
	cfg := PeerConfig{Host: staticHost, NoAutoReconnect: true, Endpoints: []Endpoint{{Address: "example.net:3868", TLSConfig: &tls.Config{ServerName: staticHost}}}}
	if err := m.AddPeer(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Endpoints[0].Address = "changed"
	cfg.Endpoints[0].TLSConfig.ServerName = "changed"
	ep := staticResult(t, dial)
	if ep.Address != "example.net:3868" || ep.TLSConfig.ServerName != staticHost {
		t.Fatalf("caller mutations leaked into endpoint %+v", ep)
	}
	if err := m.AddPeer(PeerConfig{Host: "KNOWN.example.net"}); err == nil {
		t.Fatal("duplicate accepted")
	}
	if err := m.AddPeer(PeerConfig{Host: "inbound.example.net"}); err != nil {
		t.Fatal(err)
	}
	if got := m.Peers()[0]; got.State != Closed || got.Generation != 0 {
		t.Fatalf("inbound-only peer dialed: %+v", got)
	}
}

func TestRemovePeerOutboundCauses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause sm.DisconnectCause
	}{
		{"default", sm.DisconnectDoNotWantToTalkToYou}, {"reboot", sm.DisconnectRebooting}, {"busy", sm.DisconnectBusy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := &fakeClock{}
			local, c := net.Pipe()
			var dials atomic.Int32
			terminal := make(chan PeerEvent, 1)
			m := staticManager(t, Config{Clock: clock, Dial: func(context.Context, Endpoint) (net.Conn, error) {
				dials.Add(1)
				return local, nil
			}, OnPeerEvent: func(e PeerEvent) {
				if errors.Is(e.Reason, ErrPeerRemoved) {
					terminal <- e
				}
			}})
			t.Cleanup(func() { _ = c.Close() })
			if err := m.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := m.AddPeer(PeerConfig{Host: staticHost, Endpoints: []Endpoint{{Address: "example.net:3868"}}}); err != nil {
				t.Fatal(err)
			}
			write(t, c, correlationCEA(t, read(t, c), staticHost))
			awaitState(t, m, IOpen)
			var opts []RemovePeerOptions
			if tc.name != "default" {
				opts = []RemovePeerOptions{{Cause: &tc.cause}}
			}
			done := removeAsync(m, t.Context(), opts...)
			dpr := staticDPR(t, c, tc.cause)
			staticDPA(t, c, dpr)
			if err := staticResult(t, done); err != nil {
				t.Fatal(err)
			}
			correlationEOF(t, c)
			if e := staticResult(t, terminal); e.Peer.State != Closed || e.Peer.Eligible || e.Reason != ErrPeerRemoved {
				t.Fatalf("terminal event=%+v", e)
			}
			clock.fire()
			if len(m.Peers()) != 0 || dials.Load() != 1 {
				t.Fatalf("peers=%v dials=%d", m.Peers(), dials.Load())
			}
		})
	}
}

func TestRemovePeerBeforeStartAndRoutePruning(t *testing.T) {
	m := staticManager(t, Config{})
	hosts := []datatype.DiameterIdentity{"a.example.net", staticHost, "b.example.net"}
	for _, host := range hosts {
		if err := m.AddPeer(PeerConfig{Host: host}); err != nil {
			t.Fatal(err)
		}
	}
	routes := []Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: hosts}, {Realm: "only.net", ApplicationID: 4, PeerHosts: hosts[1:2]}}
	if err := m.SetRoutes(routes); err != nil {
		t.Fatal(err)
	}
	original := m.routes.Load()
	key := routeKey{"example.net", 4}
	old := m.peers[staticHost]
	m.dynamicRoutes[key] = []dynamicRoute{{actor: m.peers["a.example.net"], expires: time.Now().Add(time.Hour)}}
	c := staticInbound(t, m, staticHost, diam.Success)
	done := removeAsync(m, t.Context())
	dpr := staticDPR(t, c, sm.DisconnectDoNotWantToTalkToYou)
	if old.snapshot().Eligible || m.HasRoute("only.net", 4) || m.CanRenewAcceptedCER(old.activeSession.Load().c) {
		t.Fatal("retiring actor remains available")
	}
	if _, err := m.Send(t.Context(), outboundRequest(staticHost, "example.net")); !errors.Is(err, ErrUnableToDeliver) {
		t.Fatalf("direct send=%v", err)
	}
	if err := m.AddPeer(PeerConfig{Host: "KNOWN.EXAMPLE.NET"}); !errors.Is(err, ErrPeerRemoving) {
		t.Fatalf("add while removing=%v", err)
	}
	next := m.routes.Load()
	if len(next.entries) != 2 || !m.HasExactRoute("only.net", 4) || !slices.Equal(next.entries[key], []string{"a.example.net", "b.example.net"}) || len(original.entries[key]) != 3 || len(m.dynamicRoutes[key]) != 1 {
		t.Fatalf("invalid pruning: %v", next.entries)
	}
	if err := m.SetRoutes(routes); !errors.Is(err, ErrPeerRemoving) || m.routes.Load() != next {
		t.Fatalf("SetRoutes during removal=%v", err)
	}
	correlationEOF(t, staticInbound(t, m, staticHost, diam.UnknownPeer))
	staticDPA(t, c, dpr)
	if err := staticResult(t, done); err != nil {
		t.Fatal(err)
	}
	staticResult(t, old.done)
	if err := m.SetRoutes(routes); !errors.Is(err, ErrPeerNotFound) || m.routes.Load() != next {
		t.Fatalf("SetRoutes after removal=%v", err)
	}
	correlationEOF(t, staticInbound(t, m, staticHost, diam.UnknownPeer))
	if err := m.AddPeer(PeerConfig{Host: staticHost}); err != nil {
		t.Fatal(err)
	}
	if a := m.peers[staticHost]; a == old || a.retiring.Load() || m.routes.Load() != next {
		t.Fatal("stale registration or route resurrected")
	}
	if err := m.RemovePeer(t.Context(), "KNOWN.example.net"); err != nil {
		t.Fatal(err)
	}
}

func staticPair(t *testing.T, clock *fakeClock) (*Manager, net.Conn, net.Conn) {
	t.Helper()
	m := staticManager(t, Config{Clock: clock})
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	hosts := []datatype.DiameterIdentity{staticHost, "other.example.net"}
	for _, h := range hosts {
		if err := m.AddPeer(PeerConfig{Host: h}); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: hosts}}); err != nil {
		t.Fatal(err)
	}
	return m, staticInbound(t, m, staticHost, diam.Success), staticInbound(t, m, string(hosts[1]), diam.Success)
}

func TestRemovePeerFailover(t *testing.T) {
	for _, stage := range []string{"reserved", "selected", "sent"} {
		t.Run(stage, func(t *testing.T) {
			m, c, other := staticPair(t, &fakeClock{})
			s := m.peers[staticHost].activeSession.Load()
			entered, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			t.Cleanup(unblock)
			pause := func() { close(entered); <-release }
			switch stage {
			case "reserved":
				s.beforeAdmission = sync.OnceFunc(pause)
			case "selected":
				s.beforePublication = func(msg *diam.Message) {
					if msg.Header.ApplicationID != 0 {
						pause()
					}
				}
			}
			result := sendAsync(m, t.Context(), outboundRequest("", "example.net"))
			var first *diam.Message
			if stage == "sent" {
				first = read(t, c)
			} else {
				staticResult(t, entered)
			}
			done := removeAsync(m, t.Context())
			retry := read(t, other)
			if got := retry.Header.CommandFlags&diam.RetransmittedFlag != 0; got != (stage == "sent") {
				t.Fatalf("unexpected T flag: %+v", retry.Header)
			}
			if first != nil && (retry.Header.EndToEndID != first.Header.EndToEndID || retry.Header.HopByHopID == first.Header.HopByHopID) {
				t.Fatalf("retry=%+v original=%+v", retry.Header, first.Header)
			}
			unblock()
			write(t, other, retry.Answer(diam.Success))
			if out := staticResult(t, result); out.err != nil || out.answer == nil {
				t.Fatalf("retry result=%+v", out)
			}
			staticDPA(t, c, staticDPR(t, c, sm.DisconnectDoNotWantToTalkToYou))
			if err := staticResult(t, done); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRemovePeerValidationAndShutdown(t *testing.T) {
	m := staticManager(t, Config{})
	cfg := PeerConfig{Host: staticHost}
	if err := m.AddPeer(cfg); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	invalid := sm.DisconnectCause(3)
	var nilCtx context.Context
	for _, tc := range []struct {
		ctx  context.Context
		host datatype.DiameterIdentity
		opts []RemovePeerOptions
		want error
	}{
		{nilCtx, staticHost, nil, nil},
		{cancelled, staticHost, nil, context.Canceled},
		{t.Context(), "", nil, nil},
		{t.Context(), "bad host", nil, nil},
		{t.Context(), "unknown.example.net", nil, ErrPeerNotFound},
		{t.Context(), staticHost, []RemovePeerOptions{{}, {}}, nil},
		{t.Context(), staticHost, []RemovePeerOptions{{Cause: &invalid}}, nil},
	} {
		err := m.RemovePeer(tc.ctx, tc.host, tc.opts...)
		if err == nil || tc.want != nil && !errors.Is(err, tc.want) || m.peers[staticHost].retiring.Load() {
			t.Fatalf("RemovePeer(%q)=%v want %v", tc.host, err, tc.want)
		}
	}
	a := m.peers[staticHost]
	a.discovery.Store(&discoveryState{expires: time.Now().Add(time.Hour)})
	if err := m.RemovePeer(t.Context(), staticHost); !errors.Is(err, ErrPeerDynamic) {
		t.Fatalf("dynamic removal=%v", err)
	}
	a.discovery.Store(nil)
	if err := m.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{Host: "other.example.net"}); !errors.Is(err, ErrDraining) {
		t.Fatalf("add while draining=%v", err)
	}
	if err := m.RemovePeer(t.Context(), staticHost); !errors.Is(err, ErrDraining) {
		t.Fatalf("remove while draining=%v", err)
	}
	if err := m.Close(t.Context(), sm.DisconnectBusy); err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(cfg); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("add after close=%v", err)
	}
	if err := m.RemovePeer(t.Context(), staticHost); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("remove after close=%v", err)
	}
}

func TestRemovePeerDisconnectTimeout(t *testing.T) {
	for _, bad := range []bool{false, true} {
		t.Run(map[bool]string{false: "missing", true: "mismatch"}[bad], func(t *testing.T) {
			clock := &fakeClock{}
			m, c, other := staticPair(t, clock)
			done := removeAsync(m, t.Context())
			dpr := staticDPR(t, c, sm.DisconnectDoNotWantToTalkToYou)
			awaitState(t, m, Closing)
			mark := clock.timerCount()
			if bad {
				dpr.Header.HopByHopID++
				staticDPA(t, c, dpr)
			}
			// The other peer must still work during and after the timeout.
			for i := range 2 {
				result := sendAsync(m, t.Context(), outboundRequest("", "example.net"))
				req := read(t, other)
				write(t, other, req.Answer(diam.Success))
				if got := staticResult(t, result); got.err != nil {
					t.Fatal(got.err)
				}
				if i == 0 {
					completionFireRequestTimer(t, clock, mark-1)
					if err := staticResult(t, done); !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("removal error=%v", err)
					}
					correlationEOF(t, c)
				}
			}
			if len(m.Peers()) != 1 || !m.HasRoute("example.net", 4) {
				t.Fatalf("wrong peer removed: %+v", m.Peers())
			}
		})
	}
}

func TestRemovePeerApplicationGrace(t *testing.T) {
	for _, mode := range []string{"answered", "unanswered", "no-alternate", "close"} {
		t.Run(mode, func(t *testing.T) {
			clock := &fakeClock{}
			m, c, other := staticPair(t, clock)
			host := staticHost
			if mode == "no-alternate" {
				host = ""
				if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{staticHost}}}); err != nil {
					t.Fatal(err)
				}
			}
			result := sendAsync(m, t.Context(), outboundRequest(host, "example.net"))
			request := read(t, c)
			mark := clock.timerCount()
			done := removeAsync(m, t.Context())
			clock.waitTimers(t, mark+1)
			awaitEligible(t, m, false)
			var closed chan error
			switch mode {
			case "answered", "no-alternate":
				write(t, c, request.Answer(diam.Success))
				if out := staticResult(t, result); out.err != nil || out.answer == nil {
					t.Fatalf("answer during grace=%+v", out)
				}
			case "unanswered":
				completionFireRequestTimer(t, clock, mark)
			case "close":
				_ = other.Close()
				closed = make(chan error, 1)
				go func() { closed <- m.Close(t.Context(), sm.DisconnectRebooting) }()
			}
			dpr := staticDPR(t, c, sm.DisconnectDoNotWantToTalkToYou)
			staticDPA(t, c, dpr)
			if err := staticResult(t, done); err != nil {
				t.Fatal(err)
			}
			if mode == "unanswered" || mode == "close" {
				if out := staticResult(t, result); !errors.Is(out.err, ErrFailover) {
					t.Fatalf("unanswered direct request=%+v", out)
				}
			}
			if closed != nil {
				if err := staticResult(t, closed); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// Done is first consulted after the caller has joined the committed removal.
type removalWaitContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (ctx *removalWaitContext) Done() <-chan struct{} {
	ctx.once.Do(func() { close(ctx.waiting) })
	return ctx.Context.Done()
}

func TestRemovePeerJoin(t *testing.T) {
	m := staticManager(t, Config{Clock: &fakeClock{}})
	if err := m.AddPeer(PeerConfig{Host: staticHost}); err != nil {
		t.Fatal(err)
	}
	c := staticInbound(t, m, staticHost, diam.Success)
	cause := sm.DisconnectBusy
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first := removeAsync(m, ctx, RemovePeerOptions{Cause: &cause})
	dpr := staticDPR(t, c, cause)
	cause = sm.DisconnectRebooting
	cancel()
	if err := staticResult(t, first); !errors.Is(err, context.Canceled) {
		t.Fatalf("first waiter=%v", err)
	}
	if err := m.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	join := &removalWaitContext{Context: t.Context(), waiting: make(chan struct{})}
	second := removeAsync(m, join, RemovePeerOptions{Cause: &cause})
	staticResult(t, join.waiting)
	closed := make(chan error, 1)
	go func() { closed <- m.Close(t.Context(), cause) }()
	until := time.Now().Add(time.Second)
	for !m.isClosing() {
		if time.Now().After(until) {
			t.Fatal("Close did not start")
		}
		time.Sleep(time.Millisecond)
	}
	joinCtx, stop := context.WithCancel(t.Context())
	defer stop()
	thirdCtx := &removalWaitContext{Context: joinCtx, waiting: make(chan struct{})}
	third := removeAsync(m, thirdCtx)
	staticResult(t, thirdCtx.waiting)
	stop()
	if err := staticResult(t, third); !errors.Is(err, context.Canceled) {
		t.Fatalf("third waiter=%v", err)
	}
	staticDPA(t, c, dpr)
	if err := staticResult(t, second); err != nil {
		t.Fatal(err)
	}
	if err := staticResult(t, closed); err != nil {
		t.Fatal(err)
	}
	correlationEOF(t, c)
}

func TestRemovePeerHandlerGrace(t *testing.T) {
	clock := &fakeClock{}
	m := staticManager(t, Config{Clock: clock})
	entered, release := make(chan struct{}, 2), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	written := make(chan error, 2)
	m.HandleIdx(diam.ALL_CMD_INDEX, diam.HandlerFunc(func(c diam.Conn, msg *diam.Message) {
		entered <- struct{}{}
		<-release
		_, err := msg.Answer(diam.Success).WriteTo(c)
		written <- err
	}))
	if err := m.AddPeer(PeerConfig{Host: staticHost}); err != nil {
		t.Fatal(err)
	}
	c := staticInbound(t, m, staticHost, diam.Success)
	write(t, c, handlerApplicationRequest(t))
	staticResult(t, entered)
	mark := clock.timerCount()
	done := removeAsync(m, t.Context())
	clock.waitTimers(t, mark+1)
	second := handlerApplicationRequest(t)
	second.Header.HopByHopID++
	write(t, c, second)
	if got := code(t, read(t, c)); got != diam.TooBusy {
		t.Fatalf("new request result=%d", got)
	}
	unblock()
	if got := code(t, read(t, c)); got != diam.Success {
		t.Fatalf("admitted request result=%d", got)
	}
	if err := staticResult(t, written); err != nil {
		t.Fatal(err)
	}
	staticDPA(t, c, staticDPR(t, c, sm.DisconnectDoNotWantToTalkToYou))
	if err := staticResult(t, done); err != nil {
		t.Fatal(err)
	}
}

func TestRemovePeerConnecting(t *testing.T) {
	entered, cancelled := make(chan struct{}), make(chan struct{})
	m := staticManager(t, Config{Dial: func(ctx context.Context, _ Endpoint) (net.Conn, error) {
		close(entered)
		<-ctx.Done()
		close(cancelled)
		return nil, ctx.Err()
	}})
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{Host: staticHost, Endpoints: []Endpoint{{Address: "example.net:3868"}}}); err != nil {
		t.Fatal(err)
	}
	staticResult(t, entered)
	if err := staticResult(t, removeAsync(m, t.Context())); err != nil {
		t.Fatal(err)
	}
	staticResult(t, cancelled)
}

func TestRemovePeerDeferredCEA(t *testing.T) {
	clock := &fakeClock{}
	m := staticManager(t, Config{Clock: clock})
	if err := m.AddPeer(PeerConfig{Host: staticHost}); err != nil {
		t.Fatal(err)
	}
	local, c := net.Pipe()
	t.Cleanup(func() { _ = c.Close() })
	conn, err := m.server.NewConn(local)
	if err != nil {
		t.Fatal(err)
	}
	s := m.acceptConnection(conn)
	write(t, c, capabilitiesExchangeRequest(t))
	// Reading one octet proves the writer claimed CEA, while net.Pipe
	// keeps it blocked until the rest of the frame has been read.
	var first [1]byte
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(c, first[:]); err != nil {
		t.Fatal(err)
	}
	mark := clock.timerCount()
	done := removeAsync(m, t.Context())
	clock.waitTimers(t, mark+1)
	if s.ceaState.Load() != ceaStatePublishing {
		t.Fatal("CEA publication canceled")
	}
	cea, err := diam.ReadMessage(io.MultiReader(bytes.NewReader(first[:]), c), m.dictionary())
	if err != nil || code(t, cea) != diam.Success {
		t.Fatalf("CEA error=%v", err)
	}
	staticDPA(t, c, staticDPR(t, c, sm.DisconnectDoNotWantToTalkToYou))
	if err := staticResult(t, done); err != nil {
		t.Fatal(err)
	}
}

func TestRemovePeerJoinsClosing(t *testing.T) {
	m := staticManager(t, Config{Clock: &fakeClock{}})
	if err := m.AddPeer(PeerConfig{Host: staticHost}); err != nil {
		t.Fatal(err)
	}
	c := staticInbound(t, m, staticHost, diam.Success)
	a := m.peers[staticHost]
	a.requestStopSession(a.activeSession.Load())
	dpr := staticDPR(t, c, sm.DisconnectRebooting)
	ctx := &removalWaitContext{Context: t.Context(), waiting: make(chan struct{})}
	done := removeAsync(m, ctx)
	staticResult(t, ctx.waiting)
	staticDPA(t, c, dpr)
	if err := staticResult(t, done); err != nil {
		t.Fatal(err)
	}
	correlationEOF(t, c)
}

func TestRemovePeerNativeGate(t *testing.T) {
	m, c, other := staticPair(t, &fakeClock{})
	s := m.peers[staticHost].activeSession.Load()
	holder := outboundRequest("", "example.net").Answer(diam.Success)
	written := make(chan error, 1)
	go func() { _, err := holder.WriteTo(s.c); written <- err }()
	var first [1]byte
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(c, first[:]); err != nil {
		t.Fatal(err)
	}
	result := sendAsync(m, t.Context(), outboundRequest("", "example.net"))
	until := time.Now().Add(time.Second)
	for {
		ready := false
		m.pendingMu.Lock()
		for _, p := range m.pending[s] {
			att := p.entries[s]
			ready = att.writing && att.write != nil
		}
		m.pendingMu.Unlock()
		if ready {
			break
		}
		if time.Now().After(until) {
			t.Fatal("request did not reach native gate")
		}
		time.Sleep(time.Millisecond)
	}
	done := removeAsync(m, t.Context())
	retry := read(t, other)
	if retry.Header.CommandFlags&diam.RetransmittedFlag != 0 {
		t.Fatal("T set before gate admission")
	}
	if _, err := diam.ReadMessage(io.MultiReader(bytes.NewReader(first[:]), c), m.dictionary()); err != nil {
		t.Fatal(err)
	}
	if err := staticResult(t, written); err != nil {
		t.Fatal(err)
	}
	// The very next frame must be DPR, with no duplicate application write.
	staticDPA(t, c, staticDPR(t, c, sm.DisconnectDoNotWantToTalkToYou))
	if err := staticResult(t, done); err != nil {
		t.Fatal(err)
	}
	write(t, other, retry.Answer(diam.Success))
	if got := staticResult(t, result); got.err != nil {
		t.Fatal(got.err)
	}
}

func TestRemovePeerBeforeReservation(t *testing.T) {
	selected, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	var id atomic.Uint32
	m := staticManager(t, Config{EndToEnd: func() (uint32, error) {
		n := id.Add(1)
		if n == 1 {
			close(selected)
			<-release
		}
		return n, nil
	}})
	hosts := []datatype.DiameterIdentity{staticHost, "other.example.net"}
	for _, host := range hosts {
		if err := m.AddPeer(PeerConfig{Host: host}); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: hosts}}); err != nil {
		t.Fatal(err)
	}
	c := staticInbound(t, m, staticHost, diam.Success)
	other := staticInbound(t, m, "other.example.net", diam.Success)
	result := sendAsync(m, t.Context(), outboundRequest("KNOWN.example.net", "example.net"))
	staticResult(t, selected)
	done := removeAsync(m, t.Context())
	staticDPA(t, c, staticDPR(t, c, sm.DisconnectDoNotWantToTalkToYou))
	if err := staticResult(t, done); err != nil {
		t.Fatal(err)
	}
	unblock()
	if got := staticResult(t, result); !errors.Is(got.err, ErrFailover) {
		t.Fatalf("stale direct send=%+v", got)
	}
	// A fresh request to the now unconfigured host may use an agent.
	result = sendAsync(m, t.Context(), outboundRequest(staticHost, "example.net"))
	write(t, other, read(t, other).Answer(diam.Success))
	if got := staticResult(t, result); got.err != nil {
		t.Fatal(got.err)
	}
}

func TestRemovePeerRetryHistorySurvivesReAdd(t *testing.T) {
	m, c, other := staticPair(t, &fakeClock{})
	result := sendAsync(m, t.Context(), outboundRequest("", "example.net"))
	original := read(t, c)
	done := removeAsync(m, t.Context())
	retry := read(t, other)
	if retry.Header.EndToEndID != original.Header.EndToEndID {
		t.Fatal("logical request changed")
	}
	staticDPA(t, c, staticDPR(t, c, sm.DisconnectDoNotWantToTalkToYou))
	if err := staticResult(t, done); err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{Host: "KNOWN.example.net"}); err != nil {
		t.Fatal(err)
	}
	staticInbound(t, m, staticHost, diam.Success)
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{staticHost}}}); err != nil {
		t.Fatal(err)
	}
	if !m.HasRoute("example.net", 4) {
		t.Fatal("replacement is not eligible")
	}
	_ = other.Close()
	if out := staticResult(t, result); !errors.Is(out.err, ErrFailover) {
		t.Fatalf("retried a replaced actor: %+v", out)
	}
}

func TestRemovePeerDeadlineEvent(t *testing.T) {
	clock := &fakeClock{}
	terminal := make(chan PeerEvent, 1)
	m := staticManager(t, Config{Clock: clock, OnPeerEvent: func(e PeerEvent) {
		if errors.Is(e.Reason, ErrPeerRemoved) {
			terminal <- e
		}
	}})
	if err := m.AddPeer(PeerConfig{Host: staticHost, ClosingTimeout: 2 * time.Second}); err != nil {
		t.Fatal(err)
	}
	c := staticInbound(t, m, staticHost, diam.Success)
	done := removeAsync(m, t.Context())
	staticDPR(t, c, sm.DisconnectDoNotWantToTalkToYou)
	clock.fire()
	if err := staticResult(t, done); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("disconnect timeout=%v", err)
	}
	e := staticResult(t, terminal)
	if e.Peer.State != Closed || !errors.Is(e.Reason, context.DeadlineExceeded) {
		t.Fatalf("terminal=%+v", e)
	}
	if err := m.AddPeer(PeerConfig{Host: staticHost}); err != nil {
		t.Fatal(err)
	}
}

type blockingCloseOnlyConn struct {
	net.Conn
	closeEntered atomic.Bool
	releaseClose chan struct{}
	closeOnce    sync.Once
}

func (c *blockingCloseOnlyConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.closeEntered.Store(true)
		<-c.releaseClose
		err = c.Conn.Close()
	})
	return err
}

func TestRemovePeerBlockedCloseAfterDPA(t *testing.T) {
	m := staticManager(t, Config{Clock: &fakeClock{}})
	if err := m.AddPeer(PeerConfig{Host: staticHost, ClosingTimeout: 100 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	local, remote := net.Pipe()
	blocked := &blockingCloseAbortConn{Conn: local, releaseClose: make(chan struct{})}
	defer close(blocked.releaseClose)
	defer func() { _ = remote.Close() }()
	conn, err := m.server.NewConn(blocked)
	if err != nil {
		t.Fatal(err)
	}
	m.acceptConnection(conn)
	write(t, remote, capabilitiesExchangeRequest(t))
	if code(t, read(t, remote)) != diam.Success {
		t.Fatal("CEA rejected")
	}
	awaitEligible(t, m, true)
	done := removeAsync(m, t.Context())
	staticDPA(t, remote, staticDPR(t, remote, sm.DisconnectDoNotWantToTalkToYou))
	if err := staticResult(t, done); !errors.Is(err, context.DeadlineExceeded) || !blocked.closeEntered.Load() {
		t.Fatalf("Close entered=%v removal=%v", blocked.closeEntered.Load(), err)
	}
	if err := m.AddPeer(PeerConfig{Host: staticHost}); err != nil {
		t.Fatal(err)
	}
}

func TestRemovePeerDisconnectTimeoutBlockedClose(t *testing.T) {
	for _, withAbort := range []bool{false, true} {
		t.Run(map[bool]string{false: "close-only", true: "close-with-abort"}[withAbort], func(t *testing.T) {
			clock := &fakeClock{}
			m := staticManager(t, Config{Clock: clock})
			if err := m.AddPeer(PeerConfig{Host: staticHost, ClosingTimeout: 2 * time.Second}); err != nil {
				t.Fatal(err)
			}
			local, remote := net.Pipe()
			defer func() { _ = remote.Close() }()
			release := make(chan struct{})
			defer close(release)
			var (
				raw          net.Conn
				closeEntered *atomic.Bool
				aborted      *atomic.Bool
			)
			if withAbort {
				bc := &blockingCloseAbortConn{Conn: local, releaseClose: release}
				raw = bc
				aborted = &bc.aborted
			} else {
				bc := &blockingCloseOnlyConn{Conn: local, releaseClose: release}
				raw = bc
				closeEntered = &bc.closeEntered
			}
			conn, err := m.server.NewConn(raw)
			if err != nil {
				t.Fatal(err)
			}
			m.acceptConnection(conn)
			write(t, remote, capabilitiesExchangeRequest(t))
			if code(t, read(t, remote)) != diam.Success {
				t.Fatal("CEA rejected")
			}
			awaitEligible(t, m, true)
			done := removeAsync(m, t.Context())
			staticDPR(t, remote, sm.DisconnectDoNotWantToTalkToYou)
			clock.fire()
			if err := staticResult(t, done); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("removal=%v want DeadlineExceeded", err)
			}
			if err := m.AddPeer(PeerConfig{Host: staticHost}); err != nil {
				t.Fatalf("re-add after timed-out blocked close failed: %v", err)
			}
			deadline := time.Now().Add(time.Second)
			triggered := func() bool {
				return closeEntered != nil && closeEntered.Load() || aborted != nil && aborted.Load()
			}
			for !triggered() {
				if time.Now().After(deadline) {
					t.Fatal("async transport teardown was not triggered")
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
}

func TestRemovePeerSaturatedAlternate(t *testing.T) {
	for _, mode := range []string{"third-peer", "original-answer"} {
		t.Run(mode, func(t *testing.T) {
			m := staticManager(t, Config{Clock: &fakeClock{}, Limits: Limits{PendingPerPeer: 1}})
			hosts := []datatype.DiameterIdentity{staticHost, "other.example.net"}
			if mode == "third-peer" {
				hosts = append(hosts, "third.example.net")
			}
			var peers []net.Conn
			for _, host := range hosts {
				if err := m.AddPeer(PeerConfig{Host: host}); err != nil {
					t.Fatal(err)
				}
				peers = append(peers, staticInbound(t, m, string(host), diam.Success))
			}
			if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: hosts}}); err != nil {
				t.Fatal(err)
			}
			busy := sendAsync(m, t.Context(), outboundRequest(string(hosts[1]), "example.net"))
			held := read(t, peers[1])
			s := m.peers[staticHost].activeSession.Load()
			result := sendAsync(m, t.Context(), outboundRequest("", "example.net"))
			original := read(t, peers[0])
			done := removeAsync(m, t.Context())
			if mode == "third-peer" {
				retry := read(t, peers[2])
				if retry.Header.EndToEndID != original.Header.EndToEndID || retry.Header.CommandFlags&diam.RetransmittedFlag == 0 {
					t.Fatal("invalid retransmission")
				}
				write(t, peers[2], retry.Answer(diam.Success))
			} else {
				// Wait for retry exhaustion so an early answer cannot mask a lost leg.
				for deadline := time.Now().Add(time.Second); ; {
					m.pendingMu.Lock()
					p := m.pending[s][original.Header.HopByHopID]
					ready := p != nil && p.entries[s].grace && !p.failovering && p.current == s
					m.pendingMu.Unlock()
					if ready {
						break
					}
					if p == nil || time.Now().After(deadline) {
						t.Fatal("original answer grace was not restored")
					}
					time.Sleep(time.Millisecond)
				}
				write(t, peers[0], original.Answer(diam.Success))
			}
			if out := staticResult(t, result); out.err != nil || out.answer == nil {
				t.Fatalf("request=%+v", out)
			}
			staticDPA(t, peers[0], staticDPR(t, peers[0], sm.DisconnectDoNotWantToTalkToYou))
			if err := staticResult(t, done); err != nil {
				t.Fatal(err)
			}
			write(t, peers[1], held.Answer(diam.Success))
			if out := staticResult(t, busy); out.err != nil {
				t.Fatal(out.err)
			}
		})
	}
}

func TestRemovePeerDirectRetryBeforeReservation(t *testing.T) {
	m := staticManager(t, Config{Clock: &fakeClock{}})
	const agent = "agent.example.net"
	for _, host := range []datatype.DiameterIdentity{agent, "other.example.net"} {
		if err := m.AddPeer(PeerConfig{Host: host}); err != nil {
			t.Fatal(err)
		}
		staticInbound(t, m, string(host), diam.Success)
	}
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{agent, "other.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	p := &pendingRequest{msg: outboundRequest(staticHost, "example.net"), attemptedHosts: map[string]bool{agent: true}}
	if a, _, err := m.selectPeer(p.msg, nil); err != nil || a.cfg.Host != agent {
		t.Fatalf("initial agent selection failed: %v", err)
	}
	if err := m.AddPeer(PeerConfig{Host: staticHost}); err != nil {
		t.Fatal(err)
	}
	c := staticInbound(t, m, staticHost, diam.Success)
	a, s, err := m.selectAlternate(p, p.attemptedHosts)
	if err != nil || a.cfg.Host != staticHost {
		t.Fatalf("direct retry selection failed: %v", err)
	}
	done := removeAsync(m, t.Context())
	staticDPA(t, c, staticDPR(t, c, sm.DisconnectDoNotWantToTalkToYou))
	if err := staticResult(t, done); err != nil {
		t.Fatal(err)
	}
	if err := m.reserveAndSend(p, a, s, true, true); !errors.Is(err, ErrFailover) {
		t.Fatalf("stale reservation=%v", err)
	}
	p.attemptedHosts[staticHost] = true
	if _, _, err := m.selectAlternate(p, p.attemptedHosts); !errors.Is(err, ErrUnableToDeliver) {
		t.Fatalf("direct retry escaped to an agent: %v", err)
	}
}

func TestRemovePeerHandlerDuringCEAReplay(t *testing.T) {
	clock := &fakeClock{}
	m := staticManager(t, Config{Clock: clock})
	if err := m.AddPeer(PeerConfig{Host: staticHost}); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	m.HandleIdx(diam.ALL_CMD_INDEX, diam.HandlerFunc(func(c diam.Conn, msg *diam.Message) {
		close(entered)
		<-release
		_, _ = msg.Answer(diam.Success).WriteTo(c)
	}))
	local, c := net.Pipe()
	defer func() { _ = c.Close() }()
	conn, err := m.server.NewConn(local)
	if err != nil {
		t.Fatal(err)
	}
	s := m.acceptConnection(conn)
	replayed, resume := make(chan struct{}), make(chan struct{})
	publish := sync.OnceFunc(func() { close(resume) })
	defer publish()
	s.beforeRoutingPublish = func() { close(replayed); <-resume }
	m.ServeDIAM(conn, capabilitiesExchangeRequest(t))
	m.ServeDIAM(conn, handlerApplicationRequest(t))
	if code(t, read(t, c)) != diam.Success {
		t.Fatal("CEA rejected")
	}
	staticResult(t, replayed)
	staticResult(t, entered)
	a := m.peers[staticHost]
	if a.activeSession.Load() != nil {
		t.Fatal("session already published")
	}
	mark := clock.timerCount()
	ctx := &removalWaitContext{Context: t.Context(), waiting: make(chan struct{})}
	done := removeAsync(m, ctx)
	staticResult(t, ctx.waiting)
	select {
	case <-a.stopCh:
		t.Fatal("removal stopped the actor during replay")
	default:
	}
	publish()
	clock.waitTimers(t, mark+1)
	unblock()
	if answer := read(t, c); answer.Header.CommandCode != diam.ReAuth || code(t, answer) != diam.Success {
		t.Fatalf("expected handler answer before DPR: %+v", answer.Header)
	}
	staticDPA(t, c, staticDPR(t, c, sm.DisconnectDoNotWantToTalkToYou))
	if err := staticResult(t, done); err != nil {
		t.Fatal(err)
	}
}
