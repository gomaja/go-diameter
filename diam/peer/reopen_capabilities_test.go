package peer

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-diameter/diam"
)

func TestReopenCapabilities(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ep, err := diam.NewTCP(diam.Address{Host: "127.0.0.1"}, diam.AllowUnprotectedDevelopment)
		if err != nil {
			t.Fatal(err)
		}
		runReopenCapabilities(t, 30*time.Second, 10*time.Second, func(srv *diam.Server) (Endpoint, DialFunc) {
			return Endpoint{Endpoint: ep}, func(ctx context.Context, _ Endpoint) (net.Conn, error) {
				client, server := net.Pipe()
				if _, err := srv.AdoptConn(ctx, server, ep, diam.RoleServer); err != nil {
					_ = client.Close()
					return nil, err
				}
				return client, nil
			}
		})
	})
}

func TestReopenCapabilitiesTCP(t *testing.T) {
	runReopenCapabilities(t, 6*time.Second, time.Second, func(srv *diam.Server) (Endpoint, DialFunc) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() { _ = srv.Serve(l) }()
		return Endpoint{Network: "tcp", Address: l.Addr().String()}, nil
	})
}

// Both sides use the same runtime. Only disable watchdog jitter, so we can
// check the three recovery probes at 0, Tw and 2*Tw (RFC 3539 §3.4.1 item 5).
func runReopenCapabilities(t *testing.T, tw, timeout time.Duration, listen func(*diam.Server) (Endpoint, DialFunc)) {
	t.Helper()
	r, err := diam.NewRuntime(diam.ServerLimits{}, diam.Timeouts{Capabilities: timeout})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	var answers [2]atomic.Int32
	start := func(i int, host string, peer PeerConfig, dial DialFunc) *Manager {
		m, err := New(Config{Settings: testSettings(host), Runtime: r, Dial: dial,
			Timers: Timers{TwInit: tw, Tc: 500 * time.Millisecond}, watchdogTiming: &watchdogTiming{floor: 6 * time.Second},
			Observer: diam.ObserverFunc(func(e diam.Event) {
				if e.Kind == diam.EventWatchdogAnswerReceived {
					answers[i].Add(1)
				}
			})})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeManager(t, m, nil) })
		if err = m.AddPeer(peer); err != nil {
			t.Fatal(err)
		}
		if err = m.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		return m
	}
	const local, remote = "local.example.net", "a.example.net"
	responder := start(1, remote, PeerConfig{Host: local}, nil)
	srv := &diam.Server{Dict: responder.dictionary()}
	if err = responder.BindServer(srv); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	ep, dial := listen(srv)
	initiator := start(0, local, PeerConfig{Host: remote, Endpoints: []Endpoint{ep}}, dial)
	sample := func() [2]PeerSnapshot { return [2]PeerSnapshot{initiator.Peers()[0], responder.Peers()[0]} }
	await := func(want WatchdogState, count int32, budget time.Duration) [2]PeerSnapshot {
		t.Helper()
		until := time.Now().Add(budget)
		for {
			ps := sample()
			if ps[0].Watchdog == want && ps[1].Watchdog == want && answers[0].Load() >= count && answers[1].Load() >= count {
				return ps
			}
			if time.Now().After(until) {
				t.Fatalf("waiting for %s with %d DWAs, got %d/%d: %+v", want, count, answers[0].Load(), answers[1].Load(), ps)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	checkOpen := func(ps [2]PeerSnapshot, eligible bool) {
		t.Helper()
		for i, p := range ps {
			if p.State != [2]PeerState{IOpen, ROpen}[i] || !p.Authenticated || p.AuthenticatedAt.IsZero() || !p.LastAuthenticatedAt.Equal(p.AuthenticatedAt) || p.Eligible != eligible {
				t.Fatalf("side %d, want authenticated with eligible=%t: %+v", i, eligible, p)
			}
		}
		if r.Stats().Unauthenticated != 0 || srv.Stats().AwaitingCapabilities != 0 {
			t.Fatal("capabilities permit retained", r.Stats(), srv.Stats())
		}
	}
	first := await(WatchdogOkay, 0, 10*time.Second)
	checkOpen(first, true)
	if ep.Endpoint.Valid() {
		for _, p := range first {
			if p.Transport != ep.Endpoint.Transport() {
				t.Fatalf("expected %v, got %v", ep.Endpoint.Transport(), p.Transport)
			}
		}
	}
	actors, _ := initiator.snapshotActors()
	actors[0].activeSession.Load().c.Close()
	for i, p := range await(WatchdogDown, 0, 4*time.Second) {
		if p.Eligible || p.Authenticated || !p.AuthenticatedAt.IsZero() || !p.LastAuthenticatedAt.Equal(first[i].AuthenticatedAt) {
			t.Fatalf("side %d after loss: %+v", i, p)
		}
	}
	reopened := await(WatchdogReopen, 0, 10*time.Second)
	checkOpen(reopened, false)
	for i, p := range reopened {
		if p.Generation == first[i].Generation || !p.AuthenticatedAt.After(first[i].AuthenticatedAt) {
			t.Fatalf("stale commit: %+v", p)
		}
	}
	time.Sleep(timeout + 100*time.Millisecond)
	for count := int32(1); count <= 3; count++ {
		health := WatchdogReopen
		if count == 3 {
			health = WatchdogOkay
		}
		ps := await(health, count, tw+2*time.Second)
		checkOpen(ps, count == 3)
		for i, p := range ps {
			if answers[i].Load() != count || p.Generation != reopened[i].Generation || !p.AuthenticatedAt.Equal(reopened[i].AuthenticatedAt) {
				t.Fatalf("side %d after %d DWAs: %+v", i, count, p)
			}
		}
	}
}

func TestReopenCapabilitiesExpired(t *testing.T) {
	t.Run("initiator", func(t *testing.T) { synctest.Test(t, func(t *testing.T) { runExpiredCapabilities(t, false) }) })
	t.Run("responder", func(t *testing.T) { synctest.Test(t, func(t *testing.T) { runExpiredCapabilities(t, true) }) })
}

func runExpiredCapabilities(t *testing.T, inbound bool) {
	t.Helper()
	r, err := diam.NewRuntime(diam.ServerLimits{MaxAbortWorkers: 1}, diam.Timeouts{Capabilities: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	// Hold the abort worker so a valid CEA arrives after expiration but
	// before transport closure can mask the failed commit.
	release := make(chan struct{})
	defer close(release)
	r.AbortPool().Submit(func() { <-release })
	local, remote := net.Pipe()
	defer func() { _ = remote.Close() }()
	var expired, published atomic.Bool
	var capStarted, capCompleted, capFailedTimeout atomic.Int32
	m, err := New(Config{Settings: testSettings("local.example.net"), Runtime: r,
		Dial: func(context.Context, Endpoint) (net.Conn, error) { return local, nil },
		Observer: diam.ObserverFunc(func(e diam.Event) {
			switch e.Kind {
			case diam.EventCapabilitiesStarted:
				capStarted.Add(1)
			case diam.EventCapabilitiesCompleted:
				capCompleted.Add(1)
			case diam.EventCapabilitiesFailed:
				if e.Reason == diam.ReasonTimeout {
					capFailedTimeout.Add(1)
				}
			}
		}),
		OnPeerEvent: func(e PeerEvent) {
			if errors.Is(e.Reason, diam.ErrCapabilitiesExpired) {
				expired.Store(true)
			}
			if e.Peer.Authenticated || e.Peer.Eligible {
				published.Store(true)
			}
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer closeManager(t, m, nil)
	peer := PeerConfig{Host: "known.example.net", NoAutoReconnect: true}
	if !inbound {
		peer.Endpoints = []Endpoint{{Network: "tcp", Address: "127.0.0.1:3868"}}
	}
	if err = m.AddPeer(peer); err != nil {
		t.Fatal(err)
	}
	if err = m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if inbound {
		srv := &diam.Server{Dict: m.dictionary()}
		if err = m.BindServer(srv); err != nil {
			t.Fatal(err)
		}
		ep, err := diam.NewTCP(diam.Address{Host: "127.0.0.1"}, diam.AllowUnprotectedDevelopment)
		if err != nil {
			t.Fatal(err)
		}
		c, err := srv.AdoptConn(t.Context(), local, ep, diam.RoleServer)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		write(t, remote, capabilitiesExchangeRequest(t))
		// net.Pipe holds the successful CEA write until the remote reads it.
		time.Sleep(2 * time.Second)
		if cea := read(t, remote); cea.Header.CommandCode != diam.CapabilitiesExchange || code(t, cea) != diam.Success {
			t.Fatal("expected successful CEA")
		}
	} else {
		cer := read(t, remote)
		time.Sleep(2 * time.Second)
		write(t, remote, correlationCEA(t, cer, "known.example.net"))
	}
	synctest.Wait()
	p := m.Peers()[0]
	if !expired.Load() || published.Load() || p.State != Closed || p.LastFailureReason != diam.ReasonTimeout || !p.LastAuthenticatedAt.IsZero() || r.Stats().ActiveConnections != 0 {
		t.Fatalf("expired=%t published=%t snapshot=%+v runtime=%+v", expired.Load(), published.Load(), p, r.Stats())
	}
	if capStarted.Load() != 1 || capFailedTimeout.Load() != 1 || capCompleted.Load() != 0 {
		t.Fatalf("capabilities observations started=%d failedTimeout=%d completed=%d", capStarted.Load(), capFailedTimeout.Load(), capCompleted.Load())
	}
}

// Fixtures that start directly in Open skip the capabilities exchange.
func fixtureAuthenticated(a *actor) {
	if a.meta != nil {
		fixtureOffer(a, a.meta.Applications...)
	}
	a.authenticatedGen = a.active.gen
	a.lastAuthenticatedAt = a.m.now()
}

func TestReopenCapabilitiesAcceptedRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, err := diam.NewRuntime(diam.ServerLimits{MaxUnauthenticated: 1}, diam.Timeouts{Capabilities: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(r.Close)
		h := renewalScriptNew(t, 2, false, true, func(cfg *Config) { cfg.Runtime = r })
		h.open(t)
		first := h.m.Peers()[0]
		time.Sleep(2 * time.Second)
		h.restart()
		pair := renewalScriptReceive(t, h.pairs, "replacement generation")
		synctest.Wait()
		if err := diam.CommitCapabilities(pair.old); !errors.Is(err, diam.ErrConnectionRetired) {
			t.Fatalf("old commit: %v", err)
		}
		down := h.m.Peers()[0]
		if down.Authenticated || !down.AuthenticatedAt.IsZero() || !down.LastAuthenticatedAt.Equal(first.AuthenticatedAt) || r.Stats().Unauthenticated != 1 || h.srv.Stats().AwaitingCapabilities != 1 {
			t.Fatalf("replacement awaiting CER: %+v runtime=%+v", down, r.Stats())
		}
		h.feed(t, renewalScriptCER(t, "known.example.net", "example.net", 4, 222))
		h.answer(t, diam.CapabilitiesExchange, diam.Success)
		synctest.Wait()
		p := h.m.Peers()[0]
		if p.ConnectionID != first.ConnectionID || p.Generation == first.Generation || p.Watchdog != WatchdogReopen || p.Eligible || !p.Authenticated || !p.AuthenticatedAt.After(first.AuthenticatedAt) || !p.LastAuthenticatedAt.Equal(p.AuthenticatedAt) {
			t.Fatalf("renewed peer: %+v", p)
		}
		if r.Stats().Unauthenticated != 0 || h.srv.Stats().AwaitingCapabilities != 0 {
			t.Fatal("renewal retained a permit")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if pair.next.Closed() {
			t.Fatal("replacement timed out during REOPEN")
		}
	})
}

func TestReopenCapabilitiesExpiredRotatesEndpoint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, err := diam.NewRuntime(diam.ServerLimits{MaxAbortWorkers: 1}, diam.Timeouts{Capabilities: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		release := make(chan struct{})
		releaseOnce := func() {
			select {
			case <-release:
			default:
				close(release)
			}
		}
		defer releaseOnce()
		r.AbortPool().Submit(func() { <-release })

		ep1 := Endpoint{Network: "tcp", Address: "127.0.0.1:3868"}
		ep2 := Endpoint{Network: "tcp", Address: "127.0.0.1:3869"}
		dialed := make(chan string, 4)
		dialed1 := make(chan net.Conn, 1)
		dialed2 := make(chan net.Conn, 1)
		m, err := New(Config{
			Settings: testSettings("local.example.net"),
			Runtime:  r,
			Timers:   Timers{Tc: 200 * time.Millisecond},
			Dial: func(_ context.Context, ep Endpoint) (net.Conn, error) {
				dialed <- ep.Address
				local, remote := net.Pipe()
				if ep.Address == ep1.Address {
					dialed1 <- remote
				} else {
					dialed2 <- remote
				}
				return local, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)
		if err := m.AddPeer(PeerConfig{Host: "known.example.net", Endpoints: []Endpoint{ep1, ep2}}); err != nil {
			t.Fatal(err)
		}
		if err := m.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		remote1 := <-dialed1
		defer func() { _ = remote1.Close() }()
		cer1 := read(t, remote1)
		time.Sleep(2 * time.Second)
		write(t, remote1, correlationCEA(t, cer1, "known.example.net"))
		synctest.Wait()
		releaseOnce()

		remote2 := <-dialed2
		defer func() { _ = remote2.Close() }()
		cer2 := read(t, remote2)
		write(t, remote2, correlationCEA(t, cer2, "known.example.net"))
		synctest.Wait()

		firstDial, secondDial := <-dialed, <-dialed
		if firstDial != ep1.Address || secondDial != ep2.Address {
			t.Fatalf("dial sequence = [%s %s], want [%s %s]", firstDial, secondDial, ep1.Address, ep2.Address)
		}
		p := m.Peers()[0]
		if p.State != IOpen || !p.Authenticated || !p.Eligible {
			t.Fatalf("expected second endpoint open and eligible: %+v", p)
		}
	})
}

func TestAuthenticatedSnapshotClearsOnTransportClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, err := diam.NewRuntime(diam.ServerLimits{}, diam.Timeouts{Capabilities: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(r.Close)
		h := renewalScriptNew(t, 2, false, true, func(cfg *Config) { cfg.Runtime = r })
		h.open(t)
		before := h.m.Peers()[0]
		if !before.Authenticated || before.AuthenticatedAt.IsZero() || !before.Eligible {
			t.Fatalf("expected open authenticated peer: %+v", before)
		}
		h.m.mu.RLock()
		a := h.m.peers[identity(before.Host)]
		h.m.mu.RUnlock()
		s := a.activeSession.Load()
		if s == nil {
			t.Fatal("missing active session")
		}
		entered := make(chan struct{})
		unblock := make(chan struct{})
		defer close(unblock)
		a.post(event{testHook: func() {
			close(entered)
			<-unblock
		}})
		<-entered
		// Close transport while the actor loop is stalled before connGone runs.
		s.c.Close()
		after := h.m.Peers()[0]
		if after.IneligibleReason != IneligibleNotOpen || after.Authenticated || !after.AuthenticatedAt.IsZero() || after.Eligible || !after.LastAuthenticatedAt.Equal(before.AuthenticatedAt) {
			t.Fatalf("stale snapshot after physical transport close: before=%+v after=%+v", before, after)
		}
	})
}
