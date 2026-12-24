package dnsdiam

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dns "codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"
	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/peer"
	"github.com/gomaja/go-diameter/diam/sm"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

type multiTransportResolver struct {
	mu            sync.Mutex
	tlsTarget     controllerTarget
	tcpTarget     controllerTarget
	authenticated bool
	ttl           uint32
	now           func() time.Time
	seenTrans     []Transport
}

func (r *multiTransportResolver) Lookup(ctx context.Context, name string, typ RRType) (Answer, error) {
	if err := ctx.Err(); err != nil {
		return Answer{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	a := Answer{ReceivedAt: r.now(), Authenticated: r.authenticated}
	switch typ {
	case TypeNAPTR:
		a.Records = []Record{
			nap(name, "aaa:diameter.tls.tcp", "s", "_diameters._tcp."+name, r.ttl),
			nap(name, "aaa:diameter.tcp", "s", "_diameter._tcp."+name, r.ttl),
		}
	case TypeSRV:
		switch {
		case strings.HasPrefix(name, "_diameters._tcp."):
			r.seenTrans = append(r.seenTrans, TLS)
			if r.tlsTarget.port != 0 {
				a.Records = []Record{srv(name, r.tlsTarget.host+".", r.tlsTarget.port, 0, 1, r.ttl)}
			}
		case strings.HasPrefix(name, "_diameter._tcp."):
			r.seenTrans = append(r.seenTrans, TCP)
			if r.tcpTarget.port != 0 {
				a.Records = []Record{srv(name, r.tcpTarget.host+".", r.tcpTarget.port, 0, 1, r.ttl)}
			}
		}
	case TypeA:
		a.Records = []Record{{Name: name, Type: TypeA, TTL: r.ttl, Address: netip.MustParseAddr("127.0.0.1")}}
	}
	return a, nil
}

func TestControllerConcurrentWatchPolicyIntersectionAndConflict(t *testing.T) {
	serverTLS, clientTLS := fixtureTLS(t, []string{"example.net", "_diameters._tcp.example.net", "tls.example.net"})
	tlsAddr := fixturePeer(t, controllerSettings("tls.example.net", "example.net"), serverTLS, nil)
	_, tlsPortStr, err := net.SplitHostPort(tlsAddr)
	if err != nil {
		t.Fatal(err)
	}
	tlsPort, err := strconv.ParseUint(tlsPortStr, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	tcpTarget := controllerPeer(t, "tcp.example.net", "example.net")

	r := &multiTransportResolver{
		tlsTarget:     controllerTarget{host: "tls.example.net", port: uint16(tlsPort)},
		tcpTarget:     tcpTarget,
		authenticated: true,
		ttl:           60,
		now:           time.Now,
	}
	d, err := New(Config{Resolver: r, Now: time.Now, RandIntn: func(int) int { return 0 }})
	if err != nil {
		t.Fatal(err)
	}
	m := controllerManager(t, time.Now, nil, nil)
	c, err := NewController(d, m, Policy{TLS: clientProfile(clientTLS), External: developmentProtection(), Authorize: authorizeFixture})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = c.Close(ctx)
	})

	// Start a strong TLS-only, authenticated-DNS watch.
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	done1 := make(chan error, 1)
	go func() {
		done1 <- c.Watch(ctx1, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TLS}, RequireAuthenticated: true})
	}()
	controllerAwait(t, func() bool { return m.HasRoute("example.net", 4) })

	// 1. An incompatible TCP-only watch on the same (realm, app) MUST fail with ErrConflict.
	if err := c.Watch(context.Background(), Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("incompatible TCP watch err = %v, want ErrConflict", err)
	}

	// 2. A weaker compatible watch ({TCP, TLS}, RequireAuthenticated: false)
	// MUST intersect to {TLS, RequireAuthenticated: true} and NEVER downgrade
	// the binding to plaintext TCP or unauthenticated DNS.
	r.mu.Lock()
	r.seenTrans = nil
	r.mu.Unlock()
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	done2 := make(chan error, 1)
	go func() {
		done2 <- c.Watch(ctx2, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP, TLS}, RequireAuthenticated: false})
	}()
	controllerAwait(t, func() bool {
		c.mu.Lock()
		n := len(c.watchOwners[bindingKey{"example.net", 4}])
		c.mu.Unlock()
		return n == 2
	})
	// Force a refresh through effective constraints while both watches are active.
	key := bindingKey{"example.net", 4}
	if err := c.lockKey(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	eff, effErr := c.effectiveRequestLocked(key, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP, TLS}})
	c.mu.Unlock()
	if effErr != nil {
		c.unlockKey(key)
		t.Fatal(effErr)
	}
	if !eff.RequireAuthenticated || !slices.Equal(eff.Transports, []Transport{TLS}) {
		c.unlockKey(key)
		t.Fatalf("effective intersected request = %+v, want TLS + RequireAuthenticated", eff)
	}
	_, reconErr := c.reconcileKey(context.Background(), eff, key, true)
	c.unlockKey(key)
	if reconErr != nil {
		t.Fatal(reconErr)
	}
	// Verify TCP was never selected and only the authenticated TLS host is owned.
	c.mu.Lock()
	_, hasTLS := c.owned["tls.example.net"]
	_, hasTCP := c.owned["tcp.example.net"]
	c.mu.Unlock()
	if !hasTLS || hasTCP {
		t.Fatalf("weaker watch downgraded binding: hasTLS=%v hasTCP=%v", hasTLS, hasTCP)
	}

	// Canceling watch 2 leaves watch 1's binding active.
	cancel2()
	if err := <-done2; !errors.Is(err, context.Canceled) {
		t.Fatalf("watch2 cancel = %v", err)
	}
	if !m.HasRoute("example.net", 4) {
		t.Fatal("canceling second watch removed shared binding")
	}

	// Canceling watch 1 releases the binding.
	cancel1()
	if err := <-done1; !errors.Is(err, context.Canceled) {
		t.Fatalf("watch1 cancel = %v", err)
	}
	if m.HasRoute("example.net", 4) {
		t.Fatal("canceling last watch retained binding")
	}
}

type splitRealmResolver struct {
	slowRealm   string
	slowEntered chan struct{}
	slowRelease chan struct{}
	slowOnce    sync.Once
	fast        *controllerResolver
}

func (r *splitRealmResolver) Lookup(ctx context.Context, name string, typ RRType) (Answer, error) {
	if strings.Contains(strings.ToLower(name), r.slowRealm) {
		r.slowOnce.Do(func() { close(r.slowEntered) })
		select {
		case <-r.slowRelease:
			return Answer{RCode: RCodeNameError}, nil
		case <-ctx.Done():
			return Answer{}, ctx.Err()
		}
	}
	return r.fast.Lookup(ctx, name, typ)
}

func TestControllerSlowRealmDoesNotBlockUnrelatedRefresh(t *testing.T) {
	fastTarget := controllerPeer(t, "fast.fast.example", "fast.example")
	fastRes := &controllerResolver{targets: []controllerTarget{fastTarget}, ttl: 60, now: time.Now}
	res := &splitRealmResolver{
		slowRealm:   "slow.example",
		slowEntered: make(chan struct{}),
		slowRelease: make(chan struct{}),
		fast:        fastRes,
	}
	defer close(res.slowRelease)

	d, err := New(Config{Resolver: res, Now: time.Now, RandIntn: func(int) int { return 0 }})
	if err != nil {
		t.Fatal(err)
	}
	m := controllerManager(t, time.Now, nil, nil)
	c, err := NewController(d, m, Policy{External: developmentProtection(), Authorize: authorizeFixture, MaxConcurrentReconciliations: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = c.Close(ctx)
	})

	slowCtx, slowCancel := context.WithCancel(context.Background())
	defer slowCancel()
	slowDone := make(chan error, 1)
	go func() {
		slowDone <- c.Ensure(slowCtx, "slow.example", 4)
	}()
	select {
	case <-res.slowEntered:
	case <-time.After(time.Second):
		t.Fatal("slow realm did not enter DNS lookup")
	}

	// Unrelated fast.example MUST complete immediately while slow.example is blocked in DNS.
	fastCtx, fastCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer fastCancel()
	if err := c.Ensure(fastCtx, "fast.example", 4); err != nil {
		t.Fatalf("unrelated fast realm blocked by slow realm: %v", err)
	}
	if !m.HasRoute("fast.example", 4) {
		t.Fatal("fast realm route not established")
	}
	slowCancel()
	if err := <-slowDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("slow realm err = %v, want Canceled", err)
	}
}

func TestControllerCancellationRollsBackOnlyOwnWork(t *testing.T) {
	t.Run("preserve-existing-watch-binding", func(t *testing.T) {
		target := controllerPeer(t, "keep.example.net", "example.net")
		entered := make(chan struct{}, 2)
		release := make(chan struct{})
		var calls atomic.Int32
		base := &controllerResolver{targets: []controllerTarget{target}, ttl: 60, now: time.Now}
		r := resolverFunc(func(ctx context.Context, name string, typ RRType) (Answer, error) {
			if typ == TypeNAPTR && calls.Add(1) == 2 {
				entered <- struct{}{}
				select {
				case <-release:
				case <-ctx.Done():
					return Answer{}, ctx.Err()
				}
			}
			return base.Lookup(ctx, name, typ)
		})
		m := controllerManager(t, time.Now, nil, nil)
		d, err := New(Config{Resolver: r, Now: time.Now, RandIntn: func(int) int { return 0 }})
		if err != nil {
			t.Fatal(err)
		}
		c, err := NewController(d, m, Policy{External: developmentProtection(), Authorize: authorizeFixture})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			close(release)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = c.Close(ctx)
		})

		wCtx, wCancel := context.WithCancel(context.Background())
		defer wCancel()
		wDone := make(chan error, 1)
		go func() {
			wDone <- c.Watch(wCtx, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP}})
		}()
		controllerAwait(t, func() bool { return m.HasRoute("example.net", 4) })

		// Start a second watch and cancel it at the live DNS reconciliation
		// barrier while watch 1 still owns (example.net, 4); watch 1's binding
		// must survive untouched.
		w2Ctx, w2Cancel := context.WithCancel(context.Background())
		w2Done := make(chan error, 1)
		go func() {
			w2Done <- c.Watch(w2Ctx, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP}})
		}()
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("second watch did not enter reconciliation")
		}
		w2Cancel()
		if err := <-w2Done; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled watch2 err = %v", err)
		}
		if !m.HasRoute("example.net", 4) {
			t.Fatal("canceled second watch destroyed active first watch's binding")
		}
		wCancel()
		if err := <-wDone; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled watch1 err = %v, want Canceled", err)
		}
	})

	t.Run("rollback-partial-unowned-ensure", func(t *testing.T) {
		first := controllerPeer(t, "a.example.net", "example.net")
		second := controllerPeer(t, "b.example.net", "example.net")
		r := &controllerResolver{targets: []controllerTarget{first, second}, ttl: 60, now: time.Now}
		m := controllerManager(t, time.Now, nil, nil)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		c := controllerFixture(t, m, r, func(cand Candidate, _ diam.Conn, _ *smpeer.Metadata) error {
			if cand.Host == second.host {
				cancel()
			}
			return nil
		})
		if err := c.Ensure(ctx, "example.net", 4); !errors.Is(err, context.Canceled) {
			t.Fatalf("Ensure err = %v, want Canceled", err)
		}
		c.mu.Lock()
		nOwned := len(c.owned)
		c.mu.Unlock()
		if nOwned != 0 || m.HasRoute("example.net", 4) {
			t.Fatalf("partial Ensure was not rolled back: owned=%d hasRoute=%v", nOwned, m.HasRoute("example.net", 4))
		}
	})
}

type scriptClock struct {
	mu     sync.Mutex
	timers []*scriptTimer
}

type scriptTimer struct {
	d       time.Duration
	f       func()
	stopped atomic.Bool
}

func (st *scriptTimer) Stop() bool { return !st.stopped.Swap(true) }

func (sc *scriptClock) AfterFunc(d time.Duration, f func()) peer.Timer {
	st := &scriptTimer{d: d, f: f}
	sc.mu.Lock()
	sc.timers = append(sc.timers, st)
	sc.mu.Unlock()
	return st
}

func (sc *scriptClock) fireAll() {
	sc.mu.Lock()
	ts := append([]*scriptTimer(nil), sc.timers...)
	sc.timers = nil
	sc.mu.Unlock()
	for _, st := range ts {
		if !st.stopped.Swap(true) {
			st.f()
		}
	}
}

func TestControllerReapsExpiredEnsureOnlyBindings(t *testing.T) {
	target := controllerPeer(t, "ephemeral.example.net", "example.net")
	var nanos atomic.Int64
	nanos.Store(time.Now().UnixNano())
	now := func() time.Time { return time.Unix(0, nanos.Load()) }
	r := &controllerResolver{targets: []controllerTarget{target}, ttl: 10, now: now}
	m := controllerManager(t, now, nil, nil)
	clock := &scriptClock{}
	d, err := New(Config{Resolver: r, Now: now, RandIntn: func(int) int { return 0 }})
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewController(d, m, Policy{External: developmentProtection(), Authorize: authorizeFixture, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = c.Close(ctx)
	})

	if err := c.Ensure(context.Background(), "example.net", 4); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	if len(c.owned) != 1 || len(c.persistent) != 1 {
		c.mu.Unlock()
		t.Fatalf("expected 1 owned host and 1 persistent marker")
	}
	c.mu.Unlock()

	// Advance clock past TTL and fire the reaper timer WITHOUT issuing any new
	// Ensure or Watch calls.
	nanos.Add(int64(15 * time.Second))
	clock.fireAll()

	c.mu.Lock()
	nOwned := len(c.owned)
	nPersistent := len(c.persistent)
	c.mu.Unlock()
	if nOwned != 0 || nPersistent != 0 {
		t.Fatalf("expired Ensure-only binding retained state: owned=%d persistent=%d", nOwned, nPersistent)
	}
}

func TestControllerWatchRefreshObserverAndTargetPeers(t *testing.T) {
	p1 := controllerPeer(t, "p1.example.net", "example.net")
	p2 := controllerPeer(t, "p2.example.net", "example.net")
	p3 := controllerPeer(t, "p3.example.net", "example.net")
	p4 := controllerPeer(t, "p4.example.net", "example.net")
	r := &controllerResolver{targets: []controllerTarget{p1, p2, p3, p4}, ttl: 1, now: time.Now}
	m := controllerManager(t, time.Now, nil, nil)

	events := make(chan RefreshEvent, 16)
	d, err := New(Config{Resolver: r, Now: time.Now, RandIntn: func(int) int { return 0 }})
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewController(d, m, Policy{
		External:    developmentProtection(),
		Authorize:   authorizeFixture,
		TargetPeers: 3,
		OnRefresh: func(ev RefreshEvent) {
			events <- ev
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = c.Close(ctx)
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- c.Watch(ctx, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP}})
	}()

	// Initial refresh succeeds with TargetPeers == 3 (not hardcoded 2, not all 4).
	select {
	case ev := <-events:
		if ev.Err != nil || ev.Realm != "example.net" || ev.ApplicationID != 4 || ev.ExpiresAt.IsZero() || ev.NextRetry.IsZero() {
			t.Fatalf("initial RefreshEvent = %+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing initial RefreshEvent")
	}
	c.mu.Lock()
	nOwned := len(c.owned)
	c.mu.Unlock()
	if nOwned != 3 {
		t.Fatalf("owned peers = %d, want TargetPeers=3", nOwned)
	}

	// Inject transient DNS failure and verify OnRefresh surfaces it cleanly.
	r.mu.Lock()
	r.failure = errors.New("upstream dns timeout")
	r.mu.Unlock()
	select {
	case ev := <-events:
		if !errors.Is(ev.Err, ErrDNS) || ev.NextRetry.IsZero() {
			t.Fatalf("failure RefreshEvent = %+v, want ErrDNS with NextRetry", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing failure RefreshEvent")
	}

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("watch exit = %v", err)
	}
}

func TestDialExpiryConnPreservesFinalAnswerOnEarlyEOF(t *testing.T) {
	serverSettings := fixtureSettings("peer.example.net", "example.net")
	gotRAA := make(chan uint32, 1)
	serverSettings.OnHandshake = func(c diam.Conn, _ *smpeer.Metadata) {
		req := diam.NewRequest(diam.ReAuth, 4, fixtureDictionary())
		req.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("eof-sess-1")))
		req.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example.net")))
		req.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		req.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		req.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
		req.AddAVP(diam.NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(0)))
		_, _ = req.WriteTo(c)
		// Immediately send TCP FIN right after the request frame while keeping
		// the read side open to receive the client's final RAA answer.
		if tc, ok := c.Connection().(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}
	addr := fixturePeer(t, serverSettings, nil, func(m *sm.StateMachine) {
		m.HandleIdx(diam.CommandIndex{AppID: 4, Code: diam.ReAuth, Request: false}, diam.HandlerFunc(func(_ diam.Conn, msg *diam.Message) {
			if field, err := msg.FindAVP(avp.ResultCode, 0); err == nil {
				if v, ok := field.Data.(datatype.Unsigned32); ok {
					gotRAA <- uint32(v)
				}
			}
		}))
	})
	d := liveDiscovery(t, addr, TCP)
	clock := &heldClock{}

	writeErrCh := make(chan error, 1)
	handler := diam.HandlerFunc(func(c diam.Conn, req *diam.Message) {
		// Pause briefly so the peer's FIN arrives while this handler is active,
		// then write the final answer back across the half-closed TCP socket.
		time.Sleep(30 * time.Millisecond)
		if c.Closed() {
			writeErrCh <- errors.New("expiryConn prematurely closed before writing final answer")
			return
		}
		ans := req.Answer(diam.Success)
		ans.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("eof-sess-1")))
		ans.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("client.example.net")))
		ans.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		_, err := ans.WriteTo(c)
		writeErrCh <- err
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP}}, DialConfig{
		Settings: fixtureSettings("client.example.net", "example.net"),
		Policy:   Policy{External: developmentProtection(), Authorize: authorizeFixture},
		Handler:  handler,
		Clock:    clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	select {
	case wErr := <-writeErrCh:
		if wErr != nil {
			t.Fatalf("final answer write after early EOF failed: %v", wErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not receive request before EOF")
	}
	select {
	case rc := <-gotRAA:
		if rc != diam.Success {
			t.Fatalf("server received final RAA Result-Code = %d, want %d", rc, diam.Success)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not receive final answer after early FIN")
	}
	// Once DispatchDone completes after the handler returns, the expiry timer must stop.
	deadline := time.Now().Add(2 * time.Second)
	for !clock.stopped.Load() {
		if time.Now().After(deadline) {
			t.Fatal("expiry timer not stopped after DispatchDone")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestDialConfigNilHandlerRejectsAndPropagatesClientFields(t *testing.T) {
	t.Run("nil-handler-emits-3001-instead-of-swallowing", func(t *testing.T) {
		serverSettings := fixtureSettings("peer.example.net", "example.net")
		answerCodeCh := make(chan uint32, 1)
		serverSettings.OnHandshake = func(c diam.Conn, _ *smpeer.Metadata) {
			// Send an application 4 request; client has Handler == nil so
			// sm.StateMachine should return 3001 instead of silently swallowing.
			req := diam.NewRequest(diam.ReAuth, 4, fixtureDictionary())
			req.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("nil-handler-1")))
			req.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example.net")))
			req.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
			req.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
			req.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
			req.AddAVP(diam.NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(0)))
			_, _ = req.WriteTo(c)
		}
		addr := fixturePeer(t, serverSettings, nil, func(m *sm.StateMachine) {
			m.HandleIdx(diam.CommandIndex{AppID: 4, Code: diam.ReAuth, Request: false}, diam.HandlerFunc(func(_ diam.Conn, msg *diam.Message) {
				if field, err := msg.FindAVP(avp.ResultCode, 0); err == nil {
					if v, ok := field.Data.(datatype.Unsigned32); ok {
						answerCodeCh <- uint32(v)
					}
				}
			}))
		})
		d := liveDiscovery(t, addr, TCP)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		conn, err := d.DialContext(ctx, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP}}, DialConfig{
			Settings:              fixtureSettings("client.example.net", "example.net"),
			Policy:                Policy{External: developmentProtection(), Authorize: authorizeFixture},
			MaxConcurrentHandlers: 2,
			MaxQueuedHandlers:     8,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		select {
		case rc := <-answerCodeCh:
			if rc != diam.CommandUnsupported {
				t.Fatalf("nil-handler answer Result-Code = %d, want %d", rc, diam.CommandUnsupported)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("nil-handler silently swallowed request instead of replying 3001")
		}
	})

	t.Run("watchdog-callbacks-receive-expiryConn", func(t *testing.T) {
		// Verify both DialConfig.Watchdog.OnEvent and DialConfig.OnWatchdogConnEvent
		// fire real RFC 3539 watchdog events and deliver *expiryConn (never the raw
		// diam.Conn), without mutating caller's WatchdogConfig. Run both clients
		// concurrently against a peer answering DWR so total wait is one TwInit (~6s).
		addr := fixturePeer(t, fixtureSettings("peer.example.net", "example.net"), nil, nil)
		d := liveDiscovery(t, addr, TCP)

		gotWDConn := make(chan diam.Conn, 4)
		gotWDEv := make(chan sm.WatchdogEvent, 4)
		userWD := &sm.WatchdogConfig{
			Enabled:  true,
			Interval: 6 * time.Second,
			OnEvent: func(c diam.Conn, ev sm.WatchdogEvent) {
				select {
				case gotWDConn <- c:
				default:
				}
				select {
				case gotWDEv <- ev:
				default:
				}
			},
		}
		var callerHookMarker atomic.Bool
		origFn := userWD.OnEvent
		userWD.OnEvent = func(c diam.Conn, ev sm.WatchdogEvent) {
			callerHookMarker.Store(true)
			origFn(c, ev)
		}

		gotConnEvConn := make(chan diam.Conn, 4)
		gotConnEv := make(chan sm.WatchdogEvent, 4)

		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()

		conn1, err := d.DialContext(ctx, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP}}, DialConfig{
			Settings:     fixtureSettings("client1.example.net", "example.net"),
			Policy:       Policy{External: developmentProtection(), Authorize: authorizeFixture},
			DecodeLimits: diam.DecodeLimits{MaxMessageBytes: 1 << 20, MaxAVPs: 256},
			Watchdog:     userWD,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer conn1.Close()

		conn2, err := d.DialContext(ctx, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP}}, DialConfig{
			Settings:         fixtureSettings("client2.example.net", "example.net"),
			Policy:           Policy{External: developmentProtection(), Authorize: authorizeFixture},
			EnableWatchdog:   true,
			WatchdogInterval: 6 * time.Second,
			OnWatchdogConnEvent: func(c diam.Conn, ev sm.WatchdogEvent) {
				select {
				case gotConnEvConn <- c:
				default:
				}
				select {
				case gotConnEv <- ev:
				default:
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer conn2.Close()

		select {
		case got := <-gotWDConn:
			if _, ok := got.(*expiryConn); !ok {
				t.Fatalf("Watchdog.OnEvent received raw %T instead of *expiryConn", got)
			}
			ev := <-gotWDEv
			if ev != sm.WatchdogRequestSent && ev != sm.WatchdogAnswerReceived {
				t.Fatalf("unexpected Watchdog.OnEvent event = %v", ev)
			}
		case <-ctx.Done():
			t.Fatal("Watchdog.OnEvent did not fire within watchdog interval")
		}
		if !callerHookMarker.Load() {
			t.Fatal("caller's Watchdog.OnEvent was not invoked")
		}

		select {
		case got := <-gotConnEvConn:
			if _, ok := got.(*expiryConn); !ok {
				t.Fatalf("OnWatchdogConnEvent received raw %T instead of *expiryConn", got)
			}
			ev := <-gotConnEv
			if ev != sm.WatchdogRequestSent && ev != sm.WatchdogAnswerReceived {
				t.Fatalf("unexpected OnWatchdogConnEvent event = %v", ev)
			}
		case <-ctx.Done():
			t.Fatal("OnWatchdogConnEvent did not fire within watchdog interval")
		}
	})
}

func TestResolverSharesInFlightPositiveLookupAndHandlesLeaderCancel(t *testing.T) {
	t.Run("shares-single-positive-query", func(t *testing.T) {
		var queries atomic.Int32
		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		addr := authoritative(t, func(q *dns.Msg, _ string) *dns.Msg {
			queries.Add(1)
			once.Do(func() { close(entered) })
			<-release
			r := reply(q)
			r.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 60}, A: rdata.A{Addr: netip.MustParseAddr("192.0.2.10")}}}
			return r
		})
		r := adapter(t, addr, DNSConfig{Network: "tcp"})
		concrete := r.(*dnsResolver)
		const callers = 8
		waitersAttached := make(chan struct{}, callers)
		concrete.testOnWait = func() { waitersAttached <- struct{}{} }

		var wg sync.WaitGroup
		errs := make(chan error, callers)
		for range callers {
			wg.Go(func() {
				ans, err := r.Lookup(context.Background(), "shared.example.test", TypeA)
				if err != nil {
					errs <- err
					return
				}
				if len(ans.Records) != 1 || ans.Records[0].Address.String() != "192.0.2.10" {
					errs <- errors.New("unexpected answer")
				}
			})
		}
		<-entered
		for range callers - 1 {
			select {
			case <-waitersAttached:
			case <-time.After(2 * time.Second):
				t.Fatal("waiters did not attach to in-flight lookup")
			}
		}
		close(release)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
		if got := queries.Load(); got != 1 {
			t.Fatalf("concurrent positive lookups issued %d DNS queries, want 1", got)
		}
	})

	t.Run("leader-cancel-does-not-fail-live-waiter", func(t *testing.T) {
		var queries atomic.Int32
		firstEntered := make(chan struct{})
		firstRelease := make(chan struct{})
		addr := authoritative(t, func(q *dns.Msg, _ string) *dns.Msg {
			n := queries.Add(1)
			if n == 1 {
				close(firstEntered)
				<-firstRelease
			}
			r := reply(q)
			r.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 60}, A: rdata.A{Addr: netip.MustParseAddr("192.0.2.11")}}}
			return r
		})
		release := sync.OnceFunc(func() { close(firstRelease) })
		defer release()
		r := adapter(t, addr, DNSConfig{Network: "tcp"})
		waiterAttached := make(chan struct{}, 1)
		r.(*dnsResolver).testOnWait = func() { waiterAttached <- struct{}{} }

		leaderCtx, leaderCancel := context.WithCancel(context.Background())
		leaderDone := make(chan error, 1)
		go func() {
			_, err := r.Lookup(leaderCtx, "cancel-share.example.test", TypeA)
			leaderDone <- err
		}()
		<-firstEntered

		waiterDone := make(chan Answer, 1)
		waiterErr := make(chan error, 1)
		go func() {
			ans, err := r.Lookup(context.Background(), "cancel-share.example.test", TypeA)
			if err != nil {
				waiterErr <- err
				return
			}
			waiterDone <- ans
		}()
		select {
		case <-waiterAttached:
		case <-time.After(2 * time.Second):
			t.Fatal("waiter did not attach to in-flight lookup")
		}
		leaderCancel()
		if err := <-leaderDone; !errors.Is(err, context.Canceled) {
			t.Fatalf("leader err = %v, want Canceled", err)
		}
		release()
		select {
		case err := <-waiterErr:
			t.Fatalf("live waiter inherited leader cancellation: %v", err)
		case ans := <-waiterDone:
			if got := queries.Load(); got != 1 {
				t.Fatalf("leader cancellation restarted shared exchange: %d queries", got)
			}
			if len(ans.Records) != 1 || ans.Records[0].Address.String() != "192.0.2.11" {
				t.Fatalf("waiter answer = %+v", ans)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("live waiter did not complete after leader cancellation")
		}
	})
}

func TestTLSSkipsUnusedStaticCertsWhenGetClientCertificateSet(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	serverTLS, clientTLS := fixtureTLS(t, []string{"peer.example.net"})
	validDynamic := clientTLS.Certificates[0]
	expiredStatic, _, _ := makeCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(999),
		NotBefore:    now.Add(-2 * time.Hour),
		NotAfter:     now.Add(-time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, nil, nil)
	// Per crypto/tls.Config, Certificates is ignored when GetClientCertificate is set.
	clientTLS.Certificates = []tls.Certificate{expiredStatic}
	clientTLS.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &validDynamic, nil
	}

	policy, err := (Policy{TLS: clientProfile(clientTLS), Authorize: authorizeFixture}).freeze()
	if err != nil {
		t.Fatal(err)
	}
	selected, err := policy.TLS.X509.Identity.GetClientCertificateContext(t.Context(), &tls.CertificateRequestInfo{})
	if err != nil || selected != &validDynamic {
		t.Fatalf("selected wrong credential: %v", err)
	}
	candidate := Candidate{Realm: "example.net", ApplicationID: 4, Transport: TLS, Host: "peer.example.net", Port: 5868, Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, ExpiresAt: now.Add(2 * time.Hour)}
	spec, err := policy.prepare(candidate, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	conn := &evidenceConn{state: fixtureEvidence(serverTLS, validDynamic.Leaf.NotAfter)}
	meta := &smpeer.Metadata{OriginHost: "peer.example.net", OriginRealm: "example.net", Applications: []uint32{4}}
	deadline, err := spec.Validate(conn, meta)
	if err != nil {
		t.Fatalf("expired unused static certificate rejected valid GetClientCertificate handshake: %v", err)
	}
	if !deadline.Equal(validDynamic.Leaf.NotAfter) {
		t.Fatalf("deadline = %s, want %s", deadline, validDynamic.Leaf.NotAfter)
	}
}

func TestDiscoverPartialOnLimitAndSCTPMultihomePolicy(t *testing.T) {
	t.Run("allow-partial-on-limit", func(t *testing.T) {
		r := &fakeResolver{answers: basicAnswers(), errors: make(map[lookupKey]error)}
		baseTime := r.answers[lookupKey{"example.net.", TypeNAPTR}].ReceivedAt
		// Add a second lower-priority SRV target that will push past MaxQueries.
		srvKey := lookupKey{"_diameters._tcp.example.net.", TypeSRV}
		a := r.answers[srvKey]
		a.Records = append(a.Records, srv("_diameters._tcp.example.net.", "peer2.example.net.", 5868, 20, 1, 600))
		r.answers[srvKey] = a
		r.answers[lookupKey{"peer2.example.net.", TypeA}] = Answer{ReceivedAt: baseTime, Records: []Record{address("peer2.example.net.", "192.0.2.2", 600)}}

		// MaxQueries=4 covers NAPTR(1) + SRV(2) + peer1 A(3) + peer1 AAAA(4), then peer2 hits ErrLimit.
		strict, err := New(Config{Resolver: r, Now: func() time.Time { return baseTime }, MaxQueries: 4})
		if err != nil {
			t.Fatal(err)
		}
		if cands, err := strict.Discover(context.Background(), Request{Realm: "example.net", ApplicationID: 4}); !errors.Is(err, ErrLimit) || len(cands) != 0 {
			t.Fatalf("strict Discover = (%d, %v), want (0, ErrLimit)", len(cands), err)
		}

		partial, err := New(Config{Resolver: r, Now: func() time.Time { return baseTime }, MaxQueries: 4, AllowPartialOnLimit: true})
		if err != nil {
			t.Fatal(err)
		}
		cands, err := partial.Discover(context.Background(), Request{Realm: "example.net", ApplicationID: 4})
		if !errors.Is(err, ErrLimit) || len(cands) != 1 || cands[0].Host != "peer.example.net" {
			t.Fatalf("partial Discover = (%+v, %v), want 1 candidate + ErrLimit", cands, err)
		}
	})

	t.Run("sctp-multihome-endpoints-and-order", func(t *testing.T) {
		cand := Candidate{
			Realm:         "example.net",
			ApplicationID: 4,
			Transport:     SCTP,
			Host:          "peer.example.net",
			Port:          3868,
			Addresses:     []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")},
			Names:         []string{"example.net", "peer.example.net"},
			ExpiresAt:     time.Now().Add(time.Minute),
		}
		pol := Policy{
			External:      developmentProtection(),
			SCTPMultihome: true,
			Authorize:     authorizeFixture,
			OrderAddresses: func(in []netip.Addr) []netip.Addr {
				slices.Reverse(in)
				return in
			},
		}
		spec, err := pol.prepare(cand, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if len(spec.Peer.Endpoints) != 3 {
			t.Fatalf("SCTP multihome endpoints = %+v, want 1 multihome + 2 single fallbacks", spec.Peer.Endpoints)
		}
		if got := spec.Peer.Endpoints[0].Endpoint.Address(); got.Port != 3868 || !slices.Equal(got.RemoteAddrs, cand.Addresses) {
			t.Fatalf("primary multihome address = %+v", got)
		}
		if got := spec.Peer.Endpoints[1].Endpoint.Address(); !slices.Equal(got.RemoteAddrs, cand.Addresses[1:]) {
			t.Fatalf("wrong first fallback: %+v", got)
		}
		unordered := pol
		unordered.OrderAddresses = nil
		other, err := unordered.prepare(cand, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if !sameEndpoint(spec.Peer, other.Peer) {
			t.Fatal("permuted SCTP address sets differ")
		}
		// Reject OrderAddresses returning an address outside the DNS candidate.
		badPol := pol
		badPol.OrderAddresses = func([]netip.Addr) []netip.Addr {
			return []netip.Addr{netip.MustParseAddr("198.51.100.9")}
		}
		if _, err := badPol.prepare(cand, time.Now); !errors.Is(err, ErrInvalid) {
			t.Fatalf("unauthorized OrderAddresses err = %v, want ErrInvalid", err)
		}
	})
}
