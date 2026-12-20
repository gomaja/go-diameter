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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/peer"
	"github.com/gomaja/go-diameter/diam/sm"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

type resolverFunc func(ctx context.Context, name string, typ RRType) (Answer, error)

func (f resolverFunc) Lookup(ctx context.Context, name string, typ RRType) (Answer, error) {
	return f(ctx, name, typ)
}

func TestControllerStrongerWatchWithdrawsWeakerBindingsImmediately(t *testing.T) {
	serverTLS, clientTLS := fixtureTLS(t, []string{"example.net", "_diameters._tcp.example.net", "tls.example.net"})
	tlsAddr := fixturePeer(t, fixtureSettings("tls.example.net", "example.net"), serverTLS, nil)
	tcpTarget := controllerPeer(t, "tcp.example.net", "example.net")
	_, tlsPortStr, err := net.SplitHostPort(tlsAddr)
	if err != nil {
		t.Fatal(err)
	}
	var tlsPort uint16
	for _, ch := range tlsPortStr {
		tlsPort = tlsPort*10 + uint16(ch-'0')
	}

	baseRes := &multiTransportResolver{
		tlsTarget:     controllerTarget{host: "tls.example.net", port: tlsPort},
		tcpTarget:     tcpTarget,
		authenticated: false,
		ttl:           60,
		now:           time.Now,
	}

	var blockStrictDNS atomic.Bool
	strictDNSStarted := make(chan struct{}, 2)
	strictDNSRelease := make(chan struct{})
	res := resolverFunc(func(ctx context.Context, name string, typ RRType) (Answer, error) {
		if blockStrictDNS.Load() && typ == TypeNAPTR {
			select {
			case strictDNSStarted <- struct{}{}:
			default:
			}
			select {
			case <-strictDNSRelease:
			case <-ctx.Done():
				return Answer{}, ctx.Err()
			}
		}
		return baseRes.Lookup(ctx, name, typ)
	})

	d, err := New(Config{Resolver: res, Now: time.Now, RandIntn: func(int) int { return 0 }})
	if err != nil {
		t.Fatal(err)
	}
	m := controllerManager(t, time.Now, nil, nil)
	c, err := NewController(d, m, Policy{
		TLSConfig:      clientTLS,
		AllowPlaintext: true,
		Authorize:      authorizeFixture,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = c.Close(ctx)
	})

	// 1. Weak watch permitting TCP establishes a plaintext route.
	weakCtx, weakCancel := context.WithCancel(context.Background())
	defer weakCancel()
	weakDone := make(chan error, 1)
	go func() {
		weakDone <- c.Watch(weakCtx, Request{
			Realm:         "example.net",
			ApplicationID: 4,
			Transports:    []Transport{TCP, TLS},
		})
	}()
	controllerAwait(t, func() bool { return m.HasRoute("example.net", 4) })

	// 2. Block DNS and attach a stronger TLS-only + RequireAuthenticated watch.
	// The incompatible plaintext route MUST be withdrawn synchronously BEFORE
	// the stronger watch's blocked DNS query returns.
	blockStrictDNS.Store(true)
	strictCtx, strictCancel := context.WithCancel(context.Background())
	defer strictCancel()
	strictDone := make(chan error, 1)
	go func() {
		strictDone <- c.Watch(strictCtx, Request{
			Realm:                "example.net",
			ApplicationID:        4,
			Transports:           []Transport{TLS},
			RequireAuthenticated: true,
		})
	}()

	select {
	case <-strictDNSStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("stronger watch did not reach DNS discovery")
	}

	// Plaintext route MUST already be gone while DNS is still blocked.
	if m.HasRoute("example.net", 4) {
		t.Fatal("weaker plaintext route remained eligible after stronger TLS+authenticated watch attached")
	}

	// Enable authenticated DNS and release; stronger watch establishes TLS route.
	baseRes.mu.Lock()
	baseRes.authenticated = true
	baseRes.mu.Unlock()
	close(strictDNSRelease)
	controllerAwait(t, func() bool {
		c.mu.Lock()
		_, hasTLS := c.owned["tls.example.net"]
		c.mu.Unlock()
		return hasTLS && m.HasRoute("example.net", 4)
	})
	c.mu.Lock()
	_, hasTCP := c.owned["tcp.example.net"]
	_, hasTLS := c.owned["tls.example.net"]
	c.mu.Unlock()
	if hasTCP || !hasTLS {
		t.Fatalf("post-tightening bindings: tcp=%v tls=%v, want tcp=false tls=true", hasTCP, hasTLS)
	}

	strictCancel()
	weakCancel()
	if err := <-strictDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("strict watch exit = %v, want Canceled", err)
	}
	if err := <-weakDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("weak watch exit = %v, want Canceled", err)
	}
}

func TestControllerThreeWayTransportConflictRejectedAtomically(t *testing.T) {
	serverTLS, clientTLS := fixtureTLS(t, []string{"example.net", "_diameters._tcp.example.net", "peer.example.net"})
	tlsAddr := fixturePeer(t, fixtureSettings("peer.example.net", "example.net"), serverTLS, nil)
	_, portStr, err := net.SplitHostPort(tlsAddr)
	if err != nil {
		t.Fatal(err)
	}
	var tlsPort uint16
	for _, ch := range portStr {
		tlsPort = tlsPort*10 + uint16(ch-'0')
	}

	baseRes := &multiTransportResolver{
		tlsTarget: controllerTarget{host: "peer.example.net", port: tlsPort},
		tcpTarget: controllerTarget{host: "peer.example.net", port: tlsPort},
		ttl:       60,
		now:       time.Now,
	}

	var holdSecond atomic.Bool
	secondBlocked := make(chan struct{}, 2)
	secondRelease := make(chan struct{})
	res := resolverFunc(func(ctx context.Context, name string, typ RRType) (Answer, error) {
		if holdSecond.Load() && typ == TypeNAPTR {
			select {
			case secondBlocked <- struct{}{}:
			default:
			}
			select {
			case <-secondRelease:
			case <-ctx.Done():
				return Answer{}, ctx.Err()
			}
		}
		return baseRes.Lookup(ctx, name, typ)
	})

	d, err := New(Config{Resolver: res, Now: time.Now, RandIntn: func(int) int { return 0 }})
	if err != nil {
		t.Fatal(err)
	}
	m := controllerManager(t, time.Now, nil, nil)
	c, err := NewController(d, m, Policy{TLSConfig: clientTLS, AllowPlaintext: true, Authorize: authorizeFixture})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = c.Close(ctx)
	})

	// Watch A: {TLS, TCP}
	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	doneA := make(chan error, 1)
	go func() {
		doneA <- c.Watch(ctxA, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TLS, TCP}})
	}()
	controllerAwait(t, func() bool { return m.HasRoute("example.net", 4) })

	// Watch B: {TLS, SCTP} — blocks inside reconciliation holding keyGates[key]
	holdSecond.Store(true)
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelB()
	doneB := make(chan error, 1)
	go func() {
		doneB <- c.Watch(ctxB, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TLS, SCTP}})
	}()
	select {
	case <-secondBlocked:
	case <-time.After(2 * time.Second):
		t.Fatal("watch B did not enter reconciliation")
	}

	// Watch C: {TCP, SCTP} — pairwise compatible with A (TCP) and B (SCTP),
	// but collective intersection A∩B∩C is EMPTY! Must fail IMMEDIATELY with
	// ErrConflict even while B holds the key gate, without polluting watchOwners.
	errC := c.Watch(context.Background(), Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP, SCTP}})
	if !errors.Is(errC, ErrConflict) {
		t.Fatalf("three-way conflict watch C err = %v, want ErrConflict", errC)
	}
	key := bindingKey{realm: "example.net", app: 4}
	c.mu.Lock()
	ownerCount := len(c.watchOwners[key])
	c.mu.Unlock()
	if ownerCount != 2 {
		t.Fatalf("rejected watch C polluted watchOwners: count=%d, want 2", ownerCount)
	}

	// Release B; both A and B complete cleanly without ErrConflict.
	close(secondRelease)
	cancelB()
	if err := <-doneB; !errors.Is(err, context.Canceled) {
		t.Fatalf("watch B err = %v, want Canceled", err)
	}
	cancelA()
	if err := <-doneA; !errors.Is(err, context.Canceled) {
		t.Fatalf("watch A err = %v, want Canceled", err)
	}
}

func TestControllerRollbackRestoresSharedHostAndRefresh(t *testing.T) {
	t.Run("refresh-rollback-restores-prior-deadline", func(t *testing.T) {
		p1 := controllerPeer(t, "p1.example.net", "example.net")
		p2 := controllerPeer(t, "p2.example.net", "example.net")
		baseNow := time.Now().Truncate(time.Second)
		var nowNanos atomic.Int64
		nowNanos.Store(baseNow.UnixNano())
		clock := func() time.Time { return time.Unix(0, nowNanos.Load()) }

		r := &controllerResolver{targets: []controllerTarget{p1}, ttl: 30, now: clock}
		m := controllerManager(t, clock, nil, nil)
		var cancelOnP2 atomic.Bool
		var opCancel context.CancelFunc
		c := controllerFixture(t, m, r, func(cand Candidate, _ diam.Conn, _ *smpeer.Metadata) error {
			if cancelOnP2.Load() && cand.Host == p2.host && opCancel != nil {
				opCancel()
			}
			return nil
		})

		// Establish initial 30s Ensure binding on p1.
		if err := c.Ensure(context.Background(), "example.net", 4); err != nil {
			t.Fatal(err)
		}
		key := bindingKey{realm: "example.net", app: 4}
		c.mu.Lock()
		initialExp := c.owned[p1.host].bindings[key].spec.ExpiresAt
		c.mu.Unlock()

		// Now DNS updates TTL to 120s and adds p2. Start a forced reconciliation
		// that refreshes p1 in place (extending to +120s) and then cancels during p2.
		r.mu.Lock()
		r.targets = []controllerTarget{p1, p2}
		r.ttl = 120
		r.mu.Unlock()

		ctx, cancel := context.WithCancel(context.Background())
		opCancel = cancel
		cancelOnP2.Store(true)
		if err := c.Watch(ctx, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP}}); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled Watch err = %v, want Canceled", err)
		}

		// p2 must be rolled back AND p1 must be restored to its prior 30s deadline
		// (not left extended to 120s by the canceled Watch).
		c.mu.Lock()
		_, hasP2 := c.owned[p2.host]
		p1Host := c.owned[p1.host]
		var restoredExp time.Time
		if p1Host != nil {
			restoredExp = p1Host.bindings[key].spec.ExpiresAt
		}
		c.mu.Unlock()
		if hasP2 {
			t.Fatal("newly added p2 survived canceled watch rollback")
		}
		if p1Host == nil || !restoredExp.Equal(initialExp) {
			t.Fatalf("p1 deadline after rollback = %v, want restored initial %v", restoredExp, initialExp)
		}
	})

	t.Run("shared-host-replacement-cancellation-preserves-sibling-app", func(t *testing.T) {
		// One host serves both app 1 and app 4; DNS proof changes (new SRV
		// owner name) so reconciling app 4 triggers replacement of the shared
		// lease, and cancellation hits mid-acquisition. App 1 MUST remain
		// intact and app 4's still-valid prior binding MUST be restored!
		orig := controllerPeer(t, "shared.example.net", "example.net")
		r := &controllerResolver{targets: []controllerTarget{orig}, ttl: 60, proof: "_diameter._tcp.v1.example.net.", now: time.Now}
		m := controllerManager(t, time.Now, nil, nil)

		var cancelV2 atomic.Bool
		var watchCancel context.CancelFunc
		c := controllerFixture(t, m, r, func(cand Candidate, _ diam.Conn, _ *smpeer.Metadata) error {
			if cancelV2.Load() && slices.Contains(cand.Names, "_diameter._tcp.v2.example.net") && watchCancel != nil {
				watchCancel()
			}
			return nil
		})

		if err := c.Ensure(context.Background(), "example.net", 1); err != nil {
			t.Fatalf("Ensure app 1: %v", err)
		}
		if err := c.Ensure(context.Background(), "example.net", 4); err != nil {
			t.Fatalf("Ensure app 4: %v", err)
		}

		// Change proof name so reconciling app 4 triggers shared-lease replacement.
		r.mu.Lock()
		r.proof = "_diameter._tcp.v2.example.net."
		r.mu.Unlock()

		ctx, cancel := context.WithCancel(context.Background())
		watchCancel = cancel
		cancelV2.Store(true)
		if err := c.Watch(ctx, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP}}); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled replacement Watch err = %v, want Canceled", err)
		}

		if !m.HasRoute("example.net", 1) {
			t.Fatal("sibling app 1 route was destroyed when app 4 replacement canceled")
		}
		if !m.HasRoute("example.net", 4) {
			t.Fatal("still-valid prior app 4 route was not restored after canceled replacement")
		}
	})
}

func TestControllerReaperGenerationCheckPreventsDeletingFreshLease(t *testing.T) {
	target := controllerPeer(t, "race.example.net", "example.net")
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
	c, err := NewController(d, m, Policy{AllowPlaintext: true, Authorize: authorizeFixture, Clock: clock})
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
	// Advance clock past initial 10s TTL.
	nanos.Add(int64(15 * time.Second))

	paused := make(chan struct{})
	resume := make(chan struct{})
	var pauseOnce sync.Once
	c.mu.Lock()
	c.testReapBeforeRemove = func(string, bindingKey) {
		pauseOnce.Do(func() {
			close(paused)
			<-resume
		})
	}
	c.mu.Unlock()

	reaperDone := make(chan struct{})
	go func() {
		defer close(reaperDone)
		clock.fireAll()
	}()

	select {
	case <-paused:
	case <-time.After(2 * time.Second):
		t.Fatal("reaper did not hit pause barrier")
	}

	// Clear the barrier for Ensure's own lazy reap pass, then install a FRESH
	// lease for the exact same (host, key) while the background reaper is paused
	// holding the stale snapshot!
	c.mu.Lock()
	c.testReapBeforeRemove = nil
	c.mu.Unlock()
	if err := c.Ensure(context.Background(), "example.net", 4); err != nil {
		close(resume)
		t.Fatalf("fresh Ensure while reaper paused: %v", err)
	}

	close(resume)
	<-reaperDone

	// The freshly installed binding MUST NOT have been deleted by the stale reaper!
	c.mu.Lock()
	owned := c.owned[target.host]
	c.mu.Unlock()
	if owned == nil || !m.HasRoute("example.net", 4) {
		t.Fatal("stale background reaper deleted freshly installed Ensure binding")
	}
}

func TestControllerWatchPanicReleasesGatesAndSlots(t *testing.T) {
	t.Run("resolver-panic", func(t *testing.T) {
		target := controllerPeer(t, "ok.example.net", "example.net")
		base := &controllerResolver{targets: []controllerTarget{target}, ttl: 60, now: time.Now}
		var shouldPanic atomic.Bool
		shouldPanic.Store(true)
		r := resolverFunc(func(ctx context.Context, name string, typ RRType) (Answer, error) {
			if shouldPanic.Load() {
				panic("resolver boom")
			}
			return base.Lookup(ctx, name, typ)
		})
		d, err := New(Config{Resolver: r, Now: time.Now, RandIntn: func(int) int { return 0 }})
		if err != nil {
			t.Fatal(err)
		}
		m := controllerManager(t, time.Now, nil, nil)
		c, err := NewController(d, m, Policy{
			AllowPlaintext:               true,
			Authorize:                    authorizeFixture,
			MaxConcurrentReconciliations: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = c.Close(ctx)
		})

		panicked := make(chan any, 1)
		go func() {
			defer func() { panicked <- recover() }()
			_ = c.Watch(context.Background(), Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP}})
		}()
		select {
		case v := <-panicked:
			if v != "resolver boom" {
				t.Fatalf("recovered = %v, want resolver boom", v)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Watch self-deadlocked during panic unwind")
		}

		// Both key gate and the single concurrency slot must be free now.
		shouldPanic.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := c.Ensure(ctx, "example.net", 4); err != nil {
			t.Fatalf("subsequent Ensure after Watch panic failed (leaked gate/slot): %v", err)
		}
	})

	t.Run("order-addresses-panic", func(t *testing.T) {
		target := controllerPeer(t, "ok2.example.net", "example.net")
		r := &controllerResolver{targets: []controllerTarget{target}, ttl: 60, now: time.Now}
		d, err := New(Config{Resolver: r, Now: time.Now, RandIntn: func(int) int { return 0 }})
		if err != nil {
			t.Fatal(err)
		}
		m := controllerManager(t, time.Now, nil, nil)
		var shouldPanic atomic.Bool
		shouldPanic.Store(true)
		c, err := NewController(d, m, Policy{
			AllowPlaintext:               true,
			Authorize:                    authorizeFixture,
			MaxConcurrentReconciliations: 1,
			OrderAddresses: func(in []netip.Addr) []netip.Addr {
				if shouldPanic.Load() {
					panic("order boom")
				}
				return in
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

		panicked := make(chan any, 1)
		go func() {
			defer func() { panicked <- recover() }()
			_ = c.Watch(context.Background(), Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP}})
		}()
		select {
		case v := <-panicked:
			if v != "order boom" {
				t.Fatalf("recovered = %v, want order boom", v)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Watch self-deadlocked during OrderAddresses panic unwind")
		}

		shouldPanic.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := c.Ensure(ctx, "example.net", 4); err != nil {
			t.Fatalf("subsequent Ensure after OrderAddresses panic failed: %v", err)
		}
	})

	t.Run("rand-intn-jitter-panic", func(t *testing.T) {
		target := controllerPeer(t, "ok3.example.net", "example.net")
		r := &controllerResolver{targets: []controllerTarget{target}, ttl: 60, now: time.Now}
		var shouldPanic atomic.Bool
		shouldPanic.Store(true)
		d, err := New(Config{
			Resolver: r,
			Now:      time.Now,
			RandIntn: func(n int) int {
				if n == 21 && shouldPanic.Load() {
					panic("jitter boom")
				}
				return 0
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		m := controllerManager(t, time.Now, nil, nil)
		c, err := NewController(d, m, Policy{
			AllowPlaintext:               true,
			Authorize:                    authorizeFixture,
			MaxConcurrentReconciliations: 1,
		})
		if err != nil {
			t.Fatal(err)
		}

		panicked := make(chan any, 1)
		go func() {
			defer func() { panicked <- recover() }()
			_ = c.Watch(context.Background(), Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP}})
		}()
		select {
		case v := <-panicked:
			if v != "jitter boom" {
				t.Fatalf("recovered = %v, want jitter boom", v)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Watch deadlocked during RandIntn(21) panic unwind")
		}

		shouldPanic.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := c.Ensure(ctx, "example.net", 4); err != nil {
			t.Fatalf("subsequent Ensure after RandIntn panic failed: %v", err)
		}
		if err := c.Close(ctx); err != nil {
			t.Fatalf("Close after RandIntn panic failed: %v", err)
		}
	})
}

func TestControllerSameKeyWaitersDoNotExhaustGlobalSlots(t *testing.T) {
	fastTarget := controllerPeer(t, "peer.fast.example", "fast.example")
	slowStarted := make(chan struct{})
	slowRelease := make(chan struct{})
	var slowOnce sync.Once
	r := resolverFunc(func(ctx context.Context, name string, typ RRType) (Answer, error) {
		if name == "slow.example." {
			slowOnce.Do(func() { close(slowStarted) })
			select {
			case <-slowRelease:
			case <-ctx.Done():
				return Answer{}, ctx.Err()
			}
			return Answer{ReceivedAt: time.Now(), RCode: RCodeNameError}, nil
		}
		a := Answer{ReceivedAt: time.Now()}
		switch typ {
		case TypeNAPTR:
			if name == "fast.example." {
				a.Records = []Record{nap(name, "aaa:diameter.tcp", "s", "_diameter._tcp.fast.example.", 60)}
			}
		case TypeSRV:
			if name == "_diameter._tcp.fast.example." {
				a.Records = []Record{srv(name, fastTarget.host+".", fastTarget.port, 0, 1, 60)}
			}
		case TypeA:
			if name == fastTarget.host+"." {
				a.Records = []Record{address(name, "127.0.0.1", 60)}
			}
		}
		return a, nil
	})
	d, err := New(Config{Resolver: r, Now: time.Now, RandIntn: func(int) int { return 0 }})
	if err != nil {
		t.Fatal(err)
	}
	m := controllerManager(t, time.Now, nil, nil)
	c, err := NewController(d, m, Policy{
		AllowPlaintext:               true,
		Authorize:                    authorizeFixture,
		MaxConcurrentReconciliations: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = c.Close(ctx)
	})

	// Launch 6 concurrent callers all contending on the SAME slow key. With
	// per-key queuing ahead of concSem, they consume only 1 global slot total,
	// leaving the 2nd slot immediately available for fast.example!
	slowCtx, slowCancel := context.WithCancel(context.Background())
	defer slowCancel()
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = c.Ensure(slowCtx, "slow.example", 4)
		}()
	}
	<-slowStarted

	fastCtx, fastCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer fastCancel()
	if err := c.Ensure(fastCtx, "fast.example", 4); err != nil {
		t.Fatalf("same-key waiters starved unrelated fast realm: %v", err)
	}
	close(slowRelease)
	slowCancel()
	wg.Wait()
}

func TestControllerOnRefreshCloseReentrancyPanicAndCancel(t *testing.T) {
	target := controllerPeer(t, "obs.example.net", "example.net")
	r := &controllerResolver{targets: []controllerTarget{target}, ttl: 1, now: time.Now}
	m := controllerManager(t, time.Now, nil, nil)
	d, err := New(Config{Resolver: r, Now: time.Now, RandIntn: func(int) int { return 0 }})
	if err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	closedOK := make(chan error, 1)
	var c *Controller
	c, err = NewController(d, m, Policy{
		AllowPlaintext: true,
		Authorize:      authorizeFixture,
		OnRefresh: func(RefreshEvent) {
			n := calls.Add(1)
			if n == 1 {
				panic("observer panic should be contained")
			}
			if n == 2 {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				closedOK <- c.Close(ctx)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	watchDone := make(chan error, 1)
	go func() {
		watchDone <- c.Watch(context.Background(), Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP}})
	}()

	select {
	case err := <-closedOK:
		if err != nil {
			t.Fatalf("Close called from OnRefresh failed or deadlocked: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("OnRefresh panic killed observer or Close deadlocked")
	}
	if err := <-watchDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("Watch exit after Close = %v, want Canceled", err)
	}
}

func TestControllerReapsCertCappedEffectiveExpiryAndClearsStalePersistence(t *testing.T) {
	t.Run("cert-capped-effective-expiry", func(t *testing.T) {
		baseNow := time.Now().Truncate(time.Second)
		var nanos atomic.Int64
		nanos.Store(baseNow.UnixNano())
		now := func() time.Time { return time.Unix(0, nanos.Load()) }

		// Peer has 24-hour DNS TTL, but server & client certs expire in 5 minutes.
		_, caCert, caKey := makeCertificate(t, &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			NotBefore:             baseNow.Add(-time.Minute),
			NotAfter:              baseNow.Add(48 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}, nil, nil)
		srvCert, _, _ := makeCertificate(t, &x509.Certificate{
			SerialNumber: big.NewInt(2),
			DNSNames:     []string{"example.net", "_diameters._tcp.example.net", "shortcert.example.net"},
			NotBefore:    baseNow.Add(-time.Minute),
			NotAfter:     baseNow.Add(5 * time.Minute),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, caCert, caKey)
		cliCert, _, _ := makeCertificate(t, &x509.Certificate{
			SerialNumber: big.NewInt(3),
			DNSNames:     []string{"client.example.net"},
			NotBefore:    baseNow.Add(-time.Minute),
			NotAfter:     baseNow.Add(5 * time.Minute),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}, caCert, caKey)
		pool := x509.NewCertPool()
		pool.AddCert(caCert)
		serverTLS := &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12, Time: now}
		clientTLS := &tls.Config{Certificates: []tls.Certificate{cliCert}, RootCAs: pool, MinVersion: tls.VersionTLS12, Time: now}

		addr := fixturePeer(t, fixtureSettings("shortcert.example.net", "example.net"), serverTLS, nil)
		_, portStr, _ := net.SplitHostPort(addr)
		var port uint16
		for _, ch := range portStr {
			port = port*10 + uint16(ch-'0')
		}
		res := &multiTransportResolver{
			tlsTarget: controllerTarget{host: "shortcert.example.net", port: port},
			ttl:       86400, // 24-hour DNS TTL
			now:       now,
		}
		d, err := New(Config{Resolver: res, Now: now, RandIntn: func(int) int { return 0 }})
		if err != nil {
			t.Fatal(err)
		}
		m := controllerManager(t, now, nil, nil)
		clock := &scriptClock{}
		c, err := NewController(d, m, Policy{TLSConfig: clientTLS, Authorize: authorizeFixture, Clock: clock})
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
		// Advance only 6 minutes (past 5m cert expiry, far before 24h DNS TTL).
		nanos.Add(int64(6 * time.Minute))
		clock.fireAll()

		c.mu.Lock()
		nOwned := len(c.owned)
		nPersistent := len(c.persistent)
		c.mu.Unlock()
		if nOwned != 0 || nPersistent != 0 {
			t.Fatalf("cert-capped binding not reaped at effective expiry: owned=%d persistent=%d", nOwned, nPersistent)
		}
	})

	t.Run("stale-persistence-cleared-on-withdrawal-while-watched", func(t *testing.T) {
		target := controllerPeer(t, "withdraw.example.net", "example.net")
		r := &controllerResolver{targets: []controllerTarget{target}, ttl: 1, now: time.Now}
		m := controllerManager(t, time.Now, nil, nil)
		c := controllerFixture(t, m, r, nil)

		if err := c.Ensure(context.Background(), "example.net", 4); err != nil {
			t.Fatal(err)
		}
		wCtx, wCancel := context.WithCancel(context.Background())
		wDone := make(chan error, 1)
		go func() {
			wDone <- c.Watch(wCtx, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP}})
		}()
		controllerAwait(t, func() bool {
			c.mu.Lock()
			defer c.mu.Unlock()
			return len(c.watchOwners[bindingKey{"example.net", 4}]) == 1
		})

		// Withdraw service completely while watched -> binding and persistent
		// marker MUST both be cleared!
		r.mu.Lock()
		r.targets = nil
		r.mu.Unlock()
		controllerAwait(t, func() bool { return !m.HasRoute("example.net", 4) })

		wCancel()
		if err := <-wDone; !errors.Is(err, context.Canceled) {
			t.Fatalf("watch exit = %v, want Canceled", err)
		}

		key := bindingKey{realm: "example.net", app: 4}
		c.mu.Lock()
		stillPersistent := c.persistent[key]
		c.mu.Unlock()
		if stillPersistent {
			t.Fatal("stale persistent marker survived complete binding withdrawal")
		}
	})
}

func TestTLSClientCredentialPerHandshakeAndResumption(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	clock := func() time.Time { return now }

	t.Run("failed-mtls-handshake-does-not-admit-subsequent-non-mtls", func(t *testing.T) {
		serverTLS, clientTLS := fixtureTLS(t, []string{"peer.example.net"})
		cred := clientTLS.Certificates[0]
		clientTLS.Certificates = nil
		clientTLS.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &cred, nil
		}
		policy := Policy{TLSConfig: clientTLS, Authorize: authorizeFixture}
		cand := Candidate{Realm: "example.net", ApplicationID: 4, Transport: TLS, Host: "peer.example.net", Port: 5868, Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, ExpiresAt: now.Add(2 * time.Hour)}
		spec, ev, err := policy.prepareWithEvidence(cand, clock, nil)
		if err != nil {
			t.Fatal(err)
		}
		leaf := serverTLS.Certificates[0].Leaf
		state := tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		meta := &smpeer.Metadata{OriginHost: "peer.example.net", OriginRealm: "example.net", Applications: []uint32{4}}

		// Handshake A passes VerifyConnection and GetClientCertificate, then fails before Validate.
		if err := ev.config.VerifyConnection(state); err != nil {
			t.Fatal(err)
		}
		if _, err := ev.config.GetClientCertificate(&tls.CertificateRequestInfo{}); err != nil {
			t.Fatal(err)
		}
		// Handshake B connects to a server that does NOT request a client cert:
		// VerifyConnection runs, GetClientCertificate does NOT run.
		if err := ev.config.VerifyConnection(state); err != nil {
			t.Fatal(err)
		}
		if _, err := spec.Validate(&refreshTLSConn{state: state}, meta); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("non-mTLS handshake B admitted using stale failed-handshake A evidence: %v", err)
		}
	})

	t.Run("overlapping-verified-only-one-selects-rejects-uncertified", func(t *testing.T) {
		serverTLS, clientTLS := fixtureTLS(t, []string{"peer.example.net"})
		cred := clientTLS.Certificates[0]
		clientTLS.Certificates = nil
		clientTLS.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &cred, nil
		}
		policy := Policy{TLSConfig: clientTLS, Authorize: authorizeFixture}
		cand := Candidate{Realm: "example.net", ApplicationID: 4, Transport: TLS, Host: "peer.example.net", Port: 5868, Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, ExpiresAt: now.Add(2 * time.Hour)}
		spec, ev, err := policy.prepareWithEvidence(cand, clock, nil)
		if err != nil {
			t.Fatal(err)
		}
		leaf := serverTLS.Certificates[0].Leaf
		state := tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		meta := &smpeer.Metadata{OriginHost: "peer.example.net", OriginRealm: "example.net", Applications: []uint32{4}}

		// Interleaving: A verifies -> B verifies (no cert requested) -> A selects -> B validates.
		// B must NOT steal A's selection evidence.
		if err := ev.config.VerifyConnection(state); err != nil {
			t.Fatal(err)
		}
		if err := ev.config.VerifyConnection(state); err != nil {
			t.Fatal(err)
		}
		if _, err := ev.config.GetClientCertificate(&tls.CertificateRequestInfo{}); err != nil {
			t.Fatal(err)
		}
		if _, err := spec.Validate(&refreshTLSConn{state: state}, meta); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("uncertified overlapping handshake B stole A's selection evidence: %v", err)
		}
	})

	t.Run("transient-get-client-cert-error-does-not-poison-next-handshake", func(t *testing.T) {
		serverTLS, clientTLS := fixtureTLS(t, []string{"peer.example.net"})
		cred := clientTLS.Certificates[0]
		clientTLS.Certificates = nil
		var attempts atomic.Int32
		clientTLS.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if attempts.Add(1) == 1 {
				return nil, errors.New("transient kms error")
			}
			return &cred, nil
		}
		policy := Policy{TLSConfig: clientTLS, Authorize: authorizeFixture}
		cand := Candidate{Realm: "example.net", ApplicationID: 4, Transport: TLS, Host: "peer.example.net", Port: 5868, Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, ExpiresAt: now.Add(2 * time.Hour)}
		spec, ev, err := policy.prepareWithEvidence(cand, clock, nil)
		if err != nil {
			t.Fatal(err)
		}
		leaf := serverTLS.Certificates[0].Leaf
		state := tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		meta := &smpeer.Metadata{OriginHost: "peer.example.net", OriginRealm: "example.net", Applications: []uint32{4}}

		// Attempt 1 passes VerifyConnection, then aborts in GetClientCertificate.
		if err := ev.config.VerifyConnection(state); err != nil {
			t.Fatal(err)
		}
		if _, err := ev.config.GetClientCertificate(&tls.CertificateRequestInfo{}); err == nil {
			t.Fatal("expected transient GetClientCertificate error on attempt 1")
		}
		// Attempt 2 on the same shared tlsEvidence succeeds and MUST be admitted.
		if err := ev.config.VerifyConnection(state); err != nil {
			t.Fatal(err)
		}
		if _, err := ev.config.GetClientCertificate(&tls.CertificateRequestInfo{}); err != nil {
			t.Fatalf("attempt 2 GetClientCertificate: %v", err)
		}
		if deadline, err := spec.Validate(&refreshTLSConn{state: state}, meta); err != nil || !deadline.Equal(cred.Leaf.NotAfter) {
			t.Fatalf("attempt 2 rejected after transient attempt 1 error: deadline=%s err=%v", deadline, err)
		}
	})

	t.Run("static-client-certs-reject-non-mutual-tls-server", func(t *testing.T) {
		// Real TLS server that does NOT request a client certificate (NoClientCert),
		// with client configured with static Certificates (no GetClientCertificate).
		// Policy must still enforce mutual authentication and reject admission.
		serverTLS, clientTLS := fixtureTLS(t, []string{"example.net", "_diameters._tcp.example.net", "peer.example.net"})
		serverTLS.ClientAuth = tls.NoClientCert
		addr := fixturePeer(t, fixtureSettings("peer.example.net", "example.net"), serverTLS, nil)
		d := liveDiscovery(t, addr, TLS)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		conn, err := d.DialContext(ctx, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TLS}}, DialConfig{
			Settings: fixtureSettings("client.example.net", "example.net"),
			Policy:   Policy{TLSConfig: clientTLS, Authorize: authorizeFixture},
		})
		if conn != nil {
			conn.Close()
		}
		if !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("static-cert DialContext against non-mTLS server = %v, want ErrUnauthorized", err)
		}
	})

	t.Run("overlapping-handshakes-never-grant-longer-deadline", func(t *testing.T) {
		serverTLS, clientTLS := fixtureTLS(t, []string{"peer.example.net"})
		// Both client cert lifetimes stay under fixtureTLS's 60m server cert expiry.
		shortCert, _, _ := makeCertificate(t, &x509.Certificate{SerialNumber: big.NewInt(50), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(20 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature}, nil, nil)
		longCert, _, _ := makeCertificate(t, &x509.Certificate{SerialNumber: big.NewInt(51), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(45 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature}, nil, nil)
		var call atomic.Int32
		clientTLS.Certificates = nil
		clientTLS.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if call.Add(1) == 1 {
				return &shortCert, nil
			}
			return &longCert, nil
		}
		policy := Policy{TLSConfig: clientTLS, Authorize: authorizeFixture}
		cand := Candidate{Realm: "example.net", ApplicationID: 4, Transport: TLS, Host: "peer.example.net", Port: 5868, Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, ExpiresAt: now.Add(3 * time.Hour)}
		spec, ev, err := policy.prepareWithEvidence(cand, clock, nil)
		if err != nil {
			t.Fatal(err)
		}
		leaf := serverTLS.Certificates[0].Leaf
		state := tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		meta := &smpeer.Metadata{OriginHost: "peer.example.net", OriginRealm: "example.net", Applications: []uint32{4}}

		// Overlap A (20m) and B (45m) before either validates.
		if _, err := ev.config.GetClientCertificate(&tls.CertificateRequestInfo{}); err != nil {
			t.Fatal(err)
		}
		if _, err := ev.config.GetClientCertificate(&tls.CertificateRequestInfo{}); err != nil {
			t.Fatal(err)
		}
		connA := &refreshTLSConn{state: state}
		connB := &refreshTLSConn{state: state}
		expA, err := spec.Validate(connA, meta)
		if err != nil {
			t.Fatal(err)
		}
		if expA.After(now.Add(20 * time.Minute)) {
			t.Fatalf("overlapping handshake A inherited B's longer 45m deadline: got %s", expA)
		}
		if _, err := spec.Validate(connB, meta); err != nil {
			t.Fatal(err)
		}
		// Once overlapping cohort settles, a subsequent sequential handshake C
		// selecting 45m MUST receive its full 45m lifetime (no permanent cap).
		if _, err := ev.config.GetClientCertificate(&tls.CertificateRequestInfo{}); err != nil {
			t.Fatal(err)
		}
		connC := &refreshTLSConn{state: state}
		expC, err := spec.Validate(connC, meta)
		if err != nil {
			t.Fatal(err)
		}
		if !expC.Equal(now.Add(45 * time.Minute)) {
			t.Fatalf("post-cohort handshake C capped at %s, want %s", expC, now.Add(45*time.Minute))
		}
	})

	t.Run("session-resumption-disabled-and-rejected", func(t *testing.T) {
		serverTLS, clientTLS := fixtureTLS(t, []string{"peer.example.net"})
		cred := clientTLS.Certificates[0]
		clientTLS.Certificates = nil
		// Caller supplies a ClientSessionCache; Policy must disable resumption.
		clientTLS.ClientSessionCache = tls.NewLRUClientSessionCache(16)
		var selections atomic.Int32
		clientTLS.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			selections.Add(1)
			return &cred, nil
		}
		policy := Policy{TLSConfig: clientTLS, Authorize: authorizeFixture}
		cand := Candidate{Realm: "example.net", ApplicationID: 4, Transport: TLS, Host: "peer.example.net", Port: 5868, Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, ExpiresAt: now.Add(2 * time.Hour)}
		spec, ev, err := policy.prepareWithEvidence(cand, clock, nil)
		if err != nil {
			t.Fatal(err)
		}
		if ev.config.ClientSessionCache != nil || !ev.config.SessionTicketsDisabled {
			t.Fatal("Policy did not disable TLS client session resumption")
		}
		// Direct resumed state must be rejected in both VerifyConnection and Validate.
		leaf := serverTLS.Certificates[0].Leaf
		resumed := tls.ConnectionState{HandshakeComplete: true, DidResume: true, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		if err := ev.config.VerifyConnection(resumed); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("VerifyConnection accepted resumed session: %v", err)
		}
		meta := &smpeer.Metadata{OriginHost: "peer.example.net", OriginRealm: "example.net", Applications: []uint32{4}}
		if _, err := spec.Validate(&refreshTLSConn{state: resumed}, meta); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("Validate accepted resumed session: %v", err)
		}
		// Real back-to-back TLS 1.3 handshakes with a ticket-capable server MUST
		// both invoke GetClientCertificate (never resume).
		ln, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		go func() {
			for {
				sc, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					_ = conn.(*tls.Conn).Handshake()
					_, _ = conn.Read(make([]byte, 1))
				}(sc)
			}
		}()
		for range 2 {
			tc, err := tls.Dial("tcp", ln.Addr().String(), ev.config.Clone())
			if err != nil {
				t.Fatal(err)
			}
			if tc.ConnectionState().DidResume {
				_ = tc.Close()
				t.Fatal("real TLS handshake unexpectedly resumed session")
			}
			_ = tc.Close()
		}
		if got := selections.Load(); got != 2 {
			t.Fatalf("GetClientCertificate calls across 2 handshakes = %d, want 2", got)
		}
	})
}

func TestAddressValidationAndPartialDiscoveryBoundaries(t *testing.T) {
	t.Run("address-and-port-validation", func(t *testing.T) {
		base := Candidate{
			Realm:         "example.net",
			ApplicationID: 4,
			Transport:     TCP,
			Host:          "peer.example.net",
			Port:          3868,
			Names:         []string{"example.net", "peer.example.net"},
			ExpiresAt:     time.Now().Add(time.Minute),
		}
		pol := Policy{AllowPlaintext: true, Authorize: authorizeFixture}
		for _, badIP := range []string{"0.0.0.0", "::", "224.0.0.1", "ff02::1"} {
			c := base
			c.Addresses = []netip.Addr{netip.MustParseAddr(badIP)}
			if _, err := pol.prepare(c, time.Now); !errors.Is(err, ErrInvalid) {
				t.Fatalf("unusable address %s accepted: %v", badIP, err)
			}
		}
		// Mapped IPv4 normalizes cleanly; duplicate callback output deduplicates;
		// mixed-family subsets are preserved.
		c := base
		c.Addresses = []netip.Addr{
			netip.MustParseAddr("::ffff:192.0.2.1"),
			netip.MustParseAddr("2001:db8::1"),
			netip.MustParseAddr("192.0.2.2"),
		}
		polDup := pol
		polDup.OrderAddresses = func(in []netip.Addr) []netip.Addr {
			// Return mixed-family subset with duplicates.
			return []netip.Addr{in[1], in[0], in[1]}
		}
		spec, err := polDup.prepare(c, time.Now)
		if err != nil {
			t.Fatalf("valid mixed-family subset rejected: %v", err)
		}
		want := []string{"[2001:db8::1]:3868", "192.0.2.1:3868"}
		got := make([]string, len(spec.Peer.Endpoints))
		for i, ep := range spec.Peer.Endpoints {
			got[i] = ep.Address
		}
		if !slices.Equal(got, want) {
			t.Fatalf("endpoints = %v, want %v", got, want)
		}
	})

	t.Run("srv-zero-port-rejected-by-discover", func(t *testing.T) {
		baseTime := time.Now().Truncate(time.Second)
		r := &fakeResolver{
			answers: map[lookupKey]Answer{
				{"example.net.", TypeNAPTR}:               {ReceivedAt: baseTime, Records: []Record{nap("example.net.", "aaa:diameter.tls.tcp", "s", "_diameters._tcp.example.net.", 600)}},
				{"_diameters._tcp.example.net.", TypeSRV}: {ReceivedAt: baseTime, Records: []Record{srv("_diameters._tcp.example.net.", "peer.example.net.", 0, 10, 1, 600)}},
				{"peer.example.net.", TypeA}:              {ReceivedAt: baseTime, Records: []Record{address("peer.example.net.", "192.0.2.1", 600)}},
			},
			errors: make(map[lookupKey]error),
		}
		d, err := New(Config{Resolver: r, Now: func() time.Time { return baseTime }})
		if err != nil {
			t.Fatal(err)
		}
		if cands, err := d.Discover(context.Background(), Request{Realm: "example.net", ApplicationID: 4}); !errors.Is(err, ErrInvalid) || len(cands) != 0 {
			t.Fatalf("zero SRV port Discover = (%+v, %v), want (0, ErrInvalid)", cands, err)
		}
	})

	t.Run("allow-partial-stays-fail-closed-on-cycles-and-saturation", func(t *testing.T) {
		r := &fakeResolver{answers: basicAnswers(), errors: make(map[lookupKey]error)}
		baseTime := r.answers[lookupKey{"example.net.", TypeNAPTR}].ReceivedAt
		// Add a second extended NAPTR branch that enters a NAPTR cycle after peer1 succeeds.
		rootKey := lookupKey{"example.net.", TypeNAPTR}
		root := r.answers[rootKey]
		root.Records = append(root.Records, nap("example.net.", "aaa+ap4:diameter.tls.tcp", "", "loop.example.net.", 600))
		r.answers[rootKey] = root
		r.answers[lookupKey{"loop.example.net.", TypeNAPTR}] = Answer{
			ReceivedAt: baseTime,
			Records:    []Record{nap("loop.example.net.", "aaa+ap4:diameter.tls.tcp", "", "example.net.", 600)},
		}

		d, err := New(Config{Resolver: r, Now: func() time.Time { return baseTime }, AllowPartialOnLimit: true})
		if err != nil {
			t.Fatal(err)
		}
		if cands, err := d.Discover(context.Background(), Request{Realm: "example.net", ApplicationID: 4}); !errors.Is(err, ErrLimit) || len(cands) != 0 {
			t.Fatalf("AllowPartialOnLimit leaked partial candidates on NAPTR cycle: (%+v, %v)", cands, err)
		}

		// Also verify resolver in-flight saturation (ErrDNS wrapping ErrLimit) stays fail-closed.
		r2 := &fakeResolver{answers: basicAnswers(), errors: make(map[lookupKey]error)}
		srvKey := lookupKey{"_diameters._tcp.example.net.", TypeSRV}
		a := r2.answers[srvKey]
		a.Records = append(a.Records, srv("_diameters._tcp.example.net.", "sat.example.net.", 5868, 20, 1, 600))
		r2.answers[srvKey] = a
		r2.errors[lookupKey{"sat.example.net.", TypeA}] = errors.Join(ErrDNS, ErrLimit)

		d2, err := New(Config{Resolver: r2, Now: func() time.Time { return baseTime }, AllowPartialOnLimit: true})
		if err != nil {
			t.Fatal(err)
		}
		if cands, err := d2.Discover(context.Background(), Request{Realm: "example.net", ApplicationID: 4}); !errors.Is(err, ErrLimit) || len(cands) != 0 {
			t.Fatalf("AllowPartialOnLimit leaked partial candidates on resolver saturation: (%+v, %v)", cands, err)
		}
	})
}

func TestControllerSharedHostReplacementRacesStrongerSiblingWatch(t *testing.T) {
	// Apps 1 and 4 share one host with unauthenticated plaintext provenance.
	// Pause app 4's replacement between removing c.owned[host] and calling
	// AcquireDiscovered, then register a stronger RequireAuthenticated watch on
	// sibling app 1. App 1's incompatible unauthenticated binding MUST NOT be
	// republished in peer.Manager!
	orig := controllerPeer(t, "sharedrace.example.net", "example.net")
	base := &controllerResolver{targets: []controllerTarget{orig}, ttl: 60, proof: "_diameter._tcp.v1.example.net.", now: time.Now}
	var blockStrictApp1 atomic.Bool
	strictApp1Blocked := make(chan struct{}, 2)
	strictApp1Release := make(chan struct{})
	res := resolverFunc(func(ctx context.Context, name string, typ RRType) (Answer, error) {
		if blockStrictApp1.Load() && typ == TypeNAPTR {
			// Let app 1's strict watch block on DNS after registering ownership.
			select {
			case strictApp1Blocked <- struct{}{}:
			default:
			}
			select {
			case <-strictApp1Release:
			case <-ctx.Done():
				return Answer{}, ctx.Err()
			}
		}
		return base.Lookup(ctx, name, typ)
	})

	d, err := New(Config{Resolver: res, Now: time.Now, RandIntn: func(int) int { return 0 }})
	if err != nil {
		t.Fatal(err)
	}
	m := controllerManager(t, time.Now, nil, nil)
	c, err := NewController(d, m, Policy{AllowPlaintext: true, Authorize: authorizeFixture})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = c.Close(ctx)
	})

	// Establish shared unauthenticated plaintext bindings for apps 1 and 4.
	if err := c.Ensure(context.Background(), "example.net", 1); err != nil {
		t.Fatalf("Ensure app 1: %v", err)
	}
	if err := c.Ensure(context.Background(), "example.net", 4); err != nil {
		t.Fatalf("Ensure app 4: %v", err)
	}

	// Pause app 4's replacement right between delete(c.owned, host) and AcquireDiscovered.
	pausedBeforeAcquire := make(chan struct{})
	resumeAcquire := make(chan struct{})
	var pauseOnce sync.Once
	c.mu.Lock()
	c.testBeforeAcquire = func(string) {
		pauseOnce.Do(func() {
			close(pausedBeforeAcquire)
			<-resumeAcquire
		})
	}
	c.mu.Unlock()

	base.mu.Lock()
	base.proof = "_diameter._tcp.v2.example.net."
	base.mu.Unlock()

	app4Ctx, app4Cancel := context.WithCancel(context.Background())
	defer app4Cancel()
	app4Done := make(chan error, 1)
	go func() {
		app4Done <- c.Watch(app4Ctx, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP}})
	}()

	select {
	case <-pausedBeforeAcquire:
	case <-time.After(2 * time.Second):
		t.Fatal("app 4 replacement did not hit pre-acquire pause barrier")
	}

	// Register stronger RequireAuthenticated watch on sibling app 1 while host
	// is temporarily absent from c.owned (and tracked in c.inFlightHosts).
	blockStrictApp1.Store(true)
	app1Ctx, app1Cancel := context.WithCancel(context.Background())
	defer app1Cancel()
	app1Done := make(chan error, 1)
	go func() {
		app1Done <- c.Watch(app1Ctx, Request{
			Realm:                "example.net",
			ApplicationID:        1,
			Transports:           []Transport{TCP},
			RequireAuthenticated: true,
		})
	}()

	// Wait until app 1 has registered itself in watchOwners (it will block on
	// hostGates[host] waiting for app 4's in-flight replacement).
	controllerAwait(t, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return len(c.watchOwners[bindingKey{"example.net", 1}]) == 1
	})

	// Resume app 4's replacement; wrapAggregateValidate rejects the incompatible
	// sibling app 1 binding before peer.Manager can ever expose it!
	close(resumeAcquire)

	select {
	case <-strictApp1Blocked:
	case <-time.After(2 * time.Second):
		t.Fatal("app 1 strict watch did not proceed past incompatible withdrawal")
	}

	if m.HasRoute("example.net", 1) {
		t.Fatal("shared-host replacement republished incompatible unauthenticated route for sibling app 1")
	}

	app1Cancel()
	app4Cancel()
	close(strictApp1Release)
	if err := <-app1Done; !errors.Is(err, context.Canceled) {
		t.Fatalf("app1 watch exit = %v, want Canceled", err)
	}
	if err := <-app4Done; err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, ErrConflict) {
		t.Fatalf("app4 watch exit = %v", err)
	}

	// Subtest 2: Register stronger sibling watch DURING Policy.Authorize and
	// verify via OnPeerEvent that ZERO transient publication of incompatible
	// sibling app 1 occurs in peer.Manager!
	t.Run("during-authorize-zero-transient-publication", func(t *testing.T) {
		peer2 := controllerPeer(t, "authwin.example.net", "example.net")
		base2 := &controllerResolver{targets: []controllerTarget{peer2}, ttl: 60, proof: "_diameter._tcp.v1.example.net.", now: time.Now}
		var blockStrict atomic.Bool
		strictBlocked := make(chan struct{}, 2)
		strictRelease := make(chan struct{})
		res2 := resolverFunc(func(ctx context.Context, name string, typ RRType) (Answer, error) {
			if blockStrict.Load() && typ == TypeNAPTR {
				select {
				case strictBlocked <- struct{}{}:
				default:
				}
				select {
				case <-strictRelease:
				case <-ctx.Done():
					return Answer{}, ctx.Err()
				}
			}
			return base2.Lookup(ctx, name, typ)
		})
		d2, err := New(Config{Resolver: res2, Now: time.Now, RandIntn: func(int) int { return 0 }})
		if err != nil {
			t.Fatal(err)
		}

		var strictRegistered atomic.Bool
		var leakedApp1 atomic.Bool
		m2, err := peer.New(peer.Config{
			Settings: controllerSettings("local2.example.net", "local.example"),
			Timers:   peer.Timers{Closing: 50 * time.Millisecond},
			OnPeerEvent: func(ev peer.PeerEvent) {
				if strictRegistered.Load() && ev.Peer.Eligible && slices.Contains(ev.Peer.Applications, 1) {
					leakedApp1.Store(true)
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := m2.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = m2.Close(ctx, sm.DisconnectRebooting)
		})

		inAuthorize := make(chan struct{})
		resumeAuthorize := make(chan struct{})
		var authOnce sync.Once
		c2, err := NewController(d2, m2, Policy{
			AllowPlaintext: true,
			Authorize: func(cand Candidate, _ diam.Conn, _ *smpeer.Metadata) error {
				if slices.Contains(cand.Names, "_diameter._tcp.v2.example.net") {
					authOnce.Do(func() {
						close(inAuthorize)
						<-resumeAuthorize
					})
				}
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = c2.Close(ctx)
		})

		if err := c2.Ensure(context.Background(), "example.net", 1); err != nil {
			t.Fatal(err)
		}
		if err := c2.Ensure(context.Background(), "example.net", 4); err != nil {
			t.Fatal(err)
		}

		base2.mu.Lock()
		base2.proof = "_diameter._tcp.v2.example.net."
		base2.mu.Unlock()

		w4Ctx, w4Cancel := context.WithCancel(context.Background())
		defer w4Cancel()
		w4Done := make(chan error, 1)
		go func() {
			w4Done <- c2.Watch(w4Ctx, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP}})
		}()

		select {
		case <-inAuthorize:
		case <-time.After(2 * time.Second):
			t.Fatal("app 4 replacement did not enter Policy.Authorize")
		}

		// Register stronger sibling watch on app 1 DURING Policy.Authorize.
		blockStrict.Store(true)
		w1Ctx, w1Cancel := context.WithCancel(context.Background())
		defer w1Cancel()
		w1Done := make(chan error, 1)
		go func() {
			w1Done <- c2.Watch(w1Ctx, Request{
				Realm:                "example.net",
				ApplicationID:        1,
				Transports:           []Transport{TCP},
				RequireAuthenticated: true,
			})
		}()
		controllerAwait(t, func() bool {
			c2.mu.Lock()
			defer c2.mu.Unlock()
			return len(c2.watchOwners[bindingKey{"example.net", 1}]) == 1
		})
		// Resume Policy.Authorize: wrapAggregateValidate's post-Authorize check
		// MUST synchronously reject the replacement with ErrConflict BEFORE
		// peer.Manager can reach route publication (a.publishDiscoveryRoutes).
		strictRegistered.Store(true)
		close(resumeAuthorize)

		select {
		case w4Err := <-w4Done:
			if !errors.Is(w4Err, ErrConflict) {
				t.Fatalf("app 4 replacement during sibling tightening = %v, want ErrConflict (proving Validate aborted before route publication)", w4Err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("app 4 replacement did not synchronously fail with ErrConflict")
		}

		select {
		case <-strictBlocked:
		case <-time.After(2 * time.Second):
			t.Fatal("app 1 strict watch did not proceed past incompatible withdrawal")
		}

		if leakedApp1.Load() || m2.HasRoute("example.net", 1) {
			t.Fatalf("incompatible app 1 route published during Authorize: leaked=%v hasRoute=%v", leakedApp1.Load(), m2.HasRoute("example.net", 1))
		}
		w1Cancel()
		w4Cancel()
		close(strictRelease)
		if err := <-w1Done; !errors.Is(err, context.Canceled) {
			t.Fatalf("w1 exit = %v", err)
		}
	})
}

func TestControllerRollbackRestoresWithdrawnStaleHostOnCancel(t *testing.T) {
	// Test BOTH hostname orderings ("a" -> "z" and "z" -> "a") through the
	// public Watch cancellation path so rollback + deferred removeWatcher are
	// exercised end-to-end and Ensure's persistent ownership is never lost.
	for _, tc := range []struct {
		name     string
		origHost string
		newHost  string
	}{
		{name: "ensure-a-replaced-by-z", origHost: "a.example.net", newHost: "z.example.net"},
		{name: "ensure-z-replaced-by-a", origHost: "z.example.net", newHost: "a.example.net"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origPeer := controllerPeer(t, tc.origHost, "example.net")
			newPeer := controllerPeer(t, tc.newHost, "example.net")
			r := &controllerResolver{targets: []controllerTarget{origPeer}, ttl: 60, now: time.Now}
			m := controllerManager(t, time.Now, nil, nil)
			c := controllerFixture(t, m, r, nil)

			if err := c.Ensure(context.Background(), "example.net", 4); err != nil {
				t.Fatalf("initial Ensure %s: %v", tc.origHost, err)
			}
			if !m.HasRoute("example.net", 4) {
				t.Fatal("initial Ensure route not installed")
			}

			// Switch DNS to newHost, then cancel Watch right after withdrawing
			// origHost so Watch executes rollbackMutations AND deferred removeWatcher.
			r.mu.Lock()
			r.targets = []controllerTarget{newPeer}
			r.mu.Unlock()

			watchCtx, watchCancel := context.WithCancel(context.Background())
			c.mu.Lock()
			c.testOnStaleWithdraw = func(host string) {
				if host == origPeer.host {
					watchCancel()
				}
			}
			c.mu.Unlock()

			err := c.Watch(watchCtx, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP}})
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled Watch err = %v, want Canceled", err)
			}

			key := bindingKey{realm: "example.net", app: 4}
			c.mu.Lock()
			_, hasOrig := c.owned[origPeer.host]
			_, hasNew := c.owned[newPeer.host]
			stillPersistent := c.persistent[key]
			c.mu.Unlock()
			if !hasOrig || hasNew || !stillPersistent || !m.HasRoute("example.net", 4) {
				t.Fatalf("Watch cancellation rollback failed (%s): hasOrig=%v hasNew=%v persistent=%v hasRoute=%v (want true, false, true, true)",
					tc.name, hasOrig, hasNew, stillPersistent, m.HasRoute("example.net", 4))
			}
		})
	}
}

func TestDialMultiEndpointFreezesOrderAndIsolatesTLSEvidence(t *testing.T) {
	// Stateful OrderAddresses toggles endpoint order on every call. DialContext
	// must freeze endpoint order once (never dialing endpoint 1 twice) and use
	// independent TLS evidence for attempt 2.
	serverTLS, clientTLS := fixtureTLS(t, []string{"example.net", "_diameters._tcp.example.net", "peer.example.net"})
	cred := clientTLS.Certificates[0]
	clientTLS.Certificates = nil
	clientTLS.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &cred, nil
	}
	addr := fixturePeer(t, fixtureSettings("peer.example.net", "example.net"), serverTLS, nil)
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	var port uint16
	for _, ch := range portStr {
		port = port*10 + uint16(ch-'0')
	}

	// Use ::1 (unbound on IPv6 loopback, fails immediately on both macOS and Linux)
	// as the first endpoint and 127.0.0.1 (where our TLS peer listens) as the second.
	baseTime := time.Now().Truncate(time.Second)
	res := &fakeResolver{
		answers: map[lookupKey]Answer{
			{"example.net.", TypeNAPTR}:               {ReceivedAt: baseTime, Records: []Record{nap("example.net.", "aaa:diameter.tls.tcp", "s", "_diameters._tcp.example.net.", 600)}},
			{"_diameters._tcp.example.net.", TypeSRV}: {ReceivedAt: baseTime, Records: []Record{srv("_diameters._tcp.example.net.", "peer.example.net.", port, 10, 1, 600)}},
			{"peer.example.net.", TypeA}:              {ReceivedAt: baseTime, Records: []Record{address("peer.example.net.", "127.0.0.1", 600)}},
			{"peer.example.net.", TypeAAAA}:           {ReceivedAt: baseTime, Records: []Record{address("peer.example.net.", "::1", 600)}},
		},
		errors: make(map[lookupKey]error),
	}
	d, err := New(Config{Resolver: res, Now: func() time.Time { return baseTime }})
	if err != nil {
		t.Fatal(err)
	}
	var orderCalls atomic.Int32
	pol := Policy{
		TLSConfig: clientTLS,
		Authorize: authorizeFixture,
		OrderAddresses: func(in []netip.Addr) []netip.Addr {
			if orderCalls.Add(1) == 1 {
				// Put ::1 first, 127.0.0.1 second.
				slices.Reverse(in)
				return in
			}
			// If invoked a second time, keeping 127.0.0.1 first / ::1 second would
			// retry ::1 at index 1 instead of dialing 127.0.0.1!
			return in
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TLS}}, DialConfig{
		Settings: fixtureSettings("client.example.net", "example.net"),
		Policy:   pol,
	})
	if err != nil {
		t.Fatalf("multi-endpoint TLS DialContext failed: %v", err)
	}
	defer conn.Close()
	if got := orderCalls.Load(); got != 1 {
		t.Fatalf("OrderAddresses invoked %d times for one candidate, want 1 (frozen order)", got)
	}
}
