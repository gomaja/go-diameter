package peer

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
)

func TestManagerStatsDuplicateActivity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		m := duplicateManager(t, &DuplicateSuppressionConfig{MaxWaiters: 1}, func(c diam.Conn, req *diam.Message) {
			<-release
			if _, err := duplicateAnswer(req).WriteToContext(req.Context(), c); err != nil {
				t.Error(err)
			}
		})
		c := duplicatePipe(t, m, duplicateClient)
		for hop := uint32(1); hop <= 3; hop++ {
			write(t, c, duplicateRequest(hop, 123, duplicateClient))
			synctest.Wait()
		}
		checkDuplicateAnswer(t, read(t, c), 3, 123, diam.UnableToComply)
		synctest.Wait()
		stats := m.Stats()
		if got := m.MetricsSnapshot().Stats; got != stats {
			t.Fatalf("metrics %+v, want %+v", got, stats)
		}
		d := stats.Duplicates
		if stats.TotalPeers != 1 || stats.OpenPeers != 1 || stats.EligiblePeers != 1 || stats.ActiveSessions != 1 || d.Entries != 1 || d.InFlight != 1 || d.Waiters != 1 || d.WaiterRejections != 1 || d.Hits != 2 || d.Misses != 1 {
			t.Fatal(stats)
		}
		p := m.Peers()[0]
		if p.ConnectionID == 0 || p.Transport != diam.TCP || p.LastAuthenticatedAt.IsZero() || p.ActiveHandlers == 0 {
			t.Fatal(p)
		}
		close(release)
		for range 2 {
			if code(t, read(t, c)) != diam.Success {
				t.Fatal("failed answer")
			}
		}
		synctest.Wait()
		d = m.Stats().Duplicates
		if d.Waiters != 0 || d.InFlight != 0 || d.Replays != 1 || d.RetainedBytes == 0 {
			t.Fatal(d)
		}
		m.duplicates.mu.Lock()
		m.duplicates.expire(m.now().Add(5 * time.Minute))
		m.duplicates.mu.Unlock()
		if d = m.Stats().Duplicates; d.Entries != 0 || d.Evictions != 1 || d.RetainedBytes != 0 {
			t.Fatal(d)
		}
	})
}

func TestManagerObserverCapabilitiesAndEligibility(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		settings := testSettings("server.example.test")
		settings.AuthApplicationID = []*diam.AVP{diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(5))}
		var events []diam.Event
		m, err := New(Config{Settings: settings, Observer: diam.ObserverFunc(func(e diam.Event) {
			events = append(events, e)
			if e.Kind == diam.EventCapabilitiesStarted {
				panic("private callback failure")
			}
		})})
		if err != nil {
			t.Fatal(err)
		}
		srv := &diam.Server{Dict: m.dictionary()}
		t.Cleanup(func() { closeManager(t, m, srv) })
		if err = m.BindServer(srv); err != nil {
			t.Fatal(err)
		}
		if err = m.AddPeer(PeerConfig{Host: duplicateClient}); err != nil {
			t.Fatal(err)
		}
		duplicatePipe(t, m, duplicateClient)
		synctest.Wait()
		p := m.Peers()[0]
		if !p.Eligible || m.Stats().ObserverFailures != 1 {
			t.Fatal(p, m.Stats())
		}
		for _, kind := range []diam.EventKind{diam.EventCapabilitiesStarted, diam.EventCapabilitiesCompleted, diam.EventPeerStateChanged, diam.EventPeerEligible} {
			found := false
			for _, e := range events {
				if e.Kind == kind && e.ConnectionID == p.ConnectionID {
					found = true
				}
			}
			if !found {
				t.Errorf("missing %s in %v", kind, events)
			}
		}
	})
}

func TestManagerRuntimeObserverEnablesSafeLogging(t *testing.T) {
	rt, err := diam.NewRuntime(diam.ServerLimits{}, diam.Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	rt.Observer = diam.ObserverFunc(func(diam.Event) {})
	m, err := New(Config{
		Settings: testSettings("server.example.test"),
		Runtime:  rt,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeManager(t, m, nil) })
	if m.cfg.LogMode != diam.SafeStructuredLog {
		t.Fatalf("LogMode = %v, want SafeStructuredLog", m.cfg.LogMode)
	}
}

type sharedEventSink chan diam.Event

func (o sharedEventSink) Observe(e diam.Event) { o <- e }

type peerObserverWrapper struct{ sharedEventSink }

func (o peerObserverWrapper) ObserverIdentity() any { return o.sharedEventSink }

func TestBoundServerSharedObserver(t *testing.T) {
	for _, wrap := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			rt := accountingRuntime(t, diam.ServerLimits{})
			events := make(sharedEventSink, 16)
			rt.Observer = events
			cfg := Config{Runtime: rt, Observer: events, Settings: testSettings("server.example.test")}
			if wrap {
				cfg.Observer = peerObserverWrapper{events}
				rt.Observer = peerObserverWrapper{events}
			}
			m, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			srv := &diam.Server{Dict: m.dictionary()}
			defer closeManager(t, m, srv)
			if err = m.BindServer(srv); err != nil {
				t.Fatal(err)
			}
			_, err = srv.DialWithContext(t.Context(), func(context.Context) (net.Conn, error) { return nil, net.ErrClosed })
			if !errors.Is(err, net.ErrClosed) {
				t.Fatal(err)
			}
			synctest.Wait()
			if len(events) != 2 || (<-events).Kind != diam.EventDialStarted || (<-events).Kind != diam.EventDialFailed {
				t.Fatalf("wrapped=%t: expected exactly one dial start and one failure", wrap)
			}
		})
	}
}

func TestSessionCapabilitiesDuration(t *testing.T) {
	for _, terminal := range []diam.EventKind{diam.EventCapabilitiesCompleted, diam.EventCapabilitiesFailed} {
		t.Run(terminal.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				events := make(sharedEventSink, 4)
				m, err := New(Config{Settings: testSettings("local.example.net"), Observer: events})
				if err != nil {
					t.Fatal(err)
				}
				defer closeManager(t, m, nil)
				c := newFakeConn()
				defer c.Close()
				s := &session{m: m, c: c, inbound: true}
				if err = s.initProtocol(); err != nil {
					t.Fatal(err)
				}
				const elapsed = 321 * time.Millisecond
				time.Sleep(elapsed)
				n := protocol.Notification{Kind: protocol.HandshakeNotice, Outcome: protocol.Completed}
				if terminal == diam.EventCapabilitiesFailed {
					n.Outcome = protocol.TimedOut
				}
				s.observation(n)
				synctest.Wait()
				if len(events) != 2 || (<-events).Kind != diam.EventCapabilitiesStarted {
					t.Fatal("missing exchange start or terminal event")
				}
				if e := <-events; e.Kind != terminal || e.Duration != elapsed {
					t.Fatalf("got %+v, want %s after %v", e, terminal, elapsed)
				}
			})
		})
	}
}

type addressProbe struct {
	net.Conn
	calls atomic.Int64
}

func (c *addressProbe) LocalAddr() net.Addr  { c.calls.Add(1); return c.Conn.LocalAddr() }
func (c *addressProbe) RemoteAddr() net.Addr { c.calls.Add(1); return c.Conn.RemoteAddr() }

func TestMetricsSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := new(diam.Server)
		local, remote := net.Pipe()
		probe := &addressProbe{Conn: local}
		defer func() { _ = remote.Close(); _ = srv.Close() }()
		c, err := srv.NewConn(probe)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		synctest.Wait()
		m := &Manager{peers: make(map[string]*actor)}
		s := &session{m: m, c: c, gen: 1}
		m.sessions = map[diam.Conn]*session{c: s}
		for i, p := range []PeerSnapshot{
			{State: IOpen, Authenticated: true, Eligible: true, Transport: diam.TCP},
			{State: ROpen, Authenticated: true, PolicyExcluded: true, Transport: diam.TLSOverTCP, SecuritySummary: diam.SecuritySummary{Kind: diam.SecurityTLS}},
			{State: IOpen, Authenticated: true, Watchdog: WatchdogReopen, Transport: diam.TCP},
			{State: Closing, Transport: diam.TCP},
			{State: Closed},
			{State: WaitConnAck, Dynamic: true, Transport: diam.SCTP},
		} {
			a := &actor{m: m}
			host := fmt.Sprintf("%d.example.net", i)
			p.Host = datatype.DiameterIdentity(host)
			p.Generation = 1
			a.snapshotValue.Store(p)
			if p.Authenticated {
				a.routing.Store(&actorRoutingState{session: s, gen: 1})
				a.activeSession.Store(s)
			}
			m.peers[host] = a
		}
		probe.calls.Store(0)
		snap := m.MetricsSnapshot()
		if n := probe.calls.Load(); n != 0 {
			t.Fatalf("metrics queried addresses %d times", n)
		}
		stats := snap.Stats
		if stats != m.Stats() || stats.TotalPeers != 6 || stats.ActivePeers != 5 || stats.OpenPeers != 3 || stats.ClosingPeers != 1 || stats.ClosedPeers != 1 || stats.ConnectingPeers != 1 || stats.EligiblePeers != 1 || stats.PolicyExcludedPeers != 1 || stats.RecoveringPeers != 1 || stats.ActiveSessions != 1 {
			t.Fatalf("unexpected stats %+v", stats)
		}
		want := make(map[PeerMetricBucket]int)
		for _, p := range m.Peers() {
			want[PeerMetricBucket{p.State, p.Transport, p.SecuritySummary.Kind, p.Dynamic}]++
		}
		if probe.calls.Load() == 0 {
			t.Fatal("diagnostics did not exercise address probe")
		}
		if !maps.Equal(snap.PeerCounts, want) || len(want) != 5 {
			t.Fatalf("buckets %v, want %v", snap.PeerCounts, want)
		}

		// Retiring the session before actor acknowledgement must immediately
		// drop it from ActiveSessions and clear its dead transport/security attributes.
		s.retired.Store(true)
		after := m.MetricsSnapshot()
		if after.Stats.ActiveSessions != 0 || after.Stats.EligiblePeers != 0 || after.Stats.PolicyExcludedPeers != 0 || after.Stats.RecoveringPeers != 0 {
			t.Fatalf("retired session leaked into metrics: %+v", after.Stats)
		}
		if got := after.PeerCounts[PeerMetricBucket{State: IOpen, Transport: diam.TCP}]; got != 0 {
			t.Fatalf("retired peers retained dead TCP bucket: %+v", after.PeerCounts)
		}
		if got := after.PeerCounts[PeerMetricBucket{State: ROpen, Transport: diam.TLSOverTCP, SecurityKind: diam.SecurityTLS}]; got != 0 {
			t.Fatalf("retired peers retained dead TLS bucket: %+v", after.PeerCounts)
		}
		if got := after.PeerCounts[PeerMetricBucket{State: IOpen, Transport: diam.TransportInvalid, SecurityKind: diam.SecurityNone}]; got != 2 {
			t.Fatalf("retired IOpen peers missing cleared transport bucket: %+v", after.PeerCounts)
		}
		if got := after.PeerCounts[PeerMetricBucket{State: ROpen, Transport: diam.TransportInvalid, SecurityKind: diam.SecurityNone}]; got != 1 {
			t.Fatalf("retired ROpen peer missing cleared transport bucket: %+v", after.PeerCounts)
		}
	})
}

type countingIdentityObserver struct {
	calls atomic.Int32
	key   string
}

func (*countingIdentityObserver) Observe(diam.Event) {}
func (o *countingIdentityObserver) ObserverIdentity() any {
	o.calls.Add(1)
	return o.key
}

func TestBindServerUsesCachedObserverIdentity(t *testing.T) {
	obs := &countingIdentityObserver{key: "cached"}
	m, err := New(Config{Settings: testSettings("local.example.net"), Observer: obs})
	if err != nil {
		t.Fatal(err)
	}
	defer closeManager(t, m, nil)
	before := obs.calls.Load()
	if before != 1 {
		t.Fatalf("New called ObserverIdentity %d times, want 1", before)
	}
	srv := &diam.Server{Dict: m.dictionary()}
	if err := m.BindServer(srv); err != nil {
		t.Fatal(err)
	}
	if after := obs.calls.Load(); after != before {
		t.Fatalf("BindServer invoked ObserverIdentity under lock: calls %d -> %d", before, after)
	}
}

func BenchmarkManagerMetricsSnapshot(b *testing.B) {
	m := &Manager{peers: make(map[string]*actor)}
	for i := range 256 {
		host := fmt.Sprintf("peer-%d.example.net", i)
		a := &actor{m: m}
		a.snapshotValue.Store(PeerSnapshot{Host: datatype.DiameterIdentity(host), State: IOpen, Transport: diam.TCP,
			Applications: []uint32{4, 5}, AdvertisedApplications: []uint32{4, 5}, NegotiatedApplications: []uint32{4}, EffectiveApplications: []uint32{4}})
		m.peers[host] = a
	}
	b.Run("MetricsSnapshot", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			m.MetricsSnapshot()
		}
	})
	b.Run("Peers", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			m.Peers()
		}
	})
}
