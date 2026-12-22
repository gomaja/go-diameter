package peer

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/internal/base"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

const policyHost = "known.example.net"

func TestPolicyRegistration(t *testing.T) {
	cfg := PeerConfig{Host: policyHost, AllowedRealms: []datatype.DiameterIdentity{"TEST.NET.", "EXAMPLE.net", "example.net"}, AllowedApplications: []uint32{5, 4, 5}}
	m, err := New(Config{Settings: testSettings("local.example.net"), Peers: []PeerConfig{cfg}})
	if err != nil {
		t.Fatal(err)
	}
	defer closeManager(t, m, nil)
	cfg.AllowedRealms[0] = "changed.net"
	cfg.AllowedApplications[0] = 6
	got := m.peers[policyHost].cfg
	if !slices.Equal(got.AllowedRealms, []datatype.DiameterIdentity{"example.net", "test.net."}) || !slices.Equal(got.AllowedApplications, []uint32{4, 5}) {
		t.Fatal(got)
	}
	dynamic, spec := discoveryPair(t, nil, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	lease, err := dynamic.AcquireDiscovered(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := lease.Release(ctx); err != nil {
			t.Error(err)
		}
	}()
	for _, bad := range []PeerConfig{
		{AllowedRealms: []datatype.DiameterIdentity{}},
		{AllowedRealms: []datatype.DiameterIdentity{"example.net", ""}},
		{AllowedRealms: []datatype.DiameterIdentity{"invalid..net"}},
		{AllowedRealms: []datatype.DiameterIdentity{"banK.net"}},
		{AllowedApplications: []uint32{}},
		{AllowedApplications: []uint32{4, 0}},
		{AllowedApplications: []uint32{4, relayApplication}},
	} {
		bad.Host = spec.Peer.Host
		bad.Endpoints = spec.Peer.Endpoints
		spec.Peer = bad
		if other, err := New(Config{Settings: testSettings("local.example.net"), Peers: []PeerConfig{bad}}); err == nil {
			closeManager(t, other, nil)
			t.Fatalf("New accepted %+v", bad)
		}
		if err := m.AddPeer(bad); err == nil {
			t.Fatalf("AddPeer accepted %+v", bad)
		}
		if _, err := m.AcquireDiscovered(t.Context(), spec); err == nil || errors.Is(err, ErrManagerNotRunning) {
			t.Fatalf("acquisition skipped policy validation: %+v", bad)
		}
		if err := lease.Refresh(ctx, spec); err == nil || errors.Is(err, ErrLeaseExpired) {
			t.Fatalf("refresh skipped policy validation: %+v", bad)
		}
	}
}

func TestPolicyBeforePublication(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rt, err := diam.NewRuntime(diam.ServerLimits{MaxUnauthenticated: 1}, diam.Timeouts{Capabilities: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(rt.Close)
		var calls, changed, eligible atomic.Int32
		entered, release := make(chan struct{}), make(chan struct{})
		predicate := func(info AdmissionInfo) AdmissionDecision {
			if calls.Add(1) == 1 {
				close(entered)
				<-release
			}
			if info.Host != policyHost || info.Realm != "example.net" || info.Generation == 0 || info.ConnectionID == 0 || info.Dynamic || info.RemoteRelay ||
				!slices.Equal(info.AdvertisedApplications, []uint32{4, 5, 99}) || !slices.Equal(info.NegotiatedApplications, []uint32{4, 5}) || !slices.Equal(info.EffectiveApplications, []uint32{4}) {
				t.Errorf("predicate input %+v", info)
			}
			info.AdvertisedApplications[0], info.NegotiatedApplications[0], info.EffectiveApplications[0] = 91, 92, 93
			return AdmissionDecision{Exclude: true, Reason: PolicyReasonUnauthorized}
		}
		h := renewalScriptNew(t, 2, false, true, func(cfg *Config) {
			cfg.Runtime = rt
			cfg.Peers = []PeerConfig{{Host: policyHost, AllowedRealms: []datatype.DiameterIdentity{"other.net", "EXAMPLE.NET"}, AllowedApplications: []uint32{4}, Admission: predicate}}
			cfg.Observer = diam.ObserverFunc(func(e diam.Event) {
				switch e.Kind {
				case diam.EventPeerPolicyChanged:
					changed.Add(1)
				case diam.EventPeerEligible:
					eligible.Add(1)
				}
			})
		})
		m := h.m
		a := m.peers[policyHost]
		if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{policyHost}}}); err != nil {
			t.Fatal(err)
		}
		cer := renewalScriptCER(t, policyHost, "example.net", 5, 111)
		for _, app := range []uint32{99, 4, 5} {
			cer.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(app)))
		}
		h.feed(t, cer)
		h.answer(t, diam.CapabilitiesExchange, diam.Success)
		<-entered
		func() {
			defer close(release)
			if rt.Stats().Unauthenticated != 0 || h.srv.Stats().AwaitingCapabilities != 0 {
				t.Fatal("capabilities permit retained")
			}
			if rs := a.routing.Load(); m.Peers()[0].Eligible || m.HasRoute("example.net", 4) || rs != nil && rs.eligible {
				t.Fatal("eligible during predicate")
			}
			s := m.getSession(h.initial)
			if s == nil || !s.coreMu.TryLock() {
				t.Fatal("predicate holds core lock")
			}
			s.coreMu.Unlock()
		}()
		synctest.Wait()
		p := m.Peers()[0]
		if !p.Authenticated || p.AuthenticatedAt.IsZero() || p.Eligible || !p.PolicyExcluded || p.PolicyReason != PolicyReasonUnauthorized || p.IneligibleReason != IneligiblePredicateRejected || p.EffectiveApplications != nil ||
			!slices.Equal(p.AdvertisedApplications, []uint32{4, 5, 99}) || !slices.Equal(p.NegotiatedApplications, []uint32{4, 5}) || !slices.Equal(p.Applications, p.NegotiatedApplications) {
			t.Fatalf("excluded peer %+v", p)
		}
		if changed.Load() != 1 || eligible.Load() != 0 || m.Stats().PolicyExcludedPeers != 1 || !a.routing.Load().policyExcluded {
			t.Fatal("unexpected exclusion transitions", changed.Load(), eligible.Load(), m.Stats())
		}
		for _, host := range []string{"", policyHost} {
			req := outboundRequest(host, "example.net")
			if _, err := m.Send(t.Context(), req); !errors.Is(err, ErrUnableToDeliver) {
				t.Fatalf("host %q: %v", host, err)
			}
			if _, _, err := m.selectAlternate(&pendingRequest{msg: req}, nil); !errors.Is(err, ErrUnableToDeliver) {
				t.Fatalf("alternate: %v", err)
			}
		}
		for range 3 {
			dwr, err := base.BuildDWR(m.dictionary(), testBase(policyHost))
			if err != nil {
				t.Fatal(err)
			}
			h.feed(t, dwr)
			h.answer(t, diam.DeviceWatchdog, diam.Success)
		}
		synctest.Wait()
		if calls.Load() != 1 || !m.Peers()[0].Authenticated || m.Peers()[0].Eligible {
			t.Fatal("watchdog disturbed policy")
		}
		for len(h.events) > 0 {
			if e := <-h.events; e.Peer.Eligible {
				t.Fatal("transient eligibility", e)
			}
		}
	})
}

func TestPolicyStaticAndPredicateDecisions(t *testing.T) {
	for _, tc := range []struct {
		name      string
		realm     datatype.DiameterIdentity
		allowed   []uint32
		predicate AdmissionPredicate
		want      IneligibleReason
	}{
		{"case", "EXAMPLE.NET", nil, nil, IneligibleNone},
		{"terminal-dot", "example.net.", nil, func(AdmissionInfo) AdmissionDecision {
			t.Error("predicate ran on realm mismatch")
			return AdmissionDecision{}
		}, IneligibleRealmMismatch},
		{"empty-intersection", "example.net", []uint32{5}, nil, IneligibleNoAllowedApplication},
		{"panic", "example.net", nil, func(AdmissionInfo) AdmissionDecision { panic("denied") }, IneligiblePredicateRejected},
		{"invalid", "example.net", nil, func(AdmissionInfo) AdmissionDecision { return AdmissionDecision{Exclude: true, Reason: 255} }, IneligiblePredicateRejected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var failures atomic.Int32
				h := renewalScriptNew(t, 2, false, true, func(cfg *Config) {
					cfg.Peers = []PeerConfig{{Host: policyHost, AllowedRealms: []datatype.DiameterIdentity{tc.realm}, AllowedApplications: tc.allowed, Admission: tc.predicate}}
					cfg.Observer = diam.ObserverFunc(func(e diam.Event) {
						if e.Kind == diam.EventPeerPolicyChanged && e.Outcome == diam.OutcomeFailure {
							failures.Add(1)
						}
					})
				})
				h.feed(t, renewalScriptCER(t, policyHost, "example.net", 4, 111))
				h.answer(t, diam.CapabilitiesExchange, diam.Success)
				synctest.Wait()
				p := h.m.Peers()[0]
				if !p.Authenticated || p.IneligibleReason != tc.want || p.Eligible != (tc.want == IneligibleNone) || p.PolicyExcluded == p.Eligible || p.PolicyExcluded && p.EffectiveApplications != nil {
					t.Fatalf("peer %+v", p)
				}
				if tc.want == IneligiblePredicateRejected && (p.PolicyReason != PolicyReasonPredicateRejected || failures.Load() != 1) {
					t.Fatalf("invalid decision: %+v, failures=%d", p, failures.Load())
				}
			})
		})
	}
}

func TestPolicyRelayIntersection(t *testing.T) {
	for _, tc := range []struct {
		name          string
		localRelay    bool
		remote        uint32
		allowed, want []uint32
		wildcard      bool
	}{
		{"remote", false, relayApplication, []uint32{5, 9}, []uint32{5}, false},
		{"local", true, 9, nil, []uint32{9}, false},
		{"both", true, relayApplication, nil, nil, true},
		{"both-limited", true, relayApplication, []uint32{9, 5, 9}, []uint32{5, 9}, false},
		{"empty", false, relayApplication, []uint32{9}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := renewalScriptNew(t, 2, false, true, func(cfg *Config) {
					if tc.localRelay {
						cfg.Settings.AuthApplicationID = []*diam.AVP{diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(relayApplication))}
					}
					cfg.Peers = []PeerConfig{{Host: policyHost, AllowedApplications: tc.allowed}}
				})
				h.feed(t, renewalScriptCER(t, policyHost, "example.net", tc.remote, 111))
				h.answer(t, diam.CapabilitiesExchange, diam.Success)
				synctest.Wait()
				a := h.m.peers[policyHost]
				p := h.m.Peers()[0]
				if !p.Authenticated || p.Eligible != (tc.wildcard || len(tc.want) > 0) || p.RemoteRelay != (tc.remote == relayApplication) || slices.Contains(p.AdvertisedApplications, relayApplication) || !slices.Equal(p.EffectiveApplications, tc.want) || a.routing.Load().effectiveRelay != tc.wildcard {
					t.Fatalf("%+v", p)
				}
				for _, app := range []uint32{4, 5, 9, 10} {
					if (h.m.usable(a, app) != nil) != (tc.wildcard || slices.Contains(tc.want, app)) {
						t.Fatalf("app %d: %+v", app, p)
					}
				}
				if len(tc.want) > 0 {
					p.EffectiveApplications[0] = 33
					p.NegotiatedApplications[0] = 33
					if p.Applications[0] == 33 || !slices.Equal(h.m.Peers()[0].EffectiveApplications, tc.want) {
						t.Fatal("shared snapshot storage")
					}
				}
			})
		})
	}
}

func TestPolicyDiscoveryRefresh(t *testing.T) {
	m, spec := discoveryPair(t, nil, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	spec.Peer.AllowedApplications = []uint32{5}
	lease, err := m.AcquireDiscovered(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := lease.Release(ctx); err != nil {
			t.Error(err)
		}
	}()
	if !m.HasExactRoute(spec.Realm, 4) || m.HasRoute(spec.Realm, 4) || !m.Peers()[0].PolicyExcluded {
		t.Fatal(m.Peers())
	}
	spec.Peer.AllowedApplications = []uint32{}
	if err := lease.Refresh(ctx, spec); err == nil {
		t.Fatal("invalid refresh accepted")
	}
	spec.Peer.AllowedApplications = []uint32{4}
	var calls atomic.Int32
	spec.Peer.Admission = func(info AdmissionInfo) AdmissionDecision {
		if !info.Dynamic || !slices.Equal(info.EffectiveApplications, []uint32{4}) {
			t.Errorf("refresh %+v", info)
		}
		calls.Add(1)
		return AdmissionDecision{}
	}
	if err := lease.Refresh(ctx, spec); err != nil {
		t.Fatal(err)
	}
	if !m.HasRoute(spec.Realm, 4) || calls.Load() != 1 {
		t.Fatal(m.Peers())
	}
	spec.Peer.Admission = func(AdmissionInfo) AdmissionDecision {
		return AdmissionDecision{Exclude: true, Reason: PolicyReasonUnauthorized}
	}
	if err := lease.Refresh(ctx, spec); err != nil {
		t.Fatal(err)
	}
	if m.HasRoute(spec.Realm, 4) || !m.Peers()[0].PolicyExcluded || !m.HasExactRoute(spec.Realm, 4) {
		t.Fatal(m.Peers())
	}
}

func TestPolicyRefreshFencesUnsentAndKeepsAnswers(t *testing.T) {
	m, actors, sessions := outboundTestManager(t)
	m.cfg.Clock = &fakeClock{}
	a, s := actors[0], sessions[0]
	spec := discoverySpec()
	spec.Peer = a.cfg
	a.discovery.Store(&discoveryState{spec: spec, expires: spec.ExpiresAt})
	a.publish(nil)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	sent := sendAsync(m, ctx, outboundRequest("", "example.net"))
	first := nextWrite(t, s)
	queued := sendAsync(m, ctx, outboundRequest("", "example.net"))
	w := staticResult(t, s.writes)
	spec.Peer.AllowedApplications = []uint32{5}
	if err := a.refreshDiscovery(ctx, spec); err != nil {
		t.Fatal(err)
	}
	if s.writeOne(w) || s.c.Closed() || s.leaseAllowsWrite(w) {
		t.Fatal("write gate failed to isolate policy rejection")
	}
	if got := staticResult(t, queued); !errors.Is(got.err, ErrFailover) {
		t.Fatalf("unsent result %v", got.err)
	}
	m.receiveAnswer(s, first.Answer(diam.Success))
	if got := staticResult(t, sent); got.err != nil || got.answer == nil {
		t.Fatalf("lost answer: %+v", got)
	}
	if m.Stats().PendingRequests != 0 {
		t.Fatal(m.Stats())
	}
}

func TestPolicyInboundAndDuplicateReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		h := renewalScriptNew(t, 2, false, true, func(cfg *Config) {
			cfg.Peers = []PeerConfig{{Host: policyHost, AllowedApplications: []uint32{4}}}
			cfg.DuplicateSuppression = &DuplicateSuppressionConfig{}
		})
		h.m.HandleIdx(diam.CommandIndex{AppID: 5, Code: 65244, Request: true}, duplicateCounter(t, &calls))
		cer := renewalScriptCER(t, policyHost, "example.net", 4, 111)
		cer.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(5)))
		h.feed(t, cer, duplicateRequest(1, 2, policyHost))
		h.answer(t, diam.CapabilitiesExchange, diam.Success)
		h.answer(t, 65244, diam.CommandUnsupported)
		synctest.Wait()
		s := h.m.getSession(h.initial)
		a, gen := s.binding()
		if !h.m.Peers()[0].Eligible || duplicateLive(s, a, gen, duplicateRequest(3, 2, policyHost)) || calls.Load() != 0 || h.m.Stats().Duplicates.Entries != 0 {
			t.Fatal("unauthorized application reached handler or replay")
		}
	})
}

func TestPolicyWatchdogAndGeneration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		h := renewalScriptNew(t, 2, true, true, func(cfg *Config) {
			cfg.Peers = []PeerConfig{{Host: policyHost, Admission: func(AdmissionInfo) AdmissionDecision { calls.Add(1); return AdmissionDecision{} }}}
		})
		h.open(t)
		first := h.m.Peers()[0]
		h.feed(t, renewalScriptCER(t, policyHost, "example.net", 4, 112))
		h.answer(t, diam.CapabilitiesExchange, diam.Success)
		synctest.Wait()
		p := h.m.Peers()[0]
		if p.Generation == first.Generation || calls.Load() != 2 {
			t.Fatalf("renewal calls=%d, peer=%+v", calls.Load(), p)
		}
		a := h.m.peers[policyHost]
		a.post(event{testHook: func() {
			a.publishHealth(WatchdogReopen, nil)
			if a.snapshot().IneligibleReason != IneligibleRecovering || h.m.Stats().RecoveringPeers != 1 {
				t.Error("missing recovery")
			}
			a.publishHealth(WatchdogSuspect, nil)
			if a.snapshot().IneligibleReason != IneligibleWatchdog {
				t.Error("missing watchdog reason")
			}
			a.publishHealth(WatchdogOkay, nil)
		}})
		synctest.Wait()
		if calls.Load() != 2 || !h.m.Peers()[0].Eligible || h.m.Stats().RecoveringPeers != 0 {
			t.Fatal("watchdog re-evaluated predicate")
		}
	})
}

func TestPolicyRelayDiscoveryScope(t *testing.T) {
	m, actors, _ := outboundTestManager(t)
	m.localApps[relayApplication] = struct{}{}
	a := actors[0]
	fixtureOffer(a, relayApplication)
	spec := discoverySpec()
	spec.ApplicationIDs = []uint32{4, 5}
	spec.Peer = a.cfg
	spec.Peer.AllowedApplications = []uint32{5, 6}
	a.discovery.Store(&discoveryState{spec: spec, expires: spec.ExpiresAt})
	a.publish(nil)
	if !slices.Equal(a.snapshot().EffectiveApplications, []uint32{5}) || a.routing.Load().effectiveRelay {
		t.Fatal(a.snapshot())
	}
	for _, app := range []uint32{4, 5, 6} {
		if m.HasExactRoute(spec.Realm, app) != (app != 6) || m.HasRoute(spec.Realm, app) != (app == 5) || (m.usable(a, app) != nil) != (app == 5) {
			t.Fatalf("unexpected relay scope for %d", app)
		}
	}
	a.revokeDiscovery()
	if len(m.dynamicRoutes) != 0 || len(m.dynamicRoutesByActor) != 0 {
		t.Fatal("stale discovery index")
	}
}

func TestPolicyReasonStrings(t *testing.T) {
	for reason := PolicyReasonNone; reason <= PolicyReasonUnauthorized; reason++ {
		if reason.String() == "" || reason.String() == "unknown" {
			t.Errorf("missing reason %d", reason)
		}
	}
	for reason := IneligibleNone; reason <= IneligibleStopping; reason++ {
		if reason.String() == "" || reason.String() == "unknown" {
			t.Errorf("missing reason %d", reason)
		}
	}
	if PolicyReason(255).String() != "unknown" || IneligibleReason(255).String() != "unknown" || diam.EventPeerPolicyChanged.String() != "peer_policy_changed" {
		t.Fatal("incorrect diagnostic names")
	}
}

func TestDiscoveryRefreshCannotReviveExpiredLeaseUnderPendingMu(t *testing.T) {
	m, actors, _ := outboundTestManager(t)
	a := actors[0]
	a.leaseStop = make(chan struct{})
	spec := discoverySpec()
	spec.Peer = a.cfg
	spec.ExpiresAt = time.Now().Add(40 * time.Millisecond)
	a.discovery.Store(&discoveryState{spec: spec, expires: spec.ExpiresAt})
	a.armDiscovery()
	defer func() {
		if a.leaseTimer != nil {
			a.leaseTimer.Stop()
		}
	}()
	a.publish(nil)

	validated := make(chan struct{})
	nextSpec := spec
	nextSpec.ExpiresAt = time.Now().Add(time.Minute)
	nextSpec.Validate = func(diam.Conn, *smpeer.Metadata) (time.Time, error) {
		close(validated)
		return time.Time{}, nil
	}

	// Hold pendingMu while refreshDiscovery passes validation before expiry
	// and waits to publish until after the original lease deadline elapses.
	m.pendingMu.Lock()
	refreshDone := make(chan error, 1)
	go func() {
		refreshDone <- a.refreshDiscovery(t.Context(), nextSpec)
	}()
	<-validated
	time.Sleep(100 * time.Millisecond)
	m.pendingMu.Unlock()

	err := <-refreshDone
	if !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("refresh revived expired lease: err=%v", err)
	}
	if a.leaseLive() {
		t.Fatal("expired lease reported live after failed refresh")
	}
}

func TestPolicyRefreshPreservesTransmittedFailoverAttempt(t *testing.T) {
	m, actors, sessions := outboundTestManager(t)
	m.cfg.Clock = &fakeClock{}
	a1, a2 := actors[0], actors[1]
	s1, s2 := sessions[0], sessions[1]
	spec2 := discoverySpec()
	spec2.Peer = a2.cfg
	spec2.ApplicationIDs = []uint32{4}
	spec2.Peer.AllowedApplications = []uint32{4}
	a2.discovery.Store(&discoveryState{spec: spec2, expires: spec2.ExpiresAt})
	a2.publish(nil)
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{a1.cfg.Host, a2.cfg.Host}}}); err != nil {
		t.Fatal(err)
	}

	hookEntered := make(chan struct{})
	hookRelease := make(chan struct{})
	s2.afterAdmission = func() {
		close(hookEntered)
		<-hookRelease
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := sendAsync(m, ctx, outboundRequest("", "example.net"))
	_ = nextWrite(t, s1)
	// Trigger failover from s1 to s2.
	s1.close()

	// Wait until retryWithCause has admitted the attempt on s2 (before releasing ownership).
	<-hookEntered
	// Physically transmit the retry on s2 so it is no longer unsent.
	retryMsg := nextWrite(t, s2)
	// Exclude app 4 on a2 via discovery refresh while retryWithCause still owns p.
	spec2.Peer.AllowedApplications = []uint32{5}
	if err := a2.refreshDiscovery(ctx, spec2); err != nil {
		close(hookRelease)
		t.Fatal(err)
	}
	// Let retryWithCause resume and inspect s2.
	close(hookRelease)

	// Wait briefly for retryWithCause to exit, then deliver the valid answer on s2.
	deadline := time.Now().Add(2 * time.Second)
	for {
		m.pendingMu.Lock()
		p := m.pending[s2][retryMsg.Header.HopByHopID]
		stillFailovering := p != nil && p.failovering
		m.pendingMu.Unlock()
		if !stillFailovering {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("retryWithCause did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
	m.receiveAnswer(s2, retryMsg.Answer(diam.Success))
	got := staticResult(t, done)
	if got.err != nil || got.answer == nil {
		t.Fatalf("transmitted failover attempt discarded on policy refresh: %+v", got)
	}
}

func TestTransportCloseDuringAdmissionClearsPolicyState(t *testing.T) {
	m, actors, sessions := outboundTestManager(t)
	a, s := actors[0], sessions[0]
	a.cfg.Admission = func(AdmissionInfo) AdmissionDecision {
		// Simulate transport closure occurring concurrently while predicate runs.
		s.c.Close()
		return AdmissionDecision{Exclude: true, Reason: PolicyReasonPredicateRejected}
	}
	a.publish(nil)
	p := m.Peers()[0]
	if p.Authenticated || p.Eligible || p.PolicyExcluded || p.PolicyReason != PolicyReasonNone || len(p.EffectiveApplications) != 0 {
		t.Fatalf("stale policy state after transport close during predicate: %+v", p)
	}
	if st := m.Stats(); st.PolicyExcludedPeers != 0 {
		t.Fatalf("PolicyExcludedPeers = %d for disconnected peer, want 0", st.PolicyExcludedPeers)
	}
}

func TestPolicyChangedEventsAccurate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var policyEvents atomic.Int32
		h := renewalScriptNew(t, 2, false, true, func(cfg *Config) {
			cfg.Observer = diam.ObserverFunc(func(e diam.Event) {
				if e.Kind == diam.EventPeerPolicyChanged {
					policyEvents.Add(1)
				}
			})
		})
		h.m.localApps[5] = struct{}{}
		cer := renewalScriptCER(t, policyHost, "example.net", 4, 111)
		cer.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(5)))
		h.feed(t, cer)
		h.answer(t, diam.CapabilitiesExchange, diam.Success)
		synctest.Wait()
		if policyEvents.Load() != 0 {
			t.Fatalf("unexpected initial policy events: %d", policyEvents.Load())
		}

		// Watchdog health transitions without policy changes must not emit EventPeerPolicyChanged.
		a := h.m.peers[policyHost]
		a.post(event{testHook: func() {
			a.publishHealth(WatchdogSuspect, errors.New("probe timeout"))
			a.publishHealth(WatchdogOkay, nil)
		}})
		synctest.Wait()
		if policyEvents.Load() != 0 {
			t.Fatalf("watchdog transitions emitted spurious policy events: %d", policyEvents.Load())
		}

		// Narrowing EffectiveApplications [4,5] -> [4] while remaining Eligible MUST emit EventPeerPolicyChanged.
		a.post(event{testHook: func() {
			a.cfg.AllowedApplications = []uint32{4}
			a.publish(nil)
		}})
		synctest.Wait()
		if policyEvents.Load() != 1 {
			t.Fatalf("effective application narrowing emitted %d policy events, want 1", policyEvents.Load())
		}
	})
}
