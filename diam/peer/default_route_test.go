package peer

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/sm"
)

func TestDefaultRouteValidation(t *testing.T) {
	m, _, _ := outboundTestManager(t)
	def := Route{Realm: DefaultRealm, ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"A.example.net"}}
	exact := Route{Realm: "example.net", ApplicationID: 4, PeerHosts: def.PeerHosts}
	zero := def
	zero.ApplicationID = 0 // accepted by SetRoutes, never a wildcard
	if err := m.SetRoutes([]Route{def, exact, zero}); err != nil {
		t.Fatal(err)
	}
	before := m.routes.Load()
	if got := before.entries[routeKey{app: 4}]; len(got) != 1 || got[0] != "a.example.net" || len(before.entries) != 3 {
		t.Fatalf("unexpected route snapshot: %v", before.entries)
	}
	for _, bad := range []Route{
		def,
		{Realm: "", ApplicationID: 1, PeerHosts: def.PeerHosts},
		{Realm: "*.example.net", ApplicationID: 1, PeerHosts: def.PeerHosts},
		{Realm: "* ", ApplicationID: 1, PeerHosts: def.PeerHosts},
		{Realm: "a*b", ApplicationID: 1, PeerHosts: def.PeerHosts},
		{Realm: "a b", ApplicationID: 1, PeerHosts: def.PeerHosts},
		{Realm: DefaultRealm, ApplicationID: 1},
		{Realm: DefaultRealm, ApplicationID: 1, PeerHosts: []datatype.DiameterIdentity{""}},
		{Realm: DefaultRealm, ApplicationID: 1, PeerHosts: []datatype.DiameterIdentity{"missing.net"}},
		{Realm: DefaultRealm, ApplicationID: 1, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "A.example.net"}},
	} {
		if err := m.SetRoutes([]Route{def, bad}); err == nil || m.routes.Load() != before {
			t.Fatalf("invalid replacement %+v: %v, snapshot preserved = %v", bad, err, m.routes.Load() == before)
		}
	}
	if err := m.SetRoutes(nil); err != nil || len(m.routes.Load().entries) != 0 {
		t.Fatalf("clear: %v, routes = %v", err, m.routes.Load().entries)
	}
}

// Check eligibility against actual hostless sends, including the selected session.
func checkHostlessRoute(t *testing.T, m *Manager, realm datatype.DiameterIdentity, app uint32, want *session, wantErr error) {
	t.Helper()
	if got := m.HasRoute(realm, app); got != (want != nil) {
		t.Fatalf("HasRoute(%q, %d) = %v", realm, app, got)
	}
	req := outboundRequest("", string(realm))
	req.Header.ApplicationID = app
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	result := sendAsync(m, ctx, req)
	if want != nil {
		sent := nextWrite(t, want)
		m.receiveAnswer(want, sent.Answer(diam.Success))
	}
	if got := <-result; !errors.Is(got.err, wantErr) || (got.answer != nil) != (want != nil) {
		t.Fatalf("Send(%q, %d) = %v, want %v", realm, app, got.err, wantErr)
	}
}

func TestDefaultRouteSelection(t *testing.T) {
	m, actors, sessions := outboundTestManager(t)
	def := Route{Realm: DefaultRealm, ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{actors[1].cfg.Host}}
	exact := Route{Realm: "Example.NET", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{actors[0].cfg.Host}}
	if err := m.SetRoutes([]Route{def, exact}); err != nil {
		t.Fatal(err)
	}
	checkHostlessRoute(t, m, "other.net", 4, sessions[1], nil)
	checkHostlessRoute(t, m, "other.net", 1, nil, ErrNoRoute)
	checkHostlessRoute(t, m, "other.net", 0, nil, ErrInvalidRequest)
	checkHostlessRoute(t, m, "", 4, nil, ErrNoRoute)
	for _, realm := range []datatype.DiameterIdentity{DefaultRealm, "a*b", "a b"} {
		checkHostlessRoute(t, m, realm, 4, nil, ErrInvalidRequest)
	}
	checkHostlessRoute(t, m, "EXAMPLE.net", 4, sessions[0], nil)
	excluded := map[string]bool{identity(actors[0].cfg.Host): true}
	for _, req := range []*diam.Message{outboundRequest("", "example.net"), outboundRequest("a.example.net", "other.net")} {
		if _, _, err := m.selectPeer(req, excluded); !errors.Is(err, ErrUnableToDeliver) {
			t.Fatalf("excluded peer: %v", err)
		}
	}
	fixtureSetHealth(actors[0], WatchdogSuspect)
	actors[0].publish(nil)
	checkHostlessRoute(t, m, "example.net", 4, nil, ErrUnableToDeliver)
	if _, err := m.Send(t.Context(), outboundRequest("a.example.net", "other.net")); !errors.Is(err, ErrUnableToDeliver) {
		t.Fatalf("unavailable final destination: %v", err)
	}
	m.draining.Store(true)
	defer m.draining.Store(false)
	checkHostlessRoute(t, m, "other.net", 4, nil, ErrDraining)
}

func TestDefaultRouteDiscovery(t *testing.T) {
	m, actors, sessions := outboundTestManager(t)
	now := time.Now()
	m.cfg.Now = func() time.Time { return now }
	a := actors[0]
	spec := discoverySpec()
	spec.Realm, spec.Peer = "ExAmPle.NET", a.cfg
	a.discovery.Store(&discoveryState{spec: spec, expires: spec.ExpiresAt})
	a.publish(nil)
	def := Route{Realm: DefaultRealm, ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{actors[1].cfg.Host}}
	if err := m.SetRoutes([]Route{def}); err != nil {
		t.Fatal(err)
	}
	checkHostlessRoute(t, m, "example.Net", 4, sessions[0], nil)
	// An unavailable exact static peer still permits an exact dynamic peer.
	exact := Route{Realm: "example.net", ApplicationID: 4, PeerHosts: def.PeerHosts}
	if err := m.SetRoutes([]Route{def, exact}); err != nil {
		t.Fatal(err)
	}
	fixtureSetHealth(actors[1], WatchdogSuspect)
	actors[1].publish(nil)
	checkHostlessRoute(t, m, "example.net", 4, sessions[0], nil)
	fixtureSetHealth(actors[1], WatchdogOkay)
	actors[1].publish(nil)
	if err := m.SetRoutes([]Route{def}); err != nil {
		t.Fatal(err)
	}
	now = spec.ExpiresAt
	checkHostlessRoute(t, m, "example.net", 4, nil, ErrUnableToDeliver)
	a.revokeDiscovery()
	checkHostlessRoute(t, m, "example.net", 4, sessions[1], nil)
}

func TestDefaultRouteRespectsDiscoveryRealm(t *testing.T) {
	m, actors, _ := outboundTestManager(t)
	a := actors[0]
	spec := discoverySpec()
	spec.Peer = a.cfg
	a.discovery.Store(&discoveryState{spec: spec, expires: spec.ExpiresAt})
	a.publish(nil)
	if err := m.SetRoutes([]Route{{Realm: DefaultRealm, ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{a.cfg.Host}}}); err != nil {
		t.Fatal(err)
	}
	checkHostlessRoute(t, m, "foreign.net", 4, nil, ErrUnableToDeliver)
}

func TestDefaultRouteConcurrentReplacement(t *testing.T) {
	m, actors, _ := outboundTestManager(t)
	// Both snapshots select A. Mixing the first snapshot's exact miss
	// with the second snapshot's default would incorrectly select B.
	def := Route{Realm: DefaultRealm, ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{actors[0].cfg.Host}}
	exact := def
	exact.Realm = "example.net"
	tables := [][]Route{
		{def},
		{exact, {Realm: DefaultRealm, ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{actors[1].cfg.Host}}},
	}
	if err := m.SetRoutes(tables[0]); err != nil {
		t.Fatal(err)
	}
	req := outboundRequest("", "example.net")
	done := make(chan error, 1)
	go func() {
		for i := range 2000 {
			if err := m.SetRoutes(tables[i%2]); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for range 2000 {
		if got, _, err := m.selectPeer(req, nil); err != nil || got != actors[0] {
			t.Errorf("selected %p (%v), want %p", got, err, actors[0])
			break
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestExactRouteShadowLifetime(t *testing.T) {
	m, actors, sessions := outboundTestManager(t)
	def := Route{Realm: DefaultRealm, ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{actors[1].cfg.Host}}
	exact := Route{Realm: "example.net", ApplicationID: 4}
	for _, hosts := range [][]datatype.DiameterIdentity{nil, {}, {actors[0].cfg.Host}} {
		exact.PeerHosts = hosts
		if len(hosts) > 0 {
			actors[0].cfg.AllowedApplications = []uint32{5}
			actors[0].publish(nil)
			if !actors[0].snapshot().PolicyExcluded {
				t.Fatal("expected excluded peer")
			}
		}
		if err := m.SetRoutes([]Route{def, exact}); err != nil {
			t.Fatal(err)
		}
		if !m.HasExactRoute("EXAMPLE.NET", 4) || m.HasExactRoute("example.net.", 4) || m.HasExactRoute("example.net", 5) || m.HasExactRoute(DefaultRealm, 4) {
			t.Fatal("incorrect exact route presence")
		}
		checkHostlessRoute(t, m, "example.net", 4, nil, ErrUnableToDeliver)
		if len(sessions[1].writes) != 0 {
			t.Fatal("used default despite exact match")
		}
	}
	if err := m.SetRoutes([]Route{def}); err != nil {
		t.Fatal(err)
	}
	if m.HasExactRoute("example.net", 4) {
		t.Fatal("withdrawn reservation survived")
	}
	checkHostlessRoute(t, m, "example.net", 4, sessions[1], nil)
}

func TestExactRouteLastPeerRemoval(t *testing.T) {
	m, c, _ := staticPair(t, &fakeClock{})
	def := Route{Realm: DefaultRealm, ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"other.example.net"}}
	exact := Route{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{staticHost}}
	if err := m.SetRoutes([]Route{def, exact}); err != nil {
		t.Fatal(err)
	}
	done := removeAsync(m, t.Context())
	staticDPA(t, c, staticDPR(t, c, sm.DisconnectDoNotWantToTalkToYou))
	if err := staticResult(t, done); err != nil {
		t.Fatal(err)
	}
	if !m.HasExactRoute(exact.Realm, 4) || !m.HasRoute("other.net", 4) {
		t.Fatal("lost reservation or default")
	}
	checkHostlessRoute(t, m, exact.Realm, 4, nil, ErrUnableToDeliver)
}

func TestExactRouteFailoverAfterWithdrawal(t *testing.T) {
	for _, dynamic := range []bool{false, true} {
		t.Run(map[bool]string{false: "static", true: "discovered"}[dynamic], func(t *testing.T) {
			m, actors, sessions := outboundTestManager(t)
			a := actors[0]
			def := Route{Realm: DefaultRealm, ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{actors[1].cfg.Host}}
			routes := []Route{def}
			if dynamic {
				spec := discoverySpec()
				spec.Peer = a.cfg
				a.discovery.Store(&discoveryState{spec: spec, expires: spec.ExpiresAt})
				a.publish(nil)
				if len(m.dynamicRoutesByActor[a]) != 1 {
					t.Fatal("missing route owner")
				}
			} else {
				routes = append(routes, Route{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{a.cfg.Host}})
			}
			if err := m.SetRoutes(routes); err != nil {
				t.Fatal(err)
			}
			if !m.HasExactRoute("EXAMPLE.net", 4) {
				t.Fatal("missing exact match")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			result := sendAsync(m, ctx, outboundRequest("", "example.net"))
			_ = nextWrite(t, sessions[0])
			if dynamic {
				a.revokeDiscovery()
				if _, ok := m.dynamicRoutesByActor[a]; ok {
					t.Fatal("retained revoked actor")
				}
			} else if err := m.SetRoutes([]Route{def}); err != nil {
				t.Fatal(err)
			}
			if m.HasExactRoute("example.net", 4) || !m.HasRoute("example.net", 4) {
				t.Fatal("default unavailable to new requests")
			}
			m.failoverSession(sessions[0])
			if got := <-result; !errors.Is(got.err, ErrFailover) || len(sessions[1].writes) != 0 {
				t.Fatalf("default used after withdrawal: %v", got.err)
			}
		})
	}
}
