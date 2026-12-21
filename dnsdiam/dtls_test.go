package dnsdiam

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/peer"
	"github.com/gomaja/go-diameter/diam/sm"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

const dtlsService = "_diameters._sctp.example.net"

func dtlsFixture(t *testing.T) (*tls.Config, Policy) {
	t.Helper()
	server, client := fixtureTLS(t, []string{"example.net", dtlsService, "peer.example.net"})
	dtls := &DTLSProfile{Config: diam.DTLSSCTPConfig{X509: clientProfile(client).X509, HandshakeTimeout: 5 * time.Second}}
	return server, Policy{DTLS: dtls, Authorize: authorizeFixture}
}

func dtlsDiscovery(t *testing.T, tag Transport) *Discoverer {
	t.Helper()
	d := liveDiscovery(t, "127.0.0.1:5868", tag)
	r := d.cfg.Resolver.(*fakeResolver)
	a := r.answers[lookupKey{"example.net.", TypeNAPTR}]
	a.Records[0].NAPTR.Replacement = dtlsService + "."
	key := lookupKey{"_diameters._tcp.example.net.", TypeSRV}
	a = r.answers[key]
	delete(r.answers, key)
	a.Records[0].Name = dtlsService + "."
	r.answers[lookupKey{dtlsService + ".", TypeSRV}] = a
	return d
}

func TestProfileValidation(t *testing.T) {
	_, valid := dtlsFixture(t)
	for name, change := range map[string]func(*Policy){
		"empty":                      func(p *Policy) { p.DTLS = nil },
		"no authorizer":              func(p *Policy) { p.Authorize = nil },
		"empty credentials":          func(p *Policy) { p.DTLS = &DTLSProfile{} },
		"server only":                func(p *Policy) { p.DTLS.Config.X509.Authentication = diam.AllowServerAuthenticationOnly },
		"no roots":                   func(p *Policy) { p.DTLS.Config.X509.TrustRoots = nil },
		"invalid lifetime":           func(p *Policy) { p.DTLS.Config.Limits.MaxLifetime = -1 },
		"partial reliability":        func(p *Policy) { p.DTLS.SCTP.PartialReliability = true },
		"nested partial reliability": func(p *Policy) { p.DTLS.SCTP.Config = &diam.SCTPConfig{PartialReliability: new(true)} },
		"zero external":              func(p *Policy) { p.External = &ExternalProtectionPolicy{} },
		"invalid external":           func(p *Policy) { p.External = &ExternalProtectionPolicy{Protection: 99} },
		"external DTLS": func(p *Policy) {
			p.External = &ExternalProtectionPolicy{Protection: diam.ExternalIPsec, Transports: []Transport{DTLS}}
		},
		"unsafe TLS": func(p *Policy) {
			p.TLS = &TLSProfile{X509: p.DTLS.Config.X509}
			p.TLS.X509.TLSConfig = &tls.Config{InsecureSkipVerify: true}
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := valid
			p.DTLS = new(*valid.DTLS)
			change(&p)
			if _, err := p.freeze(); err == nil {
				t.Fatal("invalid profile accepted")
			}
		})
	}
}

func TestFutureClientCertificate(t *testing.T) {
	_, p := dtlsFixture(t)
	template := x509.Certificate{
		SerialNumber: p.DTLS.Config.X509.Identity.Certificate.Leaf.SerialNumber,
		NotBefore:    time.Now().Add(10 * time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	future, _, _ := makeCertificate(t, &template, nil, nil)
	p.DTLS.Config.X509.Identity = diam.CertificateSource{Certificate: future}
	if _, err := p.freeze(); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("static credential: %v", err)
	}
	p.DTLS.Config.X509.Identity = diam.CertificateSource{
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &future, nil },
	}
	frozen, err := p.freeze()
	if err != nil {
		t.Fatal(err)
	}
	get := frozen.DTLS.Config.X509.Identity.GetClientCertificateContext
	if _, err := get(t.Context(), &tls.CertificateRequestInfo{}); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("dynamic credential: %v", err)
	}
}

func TestFrozenDTLSEndpoints(t *testing.T) {
	_, p := dtlsFixture(t)
	p.SCTPMultihome = true
	p.LocalAddrs = []netip.Addr{netip.MustParseAddr("127.0.0.4"), netip.MustParseAddr("127.0.0.3")}
	p.LocalPort = 4050
	p.DTLS.SCTP.Config = &diam.SCTPConfig{NoDelay: new(true)}
	p.DTLS.SCTP.InitMsg.OutStreams = 4
	p.DTLS.Config.X509.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
	d := dtlsDiscovery(t, DTLS)
	ctrl, err := NewController(d, controllerManager(t, time.Now, nil, nil), p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := ctrl.Close(context.Background()); err != nil {
			t.Error(err)
		}
	}()
	frozen := ctrl.policy
	a := testCandidate(DTLS)
	a.Addresses = append(a.Addresses, netip.MustParseAddr("127.0.0.2"))
	before, err := frozen.prepare(a, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	p.LocalAddrs[0] = netip.Addr{}
	p.DTLS.SCTP.InitMsg.OutStreams = 9
	*p.DTLS.SCTP.Config.NoDelay = false
	p.DTLS.Config.X509.CipherSuites[0] = 0
	p.DTLS.Config.X509.TrustRoots.AddCert(p.DTLS.Config.X509.Identity.Certificate.Leaf)
	p.DTLS.Config.X509.Identity.Certificate.Certificate[0][0] ^= 1
	slices.Reverse(a.Addresses)
	after, err := frozen.prepare(a, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if !sameEndpoint(before.Peer, after.Peer) || len(after.Peer.Endpoints) != 3 {
		t.Fatal("mutation or DNS permutation changed policy")
	}
	bootstrap := after.Peer.Endpoints[0].Endpoint
	addr, opts := bootstrap.Address(), bootstrap.SCTPOptions()
	if bootstrap.Transport() != diam.DTLSOverSCTP || !bootstrap.RequiresMutualX509() || addr.ReferenceName != a.Host ||
		addr.Port != 5868 || addr.LocalPort != 4050 || !equalAddressSets(addr.RemoteAddrs, a.Addresses) ||
		!slices.Equal(addr.LocalAddrs, []netip.Addr{netip.MustParseAddr("127.0.0.3"), netip.MustParseAddr("127.0.0.4")}) ||
		!*opts.Config.NoDelay || opts.InitMsg.OutStreams != 4 {
		t.Fatalf("invalid bootstrap %+v %+v", addr, opts)
	}
	for i, ep := range after.Peer.Endpoints[1:] {
		if !slices.Equal(ep.Endpoint.Address().RemoteAddrs, a.Addresses[i:i+1]) {
			t.Fatalf("fallback %d: %+v", i, ep)
		}
	}
	for _, change := range []func(*Policy){
		func(q *Policy) { q.LocalPort++ },
		func(q *Policy) { q.DTLS.SCTP.InitMsg.OutStreams++ },
		func(q *Policy) { q.DTLS.Config.X509.TrustRoots = x509.NewCertPool() },
		func(q *Policy) {
			_, other := dtlsFixture(t)
			q.DTLS.Config.X509.Identity = other.DTLS.Config.X509.Identity
		},
	} {
		q := frozen
		q.DTLS = new(*frozen.DTLS)
		change(&q)
		other, err := q.prepare(a, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if sameEndpoint(after.Peer, other.Peer) {
			t.Fatal("changed endpoint retained")
		}
	}
}

func TestFrozenTLSAndExternal(t *testing.T) {
	_, client := fixtureTLS(t, []string{"peer.example.net"})
	tlsProfile := clientProfile(client)
	tlsProfile.X509.TLSConfig = &tls.Config{NextProtos: []string{"diameter"}}
	p := Policy{TLS: tlsProfile, External: &ExternalProtectionPolicy{
		Protection: diam.ExternalIPsec, Transports: []Transport{SCTP},
		SCTP: diam.SCTPOptions{Config: &diam.SCTPConfig{NoDelay: new(true)}},
	}, Family: diam.IPv4Only, Authorize: authorizeFixture}
	frozen, err := p.freeze()
	if err != nil {
		t.Fatal(err)
	}
	tlsProfile.X509.TLSConfig.NextProtos[0] = "changed"
	tlsProfile.X509.Identity.Certificate.Certificate[0][0] ^= 1
	p.External.Protection = diam.AllowUnprotectedDevelopment
	p.External.Transports[0] = TCP
	*p.External.SCTP.Config.NoDelay = false
	if !slices.Equal(frozen.transports(), []Transport{TLS, SCTP}) || frozen.TLS.X509.TLSConfig.NextProtos[0] != "diameter" {
		t.Fatal("profile aliased caller")
	}
	if _, err := frozen.prepare(testCandidate(TLS), time.Now); err != nil {
		t.Fatal(err)
	}
	if _, err := frozen.prepare(testCandidate(TCP), time.Now); !errors.Is(err, ErrUnauthorized) {
		t.Fatal(err)
	}
	c := testCandidate(SCTP)
	c.Addresses = append(c.Addresses, netip.IPv6Loopback())
	spec, err := frozen.prepare(c, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ep := spec.Peer.Endpoints[0].Endpoint
	if len(spec.Peer.Endpoints) != 1 || ep.Transport() != diam.SCTP || ep.Protection() != diam.ExternalIPsec || !*ep.SCTPOptions().Config.NoDelay {
		t.Fatal("SCTP policy or family changed")
	}
	if _, err := securityDeadline(ep, diam.SecurityState{}, c); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("missing IPsec declaration accepted")
	}
}

func TestDTLSRevisionRefresh(t *testing.T) {
	_, p := dtlsFixture(t)
	var revision atomic.Uint64
	p.DTLS.Revision = revision.Load
	p.DTLS.Config.X509.AuthorizePeer = func(context.Context, diam.SecurityState) error { return nil }
	p, err := p.freeze()
	if err != nil {
		t.Fatal(err)
	}
	c := testCandidate(DTLS)
	spec, err := p.prepare(c, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	h := managedHost{spec: spec, bindings: map[bindingKey]managedBinding{
		{realm: c.Realm, app: c.ApplicationID}: {candidate: c, spec: spec, revision: revision.Load()},
	}}
	for _, rotate := range []bool{false, true} {
		if rotate {
			revision.Add(1)
		}
		rev := p.revision(c.Transport)
		fresh, err := p.prepareRevision(c, time.Now, rev, h.retained(c, rev))
		if err != nil {
			t.Fatal(err)
		}
		if sameEndpoint(spec.Peer, fresh.Peer) == rotate {
			t.Fatalf("incorrect reuse on rotation=%v", rotate)
		}
	}
}

func TestDTLSWatchAndDiscovery(t *testing.T) {
	_, p := dtlsFixture(t)
	m := controllerManager(t, time.Now, nil, nil)
	for _, tag := range []Transport{DTLS, legacyDTLSTag} {
		d := dtlsDiscovery(t, tag)
		ctrl, err := NewController(d, m, p)
		if err != nil {
			t.Fatal(err)
		}
		req := ctrl.defaultRequest("example.net", 4)
		if !slices.Equal(req.Transports, []Transport{DTLS}) {
			t.Fatal(req.Transports)
		}
		req.Transports = []Transport{tag}
		candidates, err := d.Discover(t.Context(), req)
		if err != nil || len(candidates) != 1 || candidates[0].Transport != DTLS {
			t.Fatalf("discovery: %+v %v", candidates, err)
		}
		spec, err := ctrl.policy.prepare(candidates[0], time.Now)
		if err != nil || spec.Peer.Endpoints[0].Endpoint.Address().ReferenceName != "peer.example.net" {
			t.Fatalf("DTLS target: %v", err)
		}
		// Stop at DNS so this watch exercises registration on every platform.
		expected := errors.New("stop after registration")
		d.cfg.Resolver = resolverFunc(func(_ context.Context, _ string, typ RRType) (Answer, error) {
			ctrl.mu.Lock()
			defer ctrl.mu.Unlock()
			w, registered, ok := ctrl.collectiveConstraintsLocked(bindingKey{"example.net", 4}, nil)
			if typ != TypeNAPTR || !registered || !ok || w.mask != transportBitDTLS {
				t.Errorf("DTLS constraints: %+v", w)
			}
			return Answer{}, expected
		})
		if err := ctrl.Watch(t.Context(), req); !errors.Is(err, expected) {
			t.Fatalf("watch: %v", err)
		}
		if err := ctrl.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	p.TLS = &TLSProfile{X509: p.DTLS.Config.X509}
	defaults, err := p.normalizeConstraints(Request{})
	if err != nil || !slices.Equal(defaults.order, []Transport{DTLS, TLS}) {
		t.Fatalf("defaults: %+v %v", defaults, err)
	}
	only, err := p.normalizeConstraints(Request{Transports: []Transport{legacyDTLSTag}, RequireAuthenticated: true})
	if err != nil {
		t.Fatal(err)
	}
	if merged, ok := intersectConstraints(defaults, only); !ok || !merged.requireAuthenticated || !slices.Equal(merged.order, []Transport{DTLS}) {
		t.Fatal(merged)
	}
	if _, ok := intersectConstraints(only, watchConstraints{mask: transportBitTLS, order: []Transport{TLS}}); ok {
		t.Fatal("incompatible watches merged")
	}
}

func TestDTLSSecurityAdmission(t *testing.T) {
	server, p := dtlsFixture(t)
	now := time.Now()
	clock := func() time.Time { return now }
	capAt := now.Add(time.Minute)
	var revision atomic.Uint64
	p.DTLS.Revision = revision.Load
	c := testCandidate(DTLS)
	c.Names = []string{"example.net.", dtlsService + ".", "peer.example.net."}
	state := fixtureEvidence(server, now.Add(time.Hour))
	state.Kind = diam.SecurityDTLS
	state.SCTPAuthActive = true
	state.SCTPAuth = diam.AuthVerified
	for _, limit := range []string{"DNS", "transport", "local", "peer", "role"} {
		t.Run(limit, func(t *testing.T) {
			q, a, s := p, c, state
			switch limit {
			case "DNS":
				a.ExpiresAt = capAt
			case "transport":
				s.ValidUntil = capAt
			case "local":
				s.LocalNotAfter = capAt
			case "peer":
				s.PeerNotAfter = capAt
			case "role":
				q.AuthorizationExpiry = func(Candidate, diam.Conn, *smpeer.Metadata) time.Time { return capAt }
			}
			spec, err := q.prepare(a, clock)
			if err != nil {
				t.Fatal(err)
			}
			got, err := spec.Validate(&evidenceConn{state: s}, fixtureMetadata())
			if err != nil || !got.Equal(capAt) {
				t.Fatalf("got %v, %v", got, err)
			}
		})
	}
	for _, bad := range []string{"naming chain", "host", "realm", "app", "auth", "expired", "generation", "revision"} {
		t.Run(bad, func(t *testing.T) {
			q, a, conn, meta := p, cloneCandidate(c), &evidenceConn{state: state}, fixtureMetadata()
			want := ErrUnauthorized
			switch bad {
			case "naming chain":
				a.Names[1] = "_other._sctp.example.net."
			case "host":
				meta.OriginHost = "other.example.net"
			case "realm":
				meta.OriginRealm = "other.net"
			case "app":
				meta.Applications = nil
			case "auth":
				conn.state.SCTPAuthActive = false
			case "expired":
				conn.state.ValidUntil = now
				want = ErrExpired
			case "generation":
				q.Authorize = func(Candidate, diam.Conn, *smpeer.Metadata) error { conn.state.RestartGeneration++; return nil }
			case "revision":
				q.Authorize = func(Candidate, diam.Conn, *smpeer.Metadata) error { revision.Add(1); return nil }
			}
			spec, err := q.prepare(a, clock)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := spec.Validate(conn, meta); !errors.Is(err, want) {
				t.Fatalf("got %v, want %v", err, want)
			}
		})
	}
}

func TestDTLSUnsupportedPlatform(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux kernel tested separately")
	}
	_, p := dtlsFixture(t)
	d := dtlsDiscovery(t, DTLS)
	c, err := d.DialContext(t.Context(), Request{Realm: "example.net", ApplicationID: 4}, DialConfig{Settings: fixtureSettings("client.example.net", "local.net"), Policy: p})
	if c != nil || !errors.Is(err, diam.ErrUnsupportedPlatform) {
		t.Fatalf("conn %v error %v", c, err)
	}
}

type leaseTransport struct{ diam.Conn }

func (leaseTransport) Closed() bool             { return false }
func (leaseTransport) Close()                   {}
func (leaseTransport) Dictionary() *dict.Parser { return fixtureDictionary() }

func assertWritesBlocked(t *testing.T, c diam.Conn, realm string, want error) {
	t.Helper()
	m := diam.NewRequest(272, 4, fixtureDictionary())
	m.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(realm)))
	wire, err := m.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	for i, write := range []func() (int, error){
		func() (int, error) { return c.Write(wire) },
		func() (int, error) { return c.WriteStream(wire, 0) },
		func() (int, error) { return c.WriteContext(t.Context(), wire) },
		func() (int, error) { return c.WriteStreamContext(t.Context(), wire, 0) },
	} {
		if n, err := write(); n != 0 || !errors.Is(err, want) {
			t.Errorf("write %d: %d %v", i, n, err)
		}
	}
}
func TestLeaseWriteMethods(t *testing.T) {
	now := time.Now()
	c := &expiryConn{Conn: leaseTransport{}, now: func() time.Time { return now }, expires: now.Add(time.Second), realm: "example.net", application: 4, snapshot: fixtureDictionary().Snapshot()}
	assertWritesBlocked(t, c, "elsewhere.net", ErrUnauthorized)
	now = c.expires
	assertWritesBlocked(t, c, "example.net", ErrExpired)
}

func TestFreezeRSAPrivateKeyDoesNotMutateCaller(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// Clear precomputed CRT values to verify Policy.freeze never mutates the
	// caller-owned key (including under concurrent construction).
	unprepared := &rsa.PrivateKey{
		PublicKey: key.PublicKey,
		D:         new(big.Int).Set(key.D),
		Primes:    []*big.Int{new(big.Int).Set(key.Primes[0]), new(big.Int).Set(key.Primes[1])},
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "client.example.net"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &unprepared.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(cert)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := Policy{
				DTLS: &DTLSProfile{Config: diam.DTLSSCTPConfig{X509: diam.X509Config{
					Identity:   diam.CertificateSource{Certificate: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: unprepared}},
					TrustRoots: roots,
				}}},
				Authorize: authorizeFixture,
			}
			if _, err := p.freeze(); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if unprepared.Precomputed.Dp != nil || unprepared.Precomputed.Dq != nil || unprepared.Precomputed.Qinv != nil {
		t.Fatal("Policy.freeze mutated caller-owned RSA private key")
	}
}

func TestDTLSRevisionRollbackPreservesSiblings(t *testing.T) {
	serverTLS, clientTLS := fixtureTLS(t, []string{"example.net", "_diameters._tcp.example.net", "_alternate._tcp.example.net", "peer.example.net"})
	addr := fixturePeer(t, controllerSettings("peer.example.net", "example.net"), serverTLS, nil)
	d := liveDiscovery(t, addr, TLS)
	r := d.cfg.Resolver.(*fakeResolver)
	key := lookupKey{"example.net.", TypeNAPTR}
	answer := r.answers[key]
	answer.Records = append(answer.Records, nap(key.name, "aaa+ap1:diameter.tls.tcp", "s", "_alternate._tcp.example.net.", 600))
	r.answers[key] = answer
	srvAnswer := r.answers[lookupKey{"_diameters._tcp.example.net.", TypeSRV}]
	srvCopy := srvAnswer
	srvCopy.Records = append([]Record(nil), srvAnswer.Records...)
	for i := range srvCopy.Records {
		srvCopy.Records[i].Name = "_alternate._tcp.example.net."
	}
	r.answers[lookupKey{"_alternate._tcp.example.net.", TypeSRV}] = srvCopy

	m, err := peer.New(peer.Config{Settings: controllerSettings("client.example.net", "example.net"), Timers: peer.Timers{Closing: 50 * time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := m.Close(ctx, sm.DisconnectRebooting); err != nil {
			t.Error(err)
		}
	})
	var rev atomic.Uint64
	prof := clientProfile(clientTLS)
	prof.Revision = rev.Load
	c, err := NewController(d, m, Policy{TLS: prof, Authorize: authorizeFixture})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := c.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	// Install two applications sharing peer.example.net at revision 0.
	for _, app := range []uint32{4, 1} {
		if err := c.Ensure(t.Context(), "example.net", app); err != nil {
			t.Fatal(err)
		}
	}
	// Rotate credential revision and install app 4 on revision 1 (which rebinds
	// sibling app 1 to revision 1), then roll back that mutation as happens on
	// Watch cancellation mid-reconciliation.
	rev.Store(1)
	bkey := bindingKey{"example.net", 4}
	res, err := d.Discover(t.Context(), Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TLS}})
	if err != nil || len(res) == 0 {
		t.Fatalf("discover: %+v %v", res, err)
	}
	mut, err := c.installHost(t.Context(), bkey, "peer.example.net", 0, res[0], true)
	if err != nil {
		t.Fatal(err)
	}
	c.rollbackHostMutation(bkey, mut)
	if !m.HasRoute("example.net", 4) || !m.HasRoute("example.net", 1) {
		t.Fatalf("rollback discarded routes: app4=%v app1=%v", m.HasRoute("example.net", 4), m.HasRoute("example.net", 1))
	}
	c.mu.Lock()
	owned := c.owned["peer.example.net"]
	var rev4, rev1 uint64
	if owned != nil {
		rev4 = owned.bindings[bindingKey{"example.net", 4}].revision
		rev1 = owned.bindings[bindingKey{"example.net", 1}].revision
	}
	c.mu.Unlock()
	if owned == nil || rev4 != 1 || rev1 != 1 {
		t.Fatalf("rollback did not keep coherent live revision 1: owned=%v rev4=%d rev1=%d", owned != nil, rev4, rev1)
	}
}

func TestRestoreSiblingBindingAfterFailedRotation(t *testing.T) {
	serverTLS, clientTLS := fixtureTLS(t, []string{"example.net", "_diameters._tcp.example.net", "_alternate._tcp.example.net", "peer.example.net"})
	addr := fixturePeer(t, controllerSettings("peer.example.net", "example.net"), serverTLS, nil)
	d := liveDiscovery(t, addr, TLS)
	r := d.cfg.Resolver.(*fakeResolver)
	key := lookupKey{"example.net.", TypeNAPTR}
	answer := r.answers[key]
	answer.Records = append(answer.Records, nap(key.name, "aaa+ap1:diameter.tls.tcp", "s", "_alternate._tcp.example.net.", 600))
	r.answers[key] = answer
	srvAnswer := r.answers[lookupKey{"_diameters._tcp.example.net.", TypeSRV}]
	srvCopy := srvAnswer
	srvCopy.Records = append([]Record(nil), srvAnswer.Records...)
	for i := range srvCopy.Records {
		srvCopy.Records[i].Name = "_alternate._tcp.example.net."
	}
	r.answers[lookupKey{"_alternate._tcp.example.net.", TypeSRV}] = srvCopy

	m, err := peer.New(peer.Config{Settings: controllerSettings("client.example.net", "example.net"), Timers: peer.Timers{Closing: 50 * time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := m.Close(ctx, sm.DisconnectRebooting); err != nil {
			t.Error(err)
		}
	})
	var rev atomic.Uint64
	prof := clientProfile(clientTLS)
	prof.Revision = rev.Load
	c, err := NewController(d, m, Policy{
		TLS: prof,
		Authorize: func(cand Candidate, conn diam.Conn, meta *smpeer.Metadata) error {
			if rev.Load() > 0 && cand.ApplicationID == 4 {
				return ErrUnauthorized
			}
			return authorizeFixture(cand, conn, meta)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := c.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	for _, app := range []uint32{4, 1} {
		if err := c.Ensure(t.Context(), "example.net", app); err != nil {
			t.Fatal(err)
		}
	}
	// Rotate credentials to revision 1; app 4 is rejected on revision 1 while
	// sibling app 1 remains valid and must be restored against live revision 1.
	rev.Store(1)
	bkey := bindingKey{"example.net", 4}
	res, err := d.Discover(t.Context(), Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TLS}})
	if err != nil || len(res) == 0 {
		t.Fatalf("discover: %+v %v", res, err)
	}
	if _, err := c.installHost(t.Context(), bkey, "peer.example.net", 0, res[0], true); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("installHost err = %v, want ErrUnauthorized", err)
	}
	if m.HasRoute("example.net", 4) {
		t.Fatal("rejected app 4 route still present")
	}
	if !m.HasRoute("example.net", 1) {
		t.Fatal("failed rotation dropped unaffected sibling app 1 route")
	}
	c.mu.Lock()
	owned := c.owned["peer.example.net"]
	var rev1 uint64
	if owned != nil {
		rev1 = owned.bindings[bindingKey{"example.net", 1}].revision
	}
	c.mu.Unlock()
	if owned == nil || rev1 != 1 {
		t.Fatalf("sibling binding revision = %d (owned=%v), want 1", rev1, owned != nil)
	}
}
