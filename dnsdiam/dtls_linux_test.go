//go:build linux

package dnsdiam

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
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

func kernelDiscovery(t *testing.T, port uint16) *Discoverer {
	t.Helper()
	addr := authoritative(t, func(q *dns.Msg, _ string) *dns.Msg {
		r := reply(q)
		h := dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 120}
		switch q.Question[0].(type) {
		case *dns.NAPTR:
			if h.Name == "example.net." {
				r.Answer = []dns.RR{&dns.NAPTR{Hdr: h, NAPTR: rdata.NAPTR{Flags: "S", Service: "aaa+ap4:diameter.dtls.sctp", Replacement: dtlsService + "."}}}
			}
		case *dns.SRV:
			if h.Name == dtlsService+"." {
				r.Answer = []dns.RR{&dns.SRV{Hdr: h, SRV: rdata.SRV{Port: port, Target: "peer.example.net."}}}
			}
		case *dns.A:
			if h.Name == "peer.example.net." {
				r.Answer = []dns.RR{&dns.A{Hdr: h, A: rdata.A{Addr: netip.MustParseAddr("127.0.0.1")}}}
			}
		}
		return r
	})
	resolver, err := NewResolver(DNSConfig{Servers: []string{addr}, Attempts: 1, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(Config{Resolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func kernelPeer(t *testing.T, checkCER bool) (*Discoverer, Policy) {
	t.Helper()
	if _, err := os.Stat("/.dockerenv"); err != nil && os.Getenv("DTLSSCTP_KERNEL") != "1" {
		t.Skip("requires Linux Docker with SCTP-AUTH enabled")
	}
	server, p := dtlsFixture(t)
	ip := netip.MustParseAddr("127.0.0.1")
	p.Family = diam.IPv4Only
	p.LocalAddrs = []netip.Addr{ip}
	p.DTLS.Config.RequirePeerForwardTSNAuth = true
	// A zero Endpoint port selects the service default. Reserve an ephemeral
	// kernel port for the test, then bind the typed DTLS listener and wait on
	// ListenAndServeEndpoint's post-bind AfterFunc registration (retrying on a
	// transient port-reuse collision).
	settings := fixtureSettings("peer.example.net", "example.net")
	var cerSeen atomic.Bool
	settings.OnCER = func(c diam.Conn, m *diam.Message) {
		tc, ok := diam.ConnAs[diam.TransportConn](c)
		if !ok || tc.Transport() != diam.DTLSOverSCTP || !tc.Security().MutualAuth || !tc.Security().SCTPAuthActive {
			t.Error("CER without authenticated DTLS/SCTP")
		}
		if checkCER {
			field, err := m.FindAVP(avp.InbandSecurityID, 0)
			if err != nil || field.Data != datatype.Unsigned32(1) {
				t.Error("missing Inband-Security-Id=1 on CER")
			}
		}
		cerSeen.Store(true)
	}
	if checkCER {
		// Exercise the optional AVP in both directions on an established
		// DTLS association (RFC 6733 §§5.3.1, 5.3.2, 6.10).
		settings.OnCEA = func(_ diam.Conn, m *diam.Message) {
			m.AddAVP(diam.NewAVP(avp.InbandSecurityID, avp.Mbit, 0, datatype.Unsigned32(1)))
		}
	}
	machine, err := sm.New(&settings)
	if err != nil {
		t.Fatal(err)
	}
	machine.HandleFunc("ALL", func(c diam.Conn, m *diam.Message) {
		if !cerSeen.Load() || m.Header.ApplicationID != 4 || m.Header.CommandCode != 272 {
			t.Error("unexpected application request")
		}
		answer := m.Answer(diam.Success)
		answer.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, settings.OriginHost))
		answer.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, settings.OriginRealm))
		if _, err := answer.WriteTo(c); err != nil {
			t.Error(err)
		}
	})
	var lastErr error
	for range 5 {
		l, err := diam.MultistreamListen("sctp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		raw := l.Addr().String()
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		a, err := diam.ParseAddress(raw)
		if err != nil {
			t.Fatal(err)
		}
		a.Family = diam.IPv4Only
		cfg := p.DTLS.Config
		cfg.X509 = diam.X509Config{Identity: diam.CertificateSource{Certificate: server.Certificates[0]}, TrustRoots: server.ClientCAs, ReferenceName: "client.example.net"}
		ep, err := diam.NewDTLSSCTP(a, p.DTLS.SCTP, cfg)
		if err != nil {
			t.Fatal(err)
		}
		srv := &diam.Server{Handler: machine, Dict: settings.Dict}
		parent, cancel := context.WithCancel(t.Context())
		lctx := &dtlsListenContext{Context: parent, ready: make(chan struct{})}
		done := make(chan error, 1)
		go func() { done <- srv.ListenAndServeEndpoint(lctx, ep); close(done) }()
		timer := time.NewTimer(5 * time.Second)
		select {
		case <-lctx.ready:
			timer.Stop()
			t.Cleanup(func() {
				cancel()
				if err := srv.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
				select {
				case err := <-done:
					if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, diam.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
						t.Error(err)
					}
				case <-time.After(5 * time.Second):
					t.Error("DTLS listener did not stop")
				}
			})
			return kernelDiscovery(t, a.Port), p
		case err := <-done:
			timer.Stop()
			cancel()
			lastErr = err
		case <-timer.C:
			cancel()
			_ = srv.Close()
			t.Fatalf("DTLS listener did not bind (serve err: %v)", <-done)
		}
	}
	t.Fatalf("DTLS listener failed: %v", lastErr)
	return nil, Policy{}
}

type dtlsListenContext struct {
	context.Context
	once  sync.Once
	ready chan struct{}
}

func (*dtlsListenContext) Value(any) any { return nil }
func (c *dtlsListenContext) AfterFunc(f func()) func() bool {
	stop := context.AfterFunc(c.Context, f)
	c.once.Do(func() { close(c.ready) })
	return stop
}

func kernelRequest() *diam.Message {
	req := diam.NewRequest(272, 4, fixtureDictionary())
	req.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	req.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("client.example.net")))
	req.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("local.net")))
	return req
}

func checkKernelAnswer(t *testing.T, answer *diam.Message) {
	t.Helper()
	code, err := answer.FindAVP(avp.ResultCode, 0)
	if err != nil || code.Data != datatype.Unsigned32(diam.Success) || answer.Header.ApplicationID != 4 || answer.Header.CommandFlags&diam.RequestFlag != 0 {
		t.Fatal("expected successful application answer")
	}
}

func TestDTLSKernelDial(t *testing.T) {
	d, p := kernelPeer(t, true)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	r, err := diam.NewRuntime(diam.ServerLimits{}, diam.Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	p.Runtime = r
	until := time.Now().Add(time.Minute)
	p.AuthorizationExpiry = func(Candidate, diam.Conn, *smpeer.Metadata) time.Time { return until }
	var expired atomic.Bool
	d.cfg.Now = func() time.Time {
		if expired.Load() {
			return until
		}
		return time.Now()
	}
	settings := fixtureSettings("client.example.net", "local.net")
	settings.AllowUntrackedAnswers = true
	settings.OnHandshake = func(_ diam.Conn, meta *smpeer.Metadata) {
		if meta.CEA == nil || meta.CEA.ResultCode != diam.Success {
			t.Error("missing successful CEA")
		}
	}
	answers := make(chan *diam.Message, 1)
	conn, err := d.DialContext(ctx, Request{Realm: "example.net", ApplicationID: 4}, DialConfig{
		Settings: settings, Policy: p, InbandSecurityID: 1, Handler: diam.HandlerFunc(func(_ diam.Conn, m *diam.Message) { answers <- m }),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tc, ok := diam.ConnAs[diam.TransportConn](conn)
	if !ok || !tc.Security().MutualAuth || tc.Security().Kind != diam.SecurityDTLS || r.Stats().ActiveConnections != 1 || !conn.(*expiryConn).expires.Equal(until) {
		t.Fatal("invalid DTLS admission")
	}
	assertWritesBlocked(t, conn, "wrong.net", ErrUnauthorized)
	if _, err := kernelRequest().WriteToContext(ctx, conn); err != nil {
		t.Fatal(err)
	}
	select {
	case answer := <-answers:
		checkKernelAnswer(t, answer)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	expired.Store(true)
	assertWritesBlocked(t, conn, "example.net", ErrExpired)
}

func TestDTLSKernelWatch(t *testing.T) {
	d, p := kernelPeer(t, false)
	m, err := peer.New(peer.Config{Settings: fixtureSettings("client.example.net", "local.net"), Timers: peer.Timers{Closing: 200 * time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer closeCancel()
		if err := m.Close(closeCtx, sm.DisconnectRebooting); err != nil {
			t.Error(err)
		}
	}()
	var rev atomic.Uint64
	p.DTLS.Revision = rev.Load
	var handshakes atomic.Int32
	p.DTLS.Config.X509.AuthorizePeer = func(_ context.Context, s diam.SecurityState) error {
		if rev.Load() > 0 && s.VerifyPeerName(dtlsService) != nil {
			return ErrUnauthorized
		}
		if !s.MutualAuth || s.Kind != diam.SecurityDTLS {
			return ErrUnauthorized
		}
		handshakes.Add(1)
		return nil
	}
	// Exercise Watch's own timer and the effective role deadline. A refresh
	// should renew this short grant without repeating the handshake.
	p.AuthorizationExpiry = func(Candidate, diam.Conn, *smpeer.Metadata) time.Time { return time.Now().Add(5 * time.Second) }
	refreshed := make(chan RefreshEvent, 4)
	p.OnRefresh = func(e RefreshEvent) { refreshed <- e }
	ctrl, err := NewController(d, m, p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer closeCancel()
		if err := ctrl.Close(closeCtx); err != nil {
			t.Error(err)
		}
	}()
	watchCtx, stop := context.WithCancel(ctx)
	defer stop()
	req := Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{DTLS}}
	done := make(chan error, 1)
	go func() { done <- ctrl.Watch(watchCtx, req) }()
	waitRefresh := func() {
		t.Helper()
		select {
		case ev := <-refreshed:
			if ev.Err != nil || ev.NextRetry.IsZero() || !ev.NextRetry.Before(ev.ExpiresAt) {
				t.Fatalf("watch refresh: %+v", ev)
			}
		case err := <-done:
			t.Fatalf("watch ended: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	waitRefresh()
	send := func() {
		t.Helper()
		answer, err := m.Send(ctx, kernelRequest())
		if err != nil {
			t.Fatal(err)
		}
		checkKernelAnswer(t, answer)
	}
	send()
	connectionID := func() uint64 {
		t.Helper()
		peers := m.Peers()
		if len(peers) != 1 || !peers[0].Eligible || peers[0].Transport != diam.DTLSOverSCTP || !peers[0].Security.MutualAuth || peers[0].ConnectionID == 0 {
			t.Fatalf("unexpected DTLS peers: %+v", peers)
		}
		return peers[0].ConnectionID
	}
	first := connectionID()
	for _, rotate := range []bool{false, true} {
		if rotate {
			rev.Add(1)
		}
		waitRefresh()
		if (first != connectionID()) != rotate {
			t.Fatalf("incorrect connection retention on rotate=%v", rotate)
		}
		if got := handshakes.Load(); got != int32(1+rev.Load()) {
			t.Fatalf("rotate=%v: %d authenticated connections", rotate, got)
		}
		send()
	}
	stop()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if m.HasRoute("example.net", 4) {
		t.Fatal("canceled watch retained route")
	}
}
