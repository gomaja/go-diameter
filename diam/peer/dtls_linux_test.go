//go:build linux

package peer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/diamtest"
	"github.com/gomaja/go-diameter/diam/sm"
)

func peerDTLSIdentity(t *testing.T) diam.X509Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"local.example.net", "a.example.net", "b.example.net"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return diam.X509Config{Identity: diam.CertificateSource{Certificate: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}, TrustRoots: roots}
}

// Observe the responder's inputs and selected answers without bypassing
// Manager's admission, watchdog or write queues.
type dtlsResponder struct {
	*Manager
	cer, cea, dwr, dpr, dpa atomic.Bool
	conn                    chan diam.Conn
}

func (r *dtlsResponder) HandleAccept(c diam.Conn) func() {
	cleanup := r.Manager.HandleAccept(c)
	if s := r.getSession(c); s != nil {
		s.beforePublication = func(m *diam.Message) {
			switch m.Header.CommandCode {
			case diam.CapabilitiesExchange:
				field, err := m.FindAVP(avp.InbandSecurityID, 0)
				r.cea.Store(err == nil && field.Data == datatype.Unsigned32(1) && answerCode(m) == diam.Success)
			case diam.DisconnectPeer:
				r.dpa.Store(answerCode(m) == diam.Success)
			}
		}
	}
	return cleanup
}
func (r *dtlsResponder) ServeDIAM(c diam.Conn, m *diam.Message) {
	if m.Header.CommandFlags&diam.RequestFlag != 0 {
		switch m.Header.CommandCode {
		case diam.CapabilitiesExchange:
			field, err := m.FindAVP(avp.InbandSecurityID, 0)
			r.cer.Store(err == nil && field.Data == datatype.Unsigned32(1))
			select {
			case r.conn <- c:
			default:
			}
		case diam.DeviceWatchdog:
			r.dwr.Store(m.MessageStream() == 2 && m.TransportInfo().PPID == diam.DiameterDTLSSCTPPPID)
		case diam.DisconnectPeer:
			r.dpr.Store(true)
		}
	}
	r.Manager.ServeDIAM(c, m)
}

func TestDTLSManagers(t *testing.T) {
	if _, err := os.Stat("/.dockerenv"); err != nil && os.Getenv("DTLSSCTP_KERNEL") != "1" {
		t.Skip("requires Linux Docker with SCTP-AUTH")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	const local = "local.example.net"
	const first = "a.example.net"
	const second = "b.example.net"
	identity := peerDTLSIdentity(t)
	ips := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	addr := diam.Address{Family: diam.IPv4Only, RemoteAddrs: ips, LocalAddrs: ips, Port: 25870}
	endpoint := func(name string, dtls bool) diam.Endpoint {
		x := identity
		x.ReferenceName = name
		var ep diam.Endpoint
		var err error
		if dtls {
			opts := diam.SCTPOptions{}
			opts.InitMsg.OutStreams, opts.InitMsg.MaxInStreams = 4, 4
			ep, err = diam.NewDTLSSCTP(addr, opts, diam.DTLSSCTPConfig{X509: x, HandshakeTimeout: 3 * time.Second})
		} else {
			ep, err = diam.NewTLS(diam.Address{Host: "127.0.0.1", Port: 25871}, x)
		}
		if err != nil {
			t.Fatal(err)
		}
		return ep
	}
	var watchdog atomic.Bool
	newManager := func(name string) *Manager {
		cfg := Config{Settings: testSettings(name), Timers: Timers{Tc: 150 * time.Millisecond, TwInit: 5 * time.Second, Closing: 4 * time.Second}, watchdogTiming: &watchdogTiming{floor: time.Millisecond}}
		if name == local {
			cfg.Observer = diam.ObserverFunc(func(e diam.Event) {
				if e.Transport == diam.DTLSOverSCTP && e.Kind == diam.EventWatchdogAnswerReceived {
					watchdog.Store(true)
				}
			})
		}
		m, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeManager(t, m, nil) })
		return m
	}
	type delivery struct {
		host  string
		size  int
		flags uint8
	}
	received := make(chan delivery, 8)
	listen := func(name string, dtls bool) (*dtlsResponder, *diamtest.Server) {
		m := newManager(name)
		if err := m.AddPeer(PeerConfig{Host: local}); err != nil {
			t.Fatal(err)
		}
		m.HandleIdx(diam.CommandIndex{AppID: 4, Code: 272, Request: true}, diam.HandlerFunc(func(c diam.Conn, msg *diam.Message) {
			received <- delivery{name, msg.Len(), msg.Header.CommandFlags}
			a := msg.Answer(diam.Success)
			a.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(name)))
			a.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
			if _, err := a.WriteToContext(ctx, c); err != nil {
				t.Error(err)
			}
		}))
		if err := m.Start(ctx); err != nil {
			t.Fatal(err)
		}
		r := &dtlsResponder{Manager: m, conn: make(chan diam.Conn, 1)}
		srv, err := diamtest.NewEndpointServer(endpoint(local, dtls), r, m.dictionary())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(srv.Close)
		return r, srv
	}
	remote, srv := listen(first, true)
	// Exercise the real DTLS authorization boundary. Neither the native
	// association nor a weaker fallback may reach the raw dial hook.
	t.Run("authorization", func(t *testing.T) {
		var verified atomic.Bool
		x := identity
		x.ReferenceName = first
		x.AuthorizePeer = func(_ context.Context, s diam.SecurityState) error {
			verified.Store(s.Kind == diam.SecurityDTLS && s.PeerVerified && s.MutualAuth)
			return diam.ErrUnauthorizedPeer
		}
		ep, err := diam.NewDTLSSCTP(addr, diam.SCTPOptions{}, diam.DTLSSCTPConfig{X509: x, HandshakeTimeout: 3 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int32
		failed := make(chan error, 1)
		m, err := New(Config{
			Settings: testSettings(local),
			Dial: func(context.Context, Endpoint) (net.Conn, error) {
				calls.Add(1)
				return nil, diam.ErrUnauthorizedPeer
			},
			OnPeerEvent: func(e PeerEvent) {
				if e.Peer.State == Closed && e.Reason != nil {
					select {
					case failed <- e.Reason:
					default:
					}
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)
		endpoints := []Endpoint{{Endpoint: ep}, {Network: "tcp", Address: "127.0.0.1:25871"}}
		if err := m.AddPeer(PeerConfig{Host: first, Endpoints: endpoints, NoAutoReconnect: true}); err != nil {
			t.Fatal(err)
		}
		if err := m.Start(ctx); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-failed:
			if !errors.Is(err, diam.ErrUnauthorizedPeer) || !verified.Load() || calls.Load() != 0 || remote.cer.Load() {
				t.Fatalf("authorization: %v, verified=%t, raw dials=%d, CER=%t", err, verified.Load(), calls.Load(), remote.cer.Load())
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	})
	listen(second, false)
	client := newManager(local)
	ep := endpoint(first, true)
	if err := client.AddPeer(PeerConfig{Host: first, Endpoints: []Endpoint{{Endpoint: ep}}, Watchdog: &PeerWatchdogConfig{Interval: 300 * time.Millisecond, Stream: 2}}); err != nil {
		t.Fatal(err)
	}
	if err := client.AddPeer(PeerConfig{Host: second, Endpoints: []Endpoint{{Endpoint: endpoint(second, false)}}}); err != nil {
		t.Fatal(err)
	}
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	wait := func(ready func() bool) {
		t.Helper()
		for !ready() {
			select {
			case <-ctx.Done():
				t.Fatalf("timeout: %+v", client.Peers())
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	wait(func() bool {
		return client.Stats().EligiblePeers == 2 && remote.Stats().EligiblePeers == 1 && remote.dwr.Load() && watchdog.Load()
	})
	check := func(p PeerSnapshot) {
		t.Helper()
		s := p.SecuritySummary
		if p.Transport != diam.DTLSOverSCTP || s.Kind != diam.SecurityDTLS || s.Protocol != "dtls1.2" || !s.MutualAuth || !s.PeerVerified || !s.SCTPAuthActive || p.Streams.Inbound != 4 || p.Streams.Outbound != 4 || len(p.LocalAddrs) == 0 || len(p.RemoteAddrs) == 0 || p.SecurityValidUntil.IsZero() || !remote.cer.Load() || !remote.cea.Load() {
			t.Fatalf("DTLS capabilities or snapshot: %+v", p)
		}
	}
	initial := client.Peers()[0]
	check(initial)
	check(remote.Peers()[0])
	route := func(hosts ...datatype.DiameterIdentity) {
		if err := client.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: hosts}}); err != nil {
			t.Fatal(err)
		}
	}
	send := func(size int, host string) {
		t.Helper()
		a, err := client.Send(ctx, dtlsRequest(size))
		if err != nil || answerCode(a) != diam.Success {
			t.Fatal(a, err)
		}
		select {
		case got := <-received:
			if got.host != host || got.size != size || got.flags&diam.RetransmittedFlag != 0 {
				t.Fatal(got)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	route(first)
	send(16384, first)
	_, err := client.Send(ctx, dtlsRequest(16388))
	var we *diam.WriteError
	if !errors.As(err, &we) || we.Delivery != diam.NotSent || !errors.Is(err, diam.ErrMessageTooLarge) {
		t.Fatal(err)
	}
	route(first, second)
	send(16388, second)
	send(128, first)
	if client.Peers()[0].ConnectionID != initial.ConnectionID {
		t.Fatal("oversize retired association")
	}

	// A plaintext competitor claiming the protected peer's identity must lose.
	competitor, err := diam.NewTCP(diam.Address{Host: "127.0.0.1", Port: 25872}, diam.AllowUnprotectedDevelopment)
	if err != nil {
		t.Fatal(err)
	}
	inbound, err := diamtest.NewEndpointServer(competitor, client, client.dictionary())
	if err != nil {
		t.Fatal(err)
	}
	defer inbound.Close()
	settings := testSettings(first, client.dictionary())
	weak := &sm.Client{Handler: mustSMNew(t, &settings), Dict: client.dictionary(), RetransmitInterval: time.Second, AuthApplicationID: []*diam.AVP{diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4))}}
	if c, err := weak.DialEndpoint(ctx, competitor); err == nil || c != nil || client.Peers()[0].ConnectionID != initial.ConnectionID {
		t.Fatal("plaintext competitor replaced DTLS")
	}
	if err := srv.CloseContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := remote.Close(ctx, sm.DisconnectRebooting); err != nil {
		t.Fatal(err)
	}
	remote, srv = listen(first, true)
	wait(func() bool {
		p := client.Peers()[0]
		return p.Eligible && p.Generation > initial.Generation && p.ConnectionID != initial.ConnectionID && remote.Stats().EligiblePeers == 1
	})
	check(client.Peers()[0])
	send(128, first)
	accepted := <-remote.conn
	if err := client.Close(ctx, sm.DisconnectRebooting); err != nil {
		t.Fatal(err)
	}
	wait(func() bool { return remote.dpr.Load() && remote.dpa.Load() && accepted.Closed() })
	if err := srv.CloseContext(ctx); err != nil {
		t.Fatal(err)
	}
	// RFC 6083 §4.9. A truncated DTLS shutdown remains observable on close.
	closer, ok := accepted.Connection().(interface{ CloseContext(context.Context) error })
	if !ok {
		t.Fatal("no DTLS close result")
	}
	if err := closer.CloseContext(ctx); err != nil {
		t.Fatal(err)
	}
}
