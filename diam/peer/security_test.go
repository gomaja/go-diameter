package peer

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/internal/base"
)

type securedPeerConn struct {
	*fakeConn
	state diam.SecurityState
}

func (c *securedPeerConn) Security() diam.SecurityState { return c.state }
func (c *securedPeerConn) Transport() diam.Transport    { return diam.DTLSOverSCTP }
func (c *securedPeerConn) Streams() diam.StreamInfo     { return diam.StreamInfo{} }

func TestStaticCertificateExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, err := New(Config{Settings: testSettings("local.example.net")})
		if err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)
		const host = "remote.example.net"
		if err = m.AddPeer(PeerConfig{Host: host}); err != nil {
			t.Fatal(err)
		}
		if err = m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{host}}}); err != nil {
			t.Fatal(err)
		}
		if err = m.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		expiry := time.Now().Add(time.Second)
		c := &securedPeerConn{newFakeConn(m.dictionary()), diam.SecurityState{Kind: diam.SecurityDTLS, HandshakeComplete: true, PeerVerified: true, MutualAuth: true, ValidUntil: expiry}}
		cleanup := m.HandleAccept(c)
		defer cleanup()
		s := m.getSession(c)
		cer, err := base.BuildCER(m.dictionary(), testBase(host))
		if err != nil {
			t.Fatal(err)
		}
		m.ServeDIAM(c, cer)
		synctest.Wait()
		time.Sleep(time.Second - time.Nanosecond)
		synctest.Wait()
		p := m.Peers()[0]
		if p.Dynamic || !p.Eligible || !m.HasRoute("example.net", 4) || p.Security.Kind != diam.SecurityDTLS || !p.SecurityValidUntil.Equal(expiry) || !p.ExpiresAt.Equal(expiry) || c.Closed() {
			t.Fatalf("before expiry: %+v", p)
		}
		if _, err = s.handlerConn.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if m.Peers()[0].Eligible || m.HasRoute("example.net", 4) || !c.Closed() {
			t.Fatalf("expired session: %+v", m.Peers())
		}
		if err = s.send(outboundRequest(host, "example.net"), false); !errors.Is(err, ErrLeaseExpired) {
			t.Fatalf("queued write: %v", err)
		}
		if _, err = s.handlerConn.Write([]byte{1}); !errors.Is(err, ErrLeaseExpired) {
			t.Fatalf("handler write: %v", err)
		}
	})
}

func TestTypedEndpointDowngrade(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		addr := diam.Address{Host: "remote.example.net"}
		ep, err := diam.NewTLS(addr, diam.X509Config{Identity: diam.CertificateSource{Certificate: renewalScriptCertificate(t)}, TrustRoots: x509.NewCertPool()})
		if err != nil {
			t.Fatal(err)
		}
		weaker, err := diam.NewTLS(addr, diam.X509Config{Authentication: diam.AllowServerAuthenticationOnly})
		if err != nil {
			t.Fatal(err)
		}
		var attempts []diam.Transport
		m, err := New(Config{Settings: testSettings("local.example.net"), Dial: func(_ context.Context, e Endpoint) (net.Conn, error) {
			attempts = append(attempts, e.Endpoint.Transport())
			return nil, diam.ErrUnauthorizedPeer
		}})
		if err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)
		if err = m.AddPeer(PeerConfig{Host: "remote.example.net", Endpoints: []Endpoint{{Endpoint: ep}, {Endpoint: weaker}, {Address: "remote.example.net:3868"}}, NoAutoReconnect: true}); err != nil {
			t.Fatal(err)
		}
		if err = m.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if len(attempts) != 1 || attempts[0] != diam.TLSOverTCP || m.Peers()[0].Eligible {
			t.Fatalf("attempts=%v peers=%+v", attempts, m.Peers())
		}
	})
}

func TestExternalIPsecFloorPreventsUnprotectedDowngrade(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		addr := diam.Address{Host: "remote.example.net"}
		ipsecEP, err := diam.NewTCP(addr, diam.ExternalIPsec)
		if err != nil {
			t.Fatal(err)
		}
		devEP, err := diam.NewTCP(addr, diam.AllowUnprotectedDevelopment)
		if err != nil {
			t.Fatal(err)
		}
		var dialed []diam.ExternalProtection
		m, err := New(Config{Settings: testSettings("local.example.net"), Dial: func(_ context.Context, e Endpoint) (net.Conn, error) {
			dialed = append(dialed, e.Endpoint.Protection())
			return nil, diam.ErrUnauthorizedPeer
		}})
		if err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)
		const host = "remote.example.net"
		if err = m.AddPeer(PeerConfig{Host: host, Endpoints: []Endpoint{{Endpoint: ipsecEP}, {Endpoint: devEP}}, NoAutoReconnect: true}); err != nil {
			t.Fatal(err)
		}
		if err = m.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if len(dialed) != 1 || dialed[0] != diam.ExternalIPsec {
			t.Fatalf("dialed=%v, want only ExternalIPsec", dialed)
		}
		// An unprotected inbound connection must also be rejected against an ExternalIPsec floor.
		c := &securedPeerConn{newFakeConn(m.dictionary()), diam.SecurityState{Kind: diam.SecurityNone}}
		cleanup := m.HandleAccept(c)
		defer cleanup()
		cer, err := base.BuildCER(m.dictionary(), testBase(host))
		if err != nil {
			t.Fatal(err)
		}
		m.ServeDIAM(c, cer)
		synctest.Wait()
		if m.Peers()[0].Eligible || !c.Closed() {
			t.Fatalf("unprotected inbound accepted under ExternalIPsec floor: %+v closed=%v", m.Peers(), c.Closed())
		}
	})
}

func TestDiscoveredCertificateExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, err := New(Config{Settings: testSettings("local.example.net")})
		if err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)
		if err = m.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		spec := discoverySpec()
		spec.ExpiresAt = time.Now().Add(2 * time.Second)
		type acquisition struct {
			lease *Lease
			err   error
		}
		result := make(chan acquisition, 1)
		go func() { l, e := m.AcquireDiscovered(t.Context(), spec); result <- acquisition{l, e} }()
		synctest.Wait()
		expiry := time.Now().Add(time.Second)
		c := &securedPeerConn{newFakeConn(m.dictionary()), diam.SecurityState{Kind: diam.SecurityDTLS, HandshakeComplete: true, PeerVerified: true, MutualAuth: true, ValidUntil: expiry}}
		cleanup := m.HandleAccept(c)
		defer cleanup()
		s := m.getSession(c)
		cer, err := base.BuildCER(m.dictionary(), testBase(string(spec.Peer.Host)))
		if err != nil {
			t.Fatal(err)
		}
		m.ServeDIAM(c, cer)
		acquired := <-result
		if acquired.err != nil {
			t.Fatal(acquired.err)
		}
		renewed := spec
		renewed.ExpiresAt = time.Now().Add(time.Hour)
		if err = acquired.lease.Refresh(t.Context(), renewed); err != nil {
			t.Fatal(err)
		}
		if !acquired.lease.ExpiresAt().Equal(expiry) || !m.HasRoute(spec.Realm, 4) || !m.Peers()[0].SecurityValidUntil.Equal(expiry) {
			t.Fatalf("renewed lease: %+v", m.Peers())
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if m.HasRoute(spec.Realm, 4) || !c.Closed() {
			t.Fatalf("expired lease: %+v", m.Peers())
		}
		if err = s.send(outboundRequest(string(spec.Peer.Host), string(spec.Realm)), false); !errors.Is(err, ErrLeaseExpired) {
			t.Fatalf("expired write: %v", err)
		}
	})
}
