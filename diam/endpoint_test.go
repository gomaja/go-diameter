package diam

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestEndpointProfiles(t *testing.T) {
	for _, tc := range []struct {
		k       Transport
		port    uint16
		ppid    uint32
		network string
	}{
		{TCP, 3868, 0, "tcp"}, {TLSOverTCP, 5868, 0, "tcp"}, {SCTP, 3868, 46, "sctp"}, {DTLSOverSCTP, 5868, 47, "sctp"},
	} {
		k := tc.k
		if k.DefaultPort() != tc.port || k.PPID() != tc.ppid || k.IsSecure() != (tc.port == 5868) || k.IsSCTP() != (tc.ppid > 0) || AnyFamily.Network(k) != tc.network || IPv4Only.Network(k) != tc.network+"4" || IPv6Only.Network(k) != tc.network+"6" {
			t.Fatal(k)
		}
	}
	if (Endpoint{}).Valid() || TransportInvalid.DefaultPort() != 0 || AddressFamily(99).Network(TCP) != "" {
		t.Fatal("invalid transport")
	}
	a := Address{Host: "localhost"}
	for _, p := range []ExternalProtection{ExternalProtectionInvalid, 99} {
		if _, err := NewTCP(a, p); !errors.Is(err, ErrInvalidEndpoint) {
			t.Fatal(err)
		}
		if _, err := NewSCTP(a, SCTPOptions{}, p); !errors.Is(err, ErrInvalidEndpoint) {
			t.Fatal(err)
		}
	}
	for _, bad := range []Address{{}, {Host: "a:123"}, {Host: "bad name"}, {Host: "::1", Family: IPv4Only}, {Host: "127.0.0.1", Family: IPv6Only}, {Host: "a", Family: 5}, {Host: "a", RemoteAddrs: []netip.Addr{netip.IPv4Unspecified()}}, {Host: "a", LocalAddrs: []netip.Addr{{}}}, {Host: "a", ReferenceName: "bad/name"}} {
		if _, err := NewTCP(bad, ExternalIPsec); !errors.Is(err, ErrInvalidEndpoint) {
			t.Errorf("accepted %+v", bad)
		}
	}
	if _, err := NewSCTP(a, SCTPOptions{PartialDeliveryPoint: -1}, ExternalIPsec); err == nil {
		t.Fatal("negative delivery point")
	}
}
func TestEndpointAddresses(t *testing.T) {
	for _, bad := range []string{"", ":4", "host", "host:65536", "host:-1", "a/b:4", "127.0.0.1/:4", "[::x]:4", "::1:3"} {
		if _, err := ParseAddress(bad); !errors.Is(err, ErrInvalidEndpoint) {
			t.Errorf("accepted %q", bad)
		}
	}
	v6, err := ParseAddress("[fe80::1%en0]:123")
	if err != nil || v6.Host != "fe80::1%en0" || v6.Port != 123 {
		t.Fatal(v6, err)
	}
	a, err := ParseAddress("[fe80::1%en0]/127.0.0.1:0")
	if err != nil || len(a.RemoteAddrs) != 2 || a.RemoteAddrs[0].Zone() != "en0" {
		t.Fatal(a, err)
	}
	if _, err = NewTCP(a, ExternalIPsec); err == nil {
		t.Fatal("TCP multihoming")
	}
	a.LocalAddrs = []netip.Addr{netip.MustParseAddr("127.0.0.2")}
	o := SCTPOptions{Config: &SCTPConfig{NoDelay: new(true)}}
	e, err := NewSCTP(a, o, ExternalIPsec)
	if err != nil {
		t.Fatal(err)
	}
	a.RemoteAddrs[0], a.RemoteAddrs[1] = a.RemoteAddrs[1], a.RemoteAddrs[0]
	other, err := NewSCTP(a, o, ExternalIPsec)
	if err != nil || !e.EqualPolicy(other) {
		t.Fatal(err)
	}
	*o.Config.NoDelay = false
	changed, _ := NewSCTP(a, o, ExternalIPsec)
	a.LocalAddrs[0] = netip.Addr{}
	e.Address().RemoteAddrs[0] = netip.Addr{}
	*e.SCTPOptions().Config.NoDelay = false
	if !e.EqualPolicy(other) || e.EqualPolicy(changed) || !e.Address().LocalAddrs[0].IsValid() || !*e.SCTPOptions().Config.NoDelay || e.Address().Port != 3868 {
		t.Fatal("policy changed")
	}
}
func TestEndpointTLSValidation(t *testing.T) {
	a := Address{Host: "localhost"}
	x := endpointIdentity(t)
	for _, bad := range []X509Config{{}, {TrustRoots: x.TrustRoots}, {Identity: x.Identity}, {Authentication: 9}, {Authentication: AllowServerAuthenticationOnly, MinVersion: tls.VersionTLS11}, {Authentication: AllowServerAuthenticationOnly, CipherSuites: []uint16{0}}, {Authentication: AllowServerAuthenticationOnly, TLSConfig: &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return nil, nil }}}} {
		if _, err := NewTLS(a, bad); !errors.Is(err, ErrInvalidEndpoint) {
			t.Fatal(err)
		}
		if _, err := NewDTLSSCTP(a, SCTPOptions{}, DTLSSCTPConfig{X509: bad}); !errors.Is(err, ErrInvalidEndpoint) {
			t.Fatal(err)
		}
	}
	if _, err := NewDTLSSCTP(a, SCTPOptions{}, DTLSSCTPConfig{X509: x, HandshakeTimeout: -time.Second}); err == nil {
		t.Fatal("negative timeout")
	}
	ep, err := NewTLS(a, x)
	if err != nil || ep.Address().Port != 5868 {
		t.Fatal(err)
	}
	x.TrustRoots = x.TrustRoots.Clone()
	same, err := NewTLS(a, x)
	if err != nil || !ep.EqualPolicy(same) {
		t.Fatal("static credentials", err)
	}
	x.TrustRoots = x509.NewCertPool()
	different, _ := NewTLS(a, x)
	if ep.EqualPolicy(different) {
		t.Fatal("different roots")
	}
	if _, err = NewTLS(a, X509Config{Authentication: AllowServerAuthenticationOnly}); err != nil {
		t.Fatal(err)
	}
}

func TestEndpointOptionBounds(t *testing.T) {
	a := Address{Host: "localhost"}
	for _, cfg := range []*SCTPConfig{{ReadBuffer: new(0)}, {WriteBuffer: new(-1)}, {CloseTimeout: -time.Second}} {
		if _, err := NewSCTP(a, SCTPOptions{Config: cfg}, ExternalIPsec); !errors.Is(err, ErrInvalidEndpoint) {
			t.Fatal(err)
		}
	}
	x := endpointIdentity(t)
	x.Identity.Certificate.PrivateKey = endpointIdentity(t).Identity.Certificate.PrivateKey
	if _, err := NewTLS(a, x); !errors.Is(err, ErrInvalidEndpoint) {
		t.Fatal("mismatched key")
	}
	x = endpointIdentity(t)
	x.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.NoClientCert}
	ep, err := NewTLS(a, x)
	if err != nil {
		t.Fatal(err)
	}
	x.TLSConfig.MinVersion = tls.VersionTLS12
	if ep.security.X509.MinVersion != tls.VersionTLS13 {
		t.Fatal("mutable TLS config")
	}
}
