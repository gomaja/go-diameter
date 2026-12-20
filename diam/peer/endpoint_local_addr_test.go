package peer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-sctp"
)

func TestEndpointLocalAddr(t *testing.T) {
	for _, network := range []string{"", "tcp", "tcp4", "tcp6", "sctp", "sctp4", "sctp6"} {
		addr, err := endpointLocalAddr(Endpoint{Network: network})
		if err != nil || addr != nil {
			t.Errorf("%q default = %#v, %v", network, addr, err)
		}
	}
	for _, tc := range []struct{ network, local, want string }{
		{"", ":0", ":0"}, {"tcp", ":3868", ":3868"}, {"tcp", "127.0.0.1:", "127.0.0.1:0"},
		{"tcp", "[::1]:65535", "[::1]:65535"}, {"tcp4", "[::ffff:127.0.0.1]:0", "127.0.0.1:0"},
		{"tcp6", "[fe80::1%en0]:0", "[fe80::1%en0]:0"}, {"tcp6", ":0", ":0"},
		{"sctp4", ":3868", ":3868"}, {"sctp6", ":", ":0"},
		{"sctp4", "[::ffff:127.0.0.1]/127.0.0.2:", "127.0.0.1/127.0.0.2:0"},
		{"sctp6", "[fe80::1%en0]/[::1]:0", "[fe80::1%en0]/[::1]:0"},
		{"sctp", "127.0.0.1/[::1]/127.0.0.2:65535", "127.0.0.1/[::1]/127.0.0.2:65535"},
	} {
		e := Endpoint{Network: tc.network, Address: "remote:3868", LocalAddr: tc.local}
		if err := validateEndpoint(e); err != nil {
			t.Errorf("%+v: %v", e, err)
			continue
		}
		addr, err := endpointLocalAddr(e)
		if err != nil || addr.String() != tc.want {
			t.Errorf("%+v: got %v, %v, want %s", e, addr, err, tc.want)
		}
		_, tcp := addr.(*net.TCPAddr)
		_, multi := addr.(*sctp.Addr)
		if tcp == multi || multi != strings.HasPrefix(tc.network, "sctp") {
			t.Errorf("%+v: unexpected type %T", e, addr)
		}
	}
	for network, locals := range map[string][]string{
		"udp": {""}, "": {"localhost:0", "127.0.0.1", "127.0.0.1:65536", ":-1", ":+1", ":abc", ": 1", ":1 ", "::1:0"},
		"tcp":  {"127.0.0.1/127.0.0.2:0", "[::1%lo]:0", "127.0.0.1%en0:0", "[fe80::1%]:0"},
		"tcp4": {"[::1]:0", "[::ffff:127.0.0.1%lo]:0", "[::ffff:169.254.1.1%lo]:0"},
		"tcp6": {"127.0.0.1:0", "[::ffff:127.0.0.1]:0"},
		"sctp": {"localhost/127.0.0.1:0", "127.0.0.1:100/127.0.0.2:200", "127.0.0.1:100/127.0.0.2:100",
			"/127.0.0.1:0", "127.0.0.1/:0", "127.0.0.1//127.0.0.2:0", "127.0.0.1/127.0.0.1:0", "[::1]/[0:0::1]:0",
			"127.0.0.1/[::ffff:127.0.0.1]:0", "0.0.0.0/127.0.0.1:0", "127.0.0.1/[::]:0", "::1/127.0.0.1:0", "[2001:db8::1%en0]:0",
			"127.0.0.1", "127.0.0.1:abc", ":65536", ":-1", ":+1", ": 1"},
		"sctp4": {"[::1]:0", "127.0.0.1/[::1]:0"},
		"sctp6": {"127.0.0.1:0", "[::1]/[::ffff:127.0.0.1]:0"},
	} {
		for _, local := range locals {
			e := Endpoint{Network: network, Address: "remote:3868", LocalAddr: local}
			if validateEndpoint(e) == nil {
				t.Errorf("accepted %+v", e)
			}
		}
	}
}

func localBindManager(t *testing.T, dial DialFunc) *Manager {
	t.Helper()
	settings := testSettings("local.example.net")
	if dial == nil {
		settings.HostIPAddresses = nil
	}
	m, err := New(Config{Settings: settings, Dial: dial})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeManager(t, m, nil) })
	return m
}

func acceptLocalBind(t *testing.T, m *Manager, l net.Listener, endpoints ...Endpoint) net.Conn {
	t.Helper()
	if err := m.AddPeer(PeerConfig{Host: "remote.example.net", Endpoints: endpoints, NoAutoReconnect: true}); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := l.(interface{ SetDeadline(time.Time) error }).SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestEndpointLocalAddrTCP(t *testing.T) {
	for _, tc := range []struct {
		network, ip           string
		fixed, secure, rotate bool
	}{
		{"", "127.0.0.1", false, false, false},
		{"tcp", "127.0.0.1", false, false, false}, {"tcp", "127.0.0.1", true, false, false},
		{"tcp4", "127.0.0.1", false, false, false}, {"tcp4", "127.0.0.1", true, false, false},
		{"tcp6", "::1", false, false, false}, {"tcp6", "::1", true, false, false},
		{"tcp", "127.0.0.1", true, true, false}, {"tcp4", "127.0.0.1", true, false, true},
	} {
		name := tc.network
		if name == "" {
			name = "default"
		}
		if tc.fixed {
			name += "/fixed"
		} else {
			name += "/ephemeral"
		}
		if tc.secure {
			name += "/tls"
		}
		if tc.rotate {
			name += "/rotation"
		}
		t.Run(name, func(t *testing.T) {
			network := tc.network
			if network == "" {
				network = "tcp"
			}
			local := net.JoinHostPort(tc.ip, "0")
			l, err := net.Listen(network, local)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = l.Close() }()
			if tc.fixed {
				reserve, err := net.Listen(network, local)
				if err != nil {
					t.Fatal(err)
				}
				local = reserve.Addr().String()
				if err := reserve.Close(); err != nil {
					t.Fatal(err)
				}
			}
			e := Endpoint{Network: tc.network, Address: l.Addr().String(), LocalAddr: local}
			var cert tls.Certificate
			if tc.secure {
				cert = renewalScriptCertificate(t)
				leaf, err := x509.ParseCertificate(cert.Certificate[0])
				if err != nil {
					t.Fatal(err)
				}
				roots := x509.NewCertPool()
				roots.AddCert(leaf)
				e.TLSConfig = &tls.Config{ServerName: "scripted.example.net", RootCAs: roots, MinVersion: tls.VersionTLS12}
			}
			endpoints := []Endpoint{e}
			if tc.rotate {
				bad := e
				bad.LocalAddr = "192.0.2.123:0"
				endpoints = []Endpoint{bad, e}
			}
			c := acceptLocalBind(t, localBindManager(t, nil), l, endpoints...)
			if tc.secure {
				server := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				if err := server.HandshakeContext(ctx); err != nil {
					t.Fatal(err)
				}
				c = server
			}
			got := c.RemoteAddr().(*net.TCPAddr).AddrPort()
			want := netip.MustParseAddrPort(local)
			if got.Addr().Unmap() != want.Addr() || got.Port() == 0 || tc.fixed && got.Port() != want.Port() {
				t.Fatalf("source %v, configured %v", got, want)
			}
			if cer := read(t, c); cer.Header.CommandCode != diam.CapabilitiesExchange {
				t.Fatal(cer.Header)
			}
		})
	}
}

func TestEndpointLocalAddrCustomDial(t *testing.T) {
	client, remote := net.Pipe()
	defer func() { _ = remote.Close() }()
	received := make(chan Endpoint, 1)
	m := localBindManager(t, func(_ context.Context, e Endpoint) (net.Conn, error) {
		received <- e
		return client, nil
	})
	spec := discoverySpec()
	spec.Peer.Endpoints = []Endpoint{{Address: "ignored:3868", LocalAddr: "localhost:0"}}
	if err := m.AddPeer(spec.Peer); err == nil {
		t.Fatal("AddPeer accepted a hostname")
	}
	if _, err := m.AcquireDiscovered(t.Context(), spec); err == nil || errors.Is(err, ErrManagerNotRunning) {
		t.Fatalf("discovery validation: %v", err)
	}
	e := Endpoint{Address: "ignored:3868", LocalAddr: "192.0.2.123:"}
	if err := m.AddPeer(PeerConfig{Host: spec.Peer.Host, Endpoints: []Endpoint{e}, NoAutoReconnect: true}); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	read(t, remote)
	if got := <-received; !reflect.DeepEqual(got, e) {
		t.Fatalf("hook received %+v, want %+v", got, e)
	}
}

func TestEndpointLocalAddrRefresh(t *testing.T) {
	m, spec := discoveryPair(t, nil, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	spec.Peer.Endpoints[0].LocalAddr = "127.0.0.1:0"
	lease, err := m.AcquireDiscovered(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.ExpiresAt = spec.ExpiresAt.Add(time.Minute)
	if err := lease.Refresh(ctx, spec); err != nil {
		t.Fatal(err)
	}
	before := lease.ExpiresAt()
	spec.ExpiresAt = spec.ExpiresAt.Add(time.Minute)
	spec.Peer.Endpoints[0].LocalAddr = "127.0.0.1:"
	if err := lease.Refresh(ctx, spec); !errors.Is(err, ErrDiscoveryChanged) {
		t.Fatalf("changed binding: %v", err)
	}
	if !lease.ExpiresAt().Equal(before) || !m.HasRoute(spec.Realm, 4) {
		t.Fatal("changed binding modified lease")
	}
	spec.Peer.Endpoints[0].LocalAddr = "127.0.0.1:0"
	if err := lease.Refresh(ctx, spec); err != nil {
		t.Fatal(err)
	}
}
