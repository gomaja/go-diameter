package peer

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"

	"github.com/gomaja/go-diameter/diam"
)

func TestRejectTLSOverSCTPEndpoints(t *testing.T) {
	m := staticManager(t, Config{Dial: func(context.Context, Endpoint) (net.Conn, error) { t.Fatal("called custom dialer"); return nil, nil }})
	for _, network := range []string{"sctp", " SCTP4 ", "sctp6"} {
		e := Endpoint{Network: network, Address: "host:3868", LocalAddr: "invalid", TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
		d := discoverySpec()
		d.Peer.Endpoints = []Endpoint{e}
		check := func(err error) {
			t.Helper()
			if !errors.Is(err, diam.ErrTLSOverSCTPUnsupported) {
				t.Fatalf("%s: %v", network, err)
			}
		}
		check(m.AddPeer(d.Peer))
		_, err := m.cloneDiscovery(d)
		check(err)
		_, err = m.dialEndpoint(t.Context(), e, nil, 0)
		check(err)
	}
}

func TestCustomDialRejectsSCTPForTLS(t *testing.T) {
	m := staticManager(t, Config{Dial: func(context.Context, Endpoint) (net.Conn, error) { return &diam.SCTPConn{}, nil }})
	_, err := m.dialEndpoint(t.Context(), Endpoint{Network: "tcp", Address: "example.net:5868", TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}, nil, 0)
	if !errors.Is(err, diam.ErrTLSOverSCTPUnsupported) {
		t.Fatal(err)
	}
}
