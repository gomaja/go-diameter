//go:build linux

package diam

import (
	"testing"

	"github.com/gomaja/go-sctp"
)

func TestEndpointSCTPSockets(t *testing.T) {
	l, err := Listen("sctp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("SCTP unavailable: %v", err)
	}
	defer func() { _ = l.Close() }()
	a, err := ParseAddress(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ep, err := NewSCTP(a, SCTPOptions{InitMsg: sctp.InitMsg{OutStreams: 4, MaxInStreams: 4}, PartialDeliveryPoint: 4096}, ExternalIPsec)
	if err != nil {
		t.Fatal(err)
	}
	testEndpointSocket(t, l, ep)
}
