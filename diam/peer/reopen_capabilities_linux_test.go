//go:build linux

package peer

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
)

func TestReopenCapabilitiesKernel(t *testing.T) {
	if _, err := os.Stat("/.dockerenv"); err != nil && os.Getenv("DTLSSCTP_KERNEL") != "1" {
		t.Skip("requires Linux Docker with SCTP-AUTH")
	}
	for _, kind := range []diam.Transport{diam.SCTP, diam.DTLSOverSCTP} {
		t.Run(kind.String(), func(t *testing.T) {
			var identity diam.X509Config
			if kind == diam.DTLSOverSCTP {
				identity = peerDTLSIdentity(t)
			}
			ips := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
			addr := diam.Address{Family: diam.IPv4Only, RemoteAddrs: ips, LocalAddrs: ips, Port: 25879}
			endpoint := func(peer string) diam.Endpoint {
				var ep diam.Endpoint
				var err error
				if kind == diam.SCTP {
					ep, err = diam.NewSCTP(addr, diam.SCTPOptions{}, diam.AllowUnprotectedDevelopment)
				} else {
					x := identity
					x.ReferenceName = peer
					ep, err = diam.NewDTLSSCTP(addr, diam.SCTPOptions{}, diam.DTLSSCTPConfig{X509: x, HandshakeTimeout: 3 * time.Second})
				}
				if err != nil {
					t.Fatal(err)
				}
				return ep
			}
			runReopenCapabilities(t, 6*time.Second, time.Second, func(srv *diam.Server) (Endpoint, DialFunc) {
				server := endpoint("local.example.net")
				done := make(chan error, 1)
				ctx := t.Context()
				go func() { done <- srv.ListenAndServeEndpoint(ctx, server) }()
				t.Cleanup(func() {
					_ = srv.Close()
					if err := <-done; err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, diam.ErrServerClosed) {
						t.Error(err)
					}
				})
				return Endpoint{Endpoint: endpoint("a.example.net")}, nil
			})
		})
	}
}
