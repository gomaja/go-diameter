//go:build linux && !386

package diam

import (
	"context"
	"fmt"
	"testing"

	"github.com/gomaja/go-diameter/diam/internal/testutil"
	"github.com/gomaja/go-sctp"
)

// A supplied association's policy wins over Server's setting and is unchanged
// by NewSCTPConn, which cannot renegotiate an established association.
func TestSCTPPartialReliabilitySuppliedListener(t *testing.T) {
	requirePRSCTPDefault(t)
	for _, offer := range []bool{false, true} {
		for _, peerOffer := range []bool{false, true} {
			t.Run(fmt.Sprintf("listener=%t/peer=%t", offer, peerOffer), func(t *testing.T) {
				ra, err := sctp.ResolveAddr("sctp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				listener, err := (&sctp.Config{PartialReliability: &offer}).Listen("sctp4", ra)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = listener.Close() })
				srv := &Server{SCTPPartialReliability: !offer}
				_, accepted := startPRSCTPServer(t, srv, func() error { return srv.Serve(listener) })
				ctx, cancel := context.WithTimeout(context.Background(), testutil.SCTPTimeout)
				defer cancel()
				peer, err := (&sctp.Config{PartialReliability: &peerOffer}).Dial(ctx, "sctp4", nil, listener.Addr().(*sctp.Addr))
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = peer.Close() }()
				select {
				case c := <-accepted:
					defer c.Close()
					local := rawPRSCTPConn(c.Connection())
					wantPRSCTP(t, local, peer, offer, peerOffer)
					if _, err := NewSCTPConn(local); err != nil {
						t.Fatal(err)
					}
					wantPRSCTP(t, local, peer, offer, peerOffer)
				case <-ctx.Done():
					t.Fatal("association was not accepted")
				}
			})
		}
	}
}
