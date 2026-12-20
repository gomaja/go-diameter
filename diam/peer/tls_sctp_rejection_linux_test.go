//go:build linux && !386

package peer

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-sctp"
)

func TestCustomDialRejectsRealSCTPForTLS(t *testing.T) {
	sctpAvailable(t)
	for _, adapt := range []bool{false, true} {
		ln, err := diam.Listen("sctp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		raw, err := (&sctp.Config{}).Dial(ctx, "sctp4", nil, ln.Addr().(*sctp.Addr))
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = raw.Abort() })
		peer, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = peer.Close() })
		m := staticManager(t, Config{Dial: func(context.Context, Endpoint) (net.Conn, error) {
			if adapt {
				return diam.NewSCTPConn(raw)
			}
			return raw, nil
		}})
		_, err = m.dialEndpoint(t.Context(), Endpoint{Network: "tcp", Address: "example.net:5868", TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}, nil, 0)
		if !errors.Is(err, diam.ErrTLSOverSCTPUnsupported) {
			t.Fatal(err)
		}
		if err := raw.SetDeadline(time.Now()); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("raw transport still open: %v", err)
		}
	}
}
