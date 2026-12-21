//go:build linux

package diamtest

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
)

func TestDTLSEndpointServer(t *testing.T) {
	if _, err := os.Stat("/.dockerenv"); err != nil && os.Getenv("DTLSSCTP_KERNEL") != "1" {
		t.Skip("requires Linux Docker with SCTP-AUTH")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ips := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	addr := diam.Address{Family: diam.IPv4Only, RemoteAddrs: ips, LocalAddrs: ips, Port: 25868}
	ep, err := diam.NewDTLSSCTP(addr, diam.SCTPOptions{}, diam.DTLSSCTPConfig{X509: testDTLSCredentials(t)})
	if err != nil {
		t.Fatal(err)
	}
	received := make(chan diam.MessageInfo, 1)
	srv, err := NewEndpointServer(ep, diam.HandlerFunc(func(_ diam.Conn, m *diam.Message) { received <- m.TransportInfo() }), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if srv.Addr != "127.0.0.1:25868" || srv.Network != "sctp4" {
		t.Fatal(srv.Addr, srv.Network)
	}
	client := new(diam.Server)
	defer func() { _ = client.Close() }()
	c, err := client.DialEndpoint(ctx, ep)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := diam.NewRequest(diam.DeviceWatchdog, 0, nil).WriteToContext(ctx, c); err != nil {
		t.Fatal(err)
	}
	select {
	case info := <-received:
		if info.PPID != diam.DiameterDTLSSCTPPPID {
			t.Fatal(info)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := srv.CloseContext(ctx); err != nil {
		t.Fatal(err)
	}
}
