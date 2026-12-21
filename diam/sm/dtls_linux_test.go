//go:build linux

package sm

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/diamtest"
)

func TestDTLSClientServer(t *testing.T) {
	if _, err := os.Stat("/.dockerenv"); err != nil && os.Getenv("DTLSSCTP_KERNEL") != "1" {
		t.Skip("requires Linux Docker with SCTP-AUTH")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	ips := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	addr := diam.Address{Family: diam.IPv4Only, RemoteAddrs: ips, LocalAddrs: ips, Port: 25869}
	opts := diam.SCTPOptions{}
	opts.InitMsg.OutStreams, opts.InitMsg.MaxInStreams = 4, 4
	endpoint := func(x diam.X509Config) diam.Endpoint {
		ep, err := diam.NewDTLSSCTP(addr, opts, diam.DTLSSCTPConfig{X509: x, HandshakeTimeout: 4 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		return ep
	}
	x := endpointCredentials(t)
	cli := newLivenessClient(t)
	cli.RetransmitInterval = 3 * time.Second
	cli.WatchdogStream = 2
	cli.WatchdogInterval = 250 * time.Millisecond
	cli.InbandSecurityID = 1
	cli.AuthApplicationID = []*diam.AVP{diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4))}
	answers := make(chan *diam.Message, 4)
	cli.Handler.HandleIdx(diam.CommandIndex{AppID: 4, Code: 272}, diam.HandlerFunc(func(_ diam.Conn, m *diam.Message) { answers <- m }))
	dwa := make(chan struct{}, 1)
	cli.OnWatchdogEvent = func(e WatchdogEvent) {
		if e == WatchdogAnswerReceived {
			select {
			case dwa <- struct{}{}:
			default:
			}
		}
	}
	cfg := cloneTestSettings(serverSettings, cli.Dict)
	var cer, cea atomic.Int32
	cfg.OnCER = func(c diam.Conn, m *diam.Message) {
		cer.Add(1)
		tc, ok := diam.ConnAs[diam.TransportConn](c)
		if !ok || !tc.Security().MutualAuth || !tc.Security().PeerVerified || !tc.Security().SupportsInbandSecurityID(1) || !hasDTLSCapability(m) || m.TransportInfo().PPID != diam.DiameterDTLSSCTPPPID {
			t.Error("CER before verified DTLS or missing capability")
		}
	}
	cfg.OnCEA = func(_ diam.Conn, m *diam.Message) {
		if hasDTLSCapability(m) {
			cea.Add(1)
		}
	}
	dwr := make(chan diam.MessageInfo, 1)
	cfg.OnDWR = func(_ diam.Conn, m *diam.Message) {
		select {
		case dwr <- m.TransportInfo():
		default:
		}
	}
	machine := mustNewStateMachine(t, cfg)
	requests := make(chan int, 4)
	machine.HandleIdx(diam.CommandIndex{AppID: 4, Code: 272, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		requests <- m.Len()
		if m.MessageStream() != 3 || m.TransportInfo().PPID != diam.DiameterDTLSSCTPPPID {
			t.Errorf("request transport: %+v", m.TransportInfo())
		}
		a := m.Answer(diam.Success)
		a.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, cfg.OriginHost))
		a.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, cfg.OriginRealm))
		if _, err := a.WriteToContext(ctx, c); err != nil {
			t.Error(err)
		}
	}))
	srv, err := diamtest.NewEndpointServer(endpoint(x), machine, cli.Dict)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	missing, untrusted := x, x
	missing.Authentication = diam.AllowServerAuthenticationOnly
	missing.Identity = diam.CertificateSource{}
	untrusted.Identity = endpointCredentials(t).Identity
	for _, bad := range []diam.X509Config{missing, untrusted} {
		if c, err := cli.DialEndpoint(ctx, endpoint(bad)); c != nil || err == nil || ctx.Err() != nil || cer.Load() != 0 || cea.Load() != 0 {
			t.Fatalf("invalid client reached CER or timed out: %v", err)
		}
	}
	c, err := cli.DialEndpoint(ctx, endpoint(x))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tc := mustConnAs[diam.TransportConn](t, c)
	if !tc.Security().MutualAuth || !tc.Security().SCTPAuthActive || tc.Streams().Outbound != 4 || cer.Load() != 1 || cea.Load() != 1 {
		t.Fatal("missing DTLS handshake or capabilities")
	}
	// RFC 6083 §§1.1, 3.2 and RFC 6733 §3 (verified erratum 3805), including header and padding.
	for _, size := range []int{16380, 16384, 16388, 128} {
		m := diam.NewRequest(272, 4, cli.Dict)
		m.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, clientSettings.OriginHost))
		m.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, clientSettings.OriginRealm))
		m.AddAVP(diam.NewAVP(avp.UserName, 0, 0, datatype.UTF8String(make([]byte, size-m.Len()-8))))
		n, err := m.WriteWithOptions(ctx, c, diam.SendOptions{Explicit: true, Stream: 3})
		if size > diam.MaxDTLSSCTPMessageBytes {
			var we *diam.WriteError
			if n != 0 || !errors.Is(err, diam.ErrMessageTooLarge) || !errors.As(err, &we) || we.Delivery != diam.NotSent || c.Closed() {
				t.Fatal(n, err)
			}
			continue
		}
		if n != size || err != nil {
			t.Fatal(n, err)
		}
		select {
		case a := <-answers:
			if a.Header.HopByHopID != m.Header.HopByHopID || protocolAnswerCode(a) != diam.Success || <-requests != size {
				t.Fatal(a.Header)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	select {
	case info := <-dwr:
		if info.Stream != 2 || info.PPID != diam.DiameterDTLSSCTPPPID {
			t.Fatal(info)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case <-dwa:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := cli.Handler.Disconnect(c, DisconnectRebooting, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := srv.CloseContext(ctx); err != nil {
		t.Fatal(err)
	}
}
