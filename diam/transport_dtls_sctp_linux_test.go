//go:build linux

package diam

import (
	"context"
	"crypto/x509"
	"errors"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	dtlssctp "github.com/gomaja/go-dtls-sctp"
	"github.com/gomaja/go-sctp"
)

// Run in a Linux Docker namespace with SCTP and SCTP-AUTH enabled.
func TestDTLSKernel(t *testing.T) {
	if _, err := os.Stat("/.dockerenv"); err != nil && os.Getenv("DTLSSCTP_KERNEL") != "1" {
		t.Skip("run in Linux Docker with DTLSSCTP_KERNEL=1")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	r := testRuntime(t, ServerLimits{}, Timeouts{})
	x := endpointIdentity(t)
	var authorized atomic.Int32
	x.AuthorizePeer = func(_ context.Context, s SecurityState) error {
		if !s.MutualAuth || s.VerifyPeerName("peer.test") != nil {
			return ErrUnauthorizedPeer
		}
		authorized.Add(1)
		return nil
	}
	opts := SCTPOptions{InitMsg: sctp.InitMsg{OutStreams: 4, MaxInStreams: 4}}
	addr := Address{RemoteAddrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Family: IPv4Only}
	endpoint := func(x X509Config) Endpoint {
		ep, err := NewDTLSSCTP(addr, opts, DTLSSCTPConfig{X509: x, RequirePeerForwardTSNAuth: true, HandshakeTimeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		return ep
	}
	listen := endpoint(x)
	// Ask the kernel for an ephemeral test port instead of reserving 5868.
	listen.address.Port = 0
	accepted := make(chan Conn, 2)
	frames := make(chan *Message, 4)
	srv := &Server{Runtime: r, OnNewConnection: func(c Conn) { accepted <- c }, Handler: HandlerFunc(func(_ Conn, m *Message) { frames <- m })}
	client := &Server{Runtime: r}
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServeEndpoint(ctx, listen) }()
	for addr.Port == 0 {
		srv.mu.Lock()
		for l := range srv.listeners {
			addr.Port = l.Addr().(*sctp.Addr).Port
		}
		srv.mu.Unlock()
		select {
		case err := <-done:
			t.Fatal(err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	addr.LocalAddrs = addr.RemoteAddrs
	for _, scenario := range []string{"missing cert", "untrusted CA"} {
		bad := x
		if scenario == "missing cert" {
			bad.Authentication = AllowServerAuthenticationOnly
			bad.Identity = CertificateSource{}
		} else {
			bad.TrustRoots = x509.NewCertPool()
		}
		if c, err := client.DialEndpoint(ctx, endpoint(bad)); err == nil {
			c.Close()
			t.Fatalf("accepted %s", scenario)
		}
		waitRuntime(t, r, runtimeIdle)
		if len(accepted) != 0 || len(frames) != 0 || authorized.Load() != 0 {
			t.Fatalf("published %s before authorization", scenario)
		}
	}
	c, err := client.DialEndpoint(ctx, endpoint(x))
	if err != nil {
		t.Fatal(err)
	}
	var peer Conn
	select {
	case peer = <-accepted:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	for _, side := range []Conn{peer, c} {
		tc := side.(TransportConn)
		st := tc.Security()
		if tc.Transport() != DTLSOverSCTP || !st.HandshakeComplete || st.Kind != SecurityDTLS || !st.MutualAuth || !st.PeerVerified || !st.SCTPAuthActive || st.ActiveAuthKeyID != 1 || st.ValidUntil.IsZero() || tc.Streams().Outbound != 4 {
			t.Fatal("incorrect DTLS evidence")
		}
		raw := side.Connection().(*dtlsSCTPConn)
		if local, err := raw.LocalAddrs(); err != nil || len(local) == 0 {
			t.Fatal(local, err)
		}
		if remote, err := raw.RemoteAddrs(); err != nil || len(remote) == 0 {
			t.Fatal(remote, err)
		}
		MarkAuthenticated(side)
	}
	if s := r.Stats(); s.ActiveConnections != 2 || s.ActiveHandshakes != 0 || s.Unauthenticated != 0 || authorized.Load() != 2 {
		t.Fatal(s)
	}
	for i, size := range []int{16380, 16384, 16388, 64} {
		opts := SendOptions{Stream: uint16(i), Explicit: true, Unordered: i != 0}
		n, err := sizedFrame(size).WriteWithOptions(ctx, c, opts)
		if size > 16384 {
			checkDTLSOversize(t, n, err)
			continue
		}
		if err != nil || n != size {
			t.Fatal(n, err)
		}
		select {
		case m := <-frames:
			if m.Len() != size || m.TransportInfo() != (MessageInfo{Stream: opts.Stream, PPID: 47, Unordered: opts.Unordered}) {
				t.Fatal(m.TransportInfo(), m.Len())
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrServerClosed) {
		t.Fatal(err)
	}
	if err := client.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	waitRuntime(t, r, runtimeIdle)
	for _, side := range []Conn{peer, c} {
		// A missing close_notify leaves a terminal ErrTruncated in the engine.
		engine := side.Connection().(*dtlsSCTPConn).dtlsConn.(*dtlssctp.Conn)
		if err := engine.CloseContext(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDTLSKernelPlaintextPeerDoesNotKillListener(t *testing.T) {
	if _, err := os.Stat("/.dockerenv"); err != nil && os.Getenv("DTLSSCTP_KERNEL") != "1" {
		t.Skip("run in Linux Docker with DTLSSCTP_KERNEL=1")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	x := endpointIdentity(t)
	opts := SCTPOptions{InitMsg: sctp.InitMsg{OutStreams: 2, MaxInStreams: 2}}
	addr := Address{RemoteAddrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Family: IPv4Only}
	listen, err := NewDTLSSCTP(addr, opts, DTLSSCTPConfig{X509: x, HandshakeTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	listen.address.Port = 0
	accepted := make(chan Conn, 2)
	srv := &Server{OnNewConnection: func(c Conn) { accepted <- c }}
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServeEndpoint(ctx, listen) }()
	for addr.Port == 0 {
		srv.mu.Lock()
		for l := range srv.listeners {
			addr.Port = l.Addr().(*sctp.Addr).Port
		}
		srv.mu.Unlock()
		select {
		case err := <-done:
			t.Fatal(err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	// Dial a raw SCTP association without SCTP-AUTH against the DTLS listener.
	plainCfg := &sctp.Config{InitMsg: sctp.InitMsg{OutStreams: 2, MaxInStreams: 2}}
	if raw, dialErr := plainCfg.Dial(ctx, "sctp4", nil, &sctp.Addr{IPs: addr.RemoteAddrs, Port: addr.Port}); dialErr == nil {
		_ = raw.Close()
	}
	// Listener must stay healthy and accept the next valid DTLS/SCTP client.
	clientEp, err := NewDTLSSCTP(addr, opts, DTLSSCTPConfig{X509: x, HandshakeTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	client := &Server{}
	c, err := client.DialEndpoint(ctx, clientEp)
	if err != nil {
		t.Fatalf("listener failed after plaintext peer attempt: %v", err)
	}
	defer c.Close()
	select {
	case peer := <-accepted:
		defer peer.Close()
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrServerClosed) {
		t.Fatal(err)
	}
}
