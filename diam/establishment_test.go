package diam

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testTLSEndpoint(t *testing.T, a Address, x X509Config) Endpoint {
	t.Helper()
	ep, err := NewTLS(a, x)
	if err != nil {
		t.Fatal(err)
	}
	return ep
}

// A relay in each direction lets a TLS alert cross a handshake flight
// without deadlocking two synchronous net.Pipe writers.
func handshakePipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	l, a := net.Pipe()
	b, r := net.Pipe()
	var wg sync.WaitGroup
	relay := func(dst, src net.Conn) { _, _ = io.Copy(dst, src); _ = dst.Close() }
	wg.Go(func() { relay(a, b) })
	wg.Go(func() { relay(b, a) })
	t.Cleanup(func() { _ = l.Close(); _ = r.Close(); _ = a.Close(); _ = b.Close(); wg.Wait() })
	return l, r
}

// Use a pipe to exercise the handshake and evidence gates independently of
// the kernel TCP dialer. Both sides run the same establishment code as Serve.
func TestEndpointHandshake(t *testing.T) {
	for _, scenario := range []string{"mutual", "callbacks", "server only", "no request", "missing client", "wrong name", "untrusted", "denied", "supplied"} {
		t.Run(scenario, func(t *testing.T) {
			x := endpointIdentity(t)
			client, server := x, x
			var authorized atomic.Bool
			switch scenario {
			case "callbacks":
				cert := x.Identity.Certificate
				client.Identity = CertificateSource{GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil }}
				server.Identity = CertificateSource{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }}
			case "server only":
				client.Authentication = AllowServerAuthenticationOnly
				server.Authentication = AllowServerAuthenticationOnly
			case "no request":
				server.Authentication = AllowServerAuthenticationOnly
			case "missing client":
				client.Authentication = AllowServerAuthenticationOnly
			case "wrong name":
				client.ReferenceName = "another.test"
			case "untrusted":
				client.TrustRoots = x509.NewCertPool()
			case "denied":
				client.AuthorizePeer = func(_ context.Context, s SecurityState) error {
					authorized.Store(s.MutualAuth)
					return errors.New("policy")
				}
			}
			a := Address{Host: "127.0.0.1"}
			ce, se := testTLSEndpoint(t, a, client), testTLSEndpoint(t, a, server)
			left, right := handshakePipe(t)
			makeSide := func(ep Endpoint, raw net.Conn, role Role) *conn {
				ev := new(tlsEvidence)
				tc := ep.wrapTLS(raw, role, ev)
				c := (&Server{}).newConn(tc)
				c.owner.pendingTLS = &tlsSetup{policy: &ep, role: role, evidence: ev}
				return c
			}
			cl, sv := makeSide(ce, left, RoleClient), makeSide(se, right, RoleServer)
			if scenario == "supplied" {
				cl.owner.pendingTLS.evidence = &tlsEvidence{supplied: true}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := sv.establish(ctx)
				if err != nil {
					_ = right.Close()
				}
				done <- err
			}()
			_, err := cl.establish(ctx)
			if err != nil {
				_ = left.Close()
			}
			serverErr := <-done
			if ctx.Err() != nil {
				t.Fatalf("handshake stalled: %v / %v", err, serverErr)
			}
			switch scenario {
			case "mutual", "callbacks":
				if err != nil || serverErr != nil || !cl.Security().MutualAuth || !sv.Security().MutualAuth || cl.Security().ValidUntil.IsZero() {
					t.Fatalf("client %v server %v", err, serverErr)
				}
			case "supplied":
				if len(presentedChain(tls.ConnectionState{}, [][]byte{{1}})) > 0 {
					if !errors.Is(err, ErrMutualAuthRequired) {
						t.Fatal(err)
					}
				} else if err != nil || serverErr != nil {
					t.Fatal(err, serverErr)
				}
			case "server only":
				if err != nil || serverErr != nil || cl.Security().MutualAuth || !cl.Security().PeerVerified {
					t.Fatal(err, serverErr)
				}
			case "missing client":
				if serverErr == nil {
					t.Fatal("server accepted anonymous client")
				}
			case "no request":
				if !errors.Is(err, ErrMutualAuthRequired) {
					t.Fatal(err)
				}
			case "denied":
				if !errors.Is(err, ErrUnauthorizedPeer) || !authorized.Load() || cl.Security().HandshakeComplete {
					t.Fatal(err)
				}
			case "wrong name":
				var mismatch x509.HostnameError
				if !errors.As(err, &mismatch) {
					t.Fatal(err)
				}
			case "untrusted":
				var unknown x509.UnknownAuthorityError
				if !errors.As(err, &unknown) {
					t.Fatal(err)
				}
			}
		})
	}
}

type ambiguousEndpointWrapper struct{ *inspectionWrapper }

func (w ambiguousEndpointWrapper) Unwrap() net.Conn { return w.Conn }

func TestEndpointAdoption(t *testing.T) {
	a := Address{Host: "localhost"}
	ep, err := NewTCP(a, AllowUnprotectedDevelopment)
	if err != nil {
		t.Fatal(err)
	}
	srv := new(Server)
	left, right := net.Pipe()
	defer func() { _ = right.Close() }()
	c, err := srv.AdoptConn(t.Context(), left, ep, RoleClient)
	if err != nil {
		t.Fatal(err)
	}
	tc, ok := ConnAs[TransportConn](c)
	if !ok || tc.Transport() != TCP || tc.Security().Protected() {
		t.Fatal("bad transport")
	}
	c.Close()
	cycle := new(inspectionWrapper)
	cycle.Conn = cycle
	var typedNil *inspectionWrapper
	deep, peer := net.Pipe()
	defer func() { _ = peer.Close(); _ = deep.Close() }()
	for range 17 {
		deep = &inspectionWrapper{deep}
	}
	for _, bad := range []net.Conn{nil, typedNil, cycle, unwrapTransport{typedNil}, deep, ambiguousEndpointWrapper{&inspectionWrapper{peer}}} {
		if _, err := srv.AdoptConn(t.Context(), bad, ep, RoleClient); !errors.Is(err, ErrInvalidEndpoint) {
			t.Fatal(err)
		}
	}
	for _, role := range []Role{0, 3, 200} {
		l, r := net.Pipe()
		_, err = srv.AdoptConn(t.Context(), l, Endpoint{}, role)
		if !errors.Is(err, ErrInvalidEndpoint) {
			t.Fatal(err)
		}
		if _, err = r.Write(nil); err == nil {
			t.Fatal("failed adoption left transport open")
		}
		_ = r.Close()
	}
	dtls, err := NewDTLSSCTP(a, SCTPOptions{}, DTLSSCTPConfig{X509: endpointIdentity(t)})
	if err != nil || !dtls.Valid() {
		t.Fatal(err)
	}
	_, dialErr := srv.DialEndpoint(t.Context(), dtls)
	l, r := net.Pipe()
	defer func() { _ = r.Close() }()
	_, adoptErr := srv.AdoptConn(t.Context(), l, dtls, RoleServer)
	for _, err = range []error{dialErr, adoptErr, srv.ListenAndServeEndpoint(t.Context(), dtls), srv.ServeEndpoint(t.Context(), nil, dtls)} {
		if !errors.Is(err, ErrDTLSSCTPUnsupported) {
			t.Fatal(err)
		}
	}
}

func TestEndpointSockets(t *testing.T) {
	for _, k := range []Transport{TCP, TLSOverTCP} {
		t.Run(k.String(), func(t *testing.T) {
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = l.Close() }()
			a, err := ParseAddress(l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			ep, err := NewTCP(a, ExternalIPsec)
			if err != nil {
				t.Fatal(err)
			}
			if k == TLSOverTCP {
				ep = testTLSEndpoint(t, a, endpointIdentity(t))
			}
			testEndpointSocket(t, l, ep)
		})
	}
}
func testEndpointSocket(t *testing.T, l net.Listener, ep Endpoint) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	accepted := make(chan Conn, 1)
	srv := &Server{OnNewConnection: func(c Conn) { accepted <- c }}
	defer func() { _ = srv.Close() }()
	done := make(chan error, 1)
	go func() { done <- srv.ServeEndpoint(ctx, l, ep) }()
	client, err := (&Server{}).DialEndpoint(ctx, ep)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	select {
	case server := <-accepted:
		for _, c := range []Conn{server, client} {
			tc, ok := ConnAs[TransportConn](c)
			if !ok || tc.Transport() != ep.Transport() || !tc.Security().Protected() || tc.Security().MutualAuth != ep.Transport().IsSecure() {
				t.Fatal("missing transport evidence")
			}
		}
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	cancel()
	if err = <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestEndpointCanceledListen(t *testing.T) {
	a := Address{Host: "127.0.0.1"}
	tcp, err := NewTCP(a, ExternalIPsec)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, ep := range []Endpoint{tcp, testTLSEndpoint(t, a, endpointIdentity(t))} {
		if err := (&Server{}).ListenAndServeEndpoint(ctx, ep); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	}
}

func TestEndpointRejectedBeforeReader(t *testing.T) {
	x := endpointIdentity(t)
	denied := make(chan struct{})
	x.AuthorizePeer = func(context.Context, SecurityState) error { close(denied); return errors.New("denied") }
	ep := testTLSEndpoint(t, Address{Host: "localhost"}, x)
	left, right := handshakePipe(t)
	var published atomic.Bool
	srv := &Server{OnNewConnection: func(Conn) { published.Store(true) }}
	ev := new(tlsEvidence)
	c := srv.newConn(ep.wrapTLS(left, RoleServer, ev))
	c.owner.pendingTLS = &tlsSetup{policy: &ep, role: RoleServer, evidence: ev}
	c.accepted = true
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	go c.serveContext(ctx)
	client := ep.wrapTLS(right, RoleClient, new(tlsEvidence))
	if err := client.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := client.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("expected closure, got %v", err)
	}
	select {
	case <-c.owner.done:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case <-denied:
	default:
		t.Fatal("authorization not called")
	}
	if published.Load() {
		t.Fatal("published before authorization")
	}
}

func TestEndpointOwnedListener(t *testing.T) {
	for _, kind := range []Transport{TCP, TLSOverTCP} {
		t.Run(kind.String(), func(t *testing.T) {
			probe, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			a, err := ParseAddress(probe.Addr().String())
			_ = probe.Close()
			if err != nil {
				t.Fatal(err)
			}
			ep, err := NewTCP(a, ExternalIPsec)
			if err != nil {
				t.Fatal(err)
			}
			if kind == TLSOverTCP {
				ep = testTLSEndpoint(t, a, endpointIdentity(t))
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			srv := new(Server)
			defer func() { _ = srv.Close() }()
			done := make(chan error, 1)
			go func() { done <- srv.ListenAndServeEndpoint(ctx, ep) }()
			for {
				srv.mu.Lock()
				ready := len(srv.listeners) > 0
				srv.mu.Unlock()
				if ready {
					break
				}
				select {
				case err := <-done:
					t.Fatal(err)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(time.Millisecond):
				}
			}
			c, err := (&Server{}).DialEndpoint(ctx, ep)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		})
	}
}

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := make(chan net.Conn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			errCh <- aerr
			return
		}
		accepted <- c
	}()
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	select {
	case aerr := <-errCh:
		t.Fatal(aerr)
	case server := <-accepted:
		t.Cleanup(func() { _ = server.Close() })
		return server, client
	}
	return nil, nil
}

func TestAdoptSuppliedTLSServerAuthOnly(t *testing.T) {
	x := endpointIdentity(t)
	roots := x.TrustRoots
	x.Authentication = AllowServerAuthenticationOnly
	x.TrustRoots = nil
	ep := testTLSEndpoint(t, Address{Host: "localhost"}, x)

	left, right := tcpPair(t)
	srvTLS := tls.Server(left, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{x.Identity.Certificate},
	})
	cliTLS := tls.Client(right, &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: "peer.test",
		RootCAs:    roots,
	})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	cliErr := make(chan error, 1)
	go func() { cliErr <- cliTLS.HandshakeContext(ctx) }()
	if err := srvTLS.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-cliErr; err != nil {
		t.Fatal(err)
	}

	srv := new(Server)
	defer func() { _ = srv.Close() }()
	c, err := srv.AdoptConn(ctx, srvTLS, ep, RoleServer)
	if len(presentedChain(srvTLS.ConnectionState(), nil)) == 0 {
		// Go 1.26 cannot prove local certificate identity on an already-completed tls.Conn.
		if !errors.Is(err, ErrMutualAuthRequired) {
			t.Fatalf("got %v, want ErrMutualAuthRequired without local cert evidence", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("AdoptConn supplied server-auth-only failed: %v", err)
	}
	defer c.Close()
	tc, ok := ConnAs[TransportConn](c)
	if !ok {
		t.Fatal("missing TransportConn")
	}
	st := tc.Security()
	if !st.HandshakeComplete || st.Kind != SecurityTLS || st.PeerVerified || st.MutualAuth {
		t.Fatalf("unexpected SecurityState: %+v", st)
	}
}

func TestAdoptServerConnInterruptedByShutdown(t *testing.T) {
	ep := testTLSEndpoint(t, Address{Host: "localhost"}, endpointIdentity(t))
	for _, method := range []string{"close", "shutdown"} {
		t.Run(method, func(t *testing.T) {
			left, right := tcpPair(t)
			defer func() { _ = right.Close() }()
			srv := &Server{TLSHandshakeTimeout: -1}
			adoptErr := make(chan error, 1)
			go func() {
				_, err := srv.AdoptConn(context.Background(), left, ep, RoleServer)
				adoptErr <- err
			}()
			deadline := time.Now().Add(2 * time.Second)
			for {
				srv.mu.Lock()
				tracked := len(srv.conns)
				srv.mu.Unlock()
				if tracked == 1 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("AdoptConn did not track server connection before handshake")
				}
				time.Sleep(time.Millisecond)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			if method == "close" {
				if err := srv.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := srv.Shutdown(ctx); err != nil {
					t.Fatalf("Shutdown blocked on stalled AdoptConn: %v", err)
				}
			}
			select {
			case err := <-adoptErr:
				if err == nil {
					t.Fatal("AdoptConn succeeded on stalled handshake")
				}
			case <-ctx.Done():
				t.Fatal("AdoptConn did not unblock after server termination")
			}
		})
	}
}
