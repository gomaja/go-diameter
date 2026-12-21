package diam

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dtlssctp "github.com/gomaja/go-dtls-sctp"
	"github.com/gomaja/go-sctp"
)

func testDTLSEndpoint(t *testing.T, x X509Config) Endpoint {
	t.Helper()
	ep, err := NewDTLSSCTP(Address{Host: "127.0.0.1"}, SCTPOptions{}, DTLSSCTPConfig{X509: x})
	if err != nil {
		t.Fatal(err)
	}
	return ep
}

func TestDTLSConfiguration(t *testing.T) {
	a := Address{Host: "127.0.0.1"}
	x := endpointIdentity(t)
	d := DTLSSCTPConfig{X509: x}
	for _, o := range []SCTPOptions{{PartialReliability: true}, {Config: &SCTPConfig{PartialReliability: new(true)}}, {Config: &SCTPConfig{AllowUnspecifiedPPID: true}}, {PartialDeliveryPoint: 1024}} {
		if _, err := NewDTLSSCTP(a, o, d); !errors.Is(err, ErrInvalidEndpoint) {
			t.Fatalf("options %+v: %v", o, err)
		}
	}
	for i := range reflect.TypeFor[DTLSSCTPLimits]().NumField() {
		bad := d
		f := reflect.ValueOf(&bad.Limits).Elem().Field(i)
		if f.Kind() == reflect.Uint64 {
			f.SetUint(1)
		} else {
			f.SetInt(-1)
		}
		if _, err := NewDTLSSCTP(a, SCTPOptions{}, bad); !errors.Is(err, ErrInvalidEndpoint) {
			t.Fatalf("limits %+v: %v", bad.Limits, err)
		}
	}
	if _, err := NewDTLSSCTP(a, SCTPOptions{}, DTLSSCTPConfig{X509: X509Config{TrustRoots: x.TrustRoots}}); !errors.Is(err, ErrMutualAuthRequired) {
		t.Fatal(err)
	}
	o := SCTPOptions{InitMsg: sctp.InitMsg{OutStreams: 4, MaxInStreams: 6}, Config: &SCTPConfig{NoDelay: new(false)}}
	makeEP := func() Endpoint {
		ep, err := NewDTLSSCTP(a, o, d)
		if err != nil {
			t.Fatal(err)
		}
		return ep
	}
	ep := makeEP()
	cfg := ep.dtlsConfig(RoleClient)
	if cfg.KeyLogWriter != nil || cfg.ControlPPID != 47 || cfg.ServerName != "peer.test" || cfg.ClientAuth != dtlssctp.RequireAndVerifyClientCert || !cfg.RootCAs.Equal(x.TrustRoots) || !cfg.ClientCAs.Equal(x.TrustRoots) || cfg.InteropPolicy != dtlssctp.InteropDefault || len(cfg.Certificates) != 1 || cfg.Limits != (dtlssctp.Limits{}) || cfg.SCTP.InitMsg != o.InitMsg || *cfg.SCTP.NoDelay || !ep.EqualPolicy(makeEP()) {
		t.Fatal("incorrect default DTLS profile")
	}
	d.Limits = DTLSSCTPLimits{MaxHandshakeFragments: 47, MaxBufferedBytes: 50000, MaxPendingEpochBytes: 30000, MaxRecords: 100}
	if ep.EqualPolicy(makeEP()) {
		t.Fatal("limits omitted from policy")
	}
	d.RequirePeerForwardTSNAuth = true
	d.StrictFinishedAuthKey = true
	d.HandshakeTimeout = time.Second
	d.X509.Authentication = AllowServerAuthenticationOnly
	d.X509.Identity.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &x.Identity.Certificate, nil }
	d.X509.Identity.GetCertificate = func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if h.ServerName != "peer.test" {
			t.Error("missing SNI")
		}
		return &x.Identity.Certificate, nil
	}
	cfg = makeEP().dtlsConfig(RoleServer)
	if cfg.ClientAuth != dtlssctp.NoClientCert || cfg.HandshakeTimeout != time.Second || cfg.InteropPolicy != dtlssctp.InteropStrict || !*cfg.RequirePeerForwardTSNAuth || cfg.Limits.MaxFragments != 47 || cfg.Limits.MaxPendingBytes != 30000 || cfg.Limits.MaxRecordsPerEpoch != 100 {
		t.Fatal("DTLS overrides")
	}
	if cert, err := cfg.GetCertificate(&dtlssctp.ClientHelloInfo{ServerName: "peer.test"}); err != nil || cert == nil {
		t.Fatal(err)
	}
	if cert, err := cfg.GetClientCertificateContext(t.Context(), &tls.CertificateRequestInfo{}); err != nil || cert == nil {
		t.Fatal(err)
	}
}

type mockDTLS struct {
	st                            dtlssctp.ConnectionState
	records                       chan dtlssctp.Message
	restart                       chan struct{}
	stopped                       chan struct{}
	once                          sync.Once
	aborts, closes, reads, writes atomic.Int32
	handshake                     func(context.Context) error
	writeErr                      error
}

func mockDTLSTransport(x X509Config) (*dtlsSCTPConn, *mockDTLS) {
	leaf := x.Identity.Certificate.Leaf
	st := dtlssctp.ConnectionState{
		HandshakeComplete: true, Version: dtlssctp.VersionDTLS12, CipherSuite: tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, ServerName: "peer.test",
		PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}, ValidUntil: leaf.NotAfter.Add(-time.Minute),
		LocalCertPresented: true, MutualAuthentication: true, InStreams: 6, OutStreams: 4, ActiveAuthKeyID: 1, PeerFinishedAuthKnown: true, PeerFinishedAuthKeyID: 1,
	}
	m := &mockDTLS{st: st, records: make(chan dtlssctp.Message, 4), stopped: make(chan struct{}), restart: make(chan struct{})}
	return &dtlsSCTPConn{dtlsConn: m}, m
}
func (m *mockDTLS) HandshakeContext(ctx context.Context) error {
	if m.handshake != nil {
		return m.handshake(ctx)
	}
	return ctx.Err()
}
func (m *mockDTLS) ConnectionState() dtlssctp.ConnectionState { return m.st }
func (m *mockDTLS) ReadMessage(ctx context.Context) (dtlssctp.Message, error) {
	m.reads.Add(1)
	select {
	case <-ctx.Done():
		return dtlssctp.Message{}, ctx.Err()
	case <-m.stopped:
		return dtlssctp.Message{}, net.ErrClosed
	case <-m.restart:
		return dtlssctp.Message{}, dtlssctp.ErrAssociationRestart
	case msg := <-m.records:
		return msg, nil
	}
}
func (m *mockDTLS) WriteMessage(ctx context.Context, msg dtlssctp.Message) error {
	m.writes.Add(1)
	if m.writeErr != nil {
		return m.writeErr
	}
	msg.Payload = bytes.Clone(msg.Payload)
	select {
	case m.records <- msg:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-m.stopped:
		return net.ErrClosed
	}
}
func (*mockDTLS) LocalAddr() net.Addr  { return &sctp.Addr{} }
func (*mockDTLS) RemoteAddr() net.Addr { return &sctp.Addr{} }
func (*mockDTLS) LocalAddrs() ([]netip.AddrPort, error) {
	return []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:5868")}, nil
}
func (m *mockDTLS) RemoteAddrs() ([]netip.AddrPort, error) { return m.LocalAddrs() }
func (m *mockDTLS) Abort() error                           { m.aborts.Add(1); m.once.Do(func() { close(m.stopped) }); return nil }
func (m *mockDTLS) CloseContext(ctx context.Context) error {
	m.closes.Add(1)
	m.once.Do(func() { close(m.stopped) })
	return ctx.Err()
}

func TestDTLSSecurityState(t *testing.T) {
	d, m := mockDTLSTransport(endpointIdentity(t))
	s := d.Security()
	m.st.PeerCertificates[0].Raw[0] = 0
	s.PeerCertificates()[0][0] = 0
	if s.Kind != SecurityDTLS || !s.Protected() || !s.SupportsInbandSecurityID(1) || !s.PeerVerified || !s.MutualAuth || !s.LocalCertPresented || !s.SCTPAuthActive || s.ProtocolVersion != 0xfefd || s.Version != s.ProtocolVersion || s.ServerName != "peer.test" || s.ActiveAuthKeyID != 1 || !s.PeerFinishedAuthKnown || s.PeerFinishedAuthKeyID != 1 || s.ValidUntil != m.st.ValidUntil || s.VerifyPeerName("peer.test") != nil {
		t.Fatal("missing or mutable evidence")
	}
	if SecurityStateFromDTLS(dtlssctp.ConnectionState{}).Protected() {
		t.Fatal("incomplete handshake")
	}
}

func checkDTLSOversize(t *testing.T, n int, err error) {
	t.Helper()
	var we *WriteError
	var size *MessageSizeError
	if n != 0 || !errors.As(err, &we) || we.Stage != WriteGate || we.Delivery != NotSent || !errors.As(err, &size) || !errors.Is(err, ErrMessageTooLarge) || size.Size != 16388 || size.Maximum != 16384 || size.Transport != DTLSOverSCTP {
		t.Fatalf("oversize: %d %v", n, err)
	}
}

func TestDTLSMessages(t *testing.T) {
	d, m := mockDTLSTransport(endpointIdentity(t))
	if d.Streams() != (StreamInfo{6, 4}) || d.OutboundStreams() != 4 {
		t.Fatal(d.Streams())
	}
	for _, size := range []int{16380, 16384, 16388, 64} {
		frame, err := sizedFrame(size).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		before := m.writes.Load()
		n, err := d.WriteMessage(t.Context(), frame, MessageInfo{Stream: 3, PPID: 46, Unordered: true})
		if size > 16384 {
			checkDTLSOversize(t, n, err)
			if m.writes.Load() != before {
				t.Fatal("oversize reached engine")
			}
			continue
		}
		if n != size || err != nil {
			t.Fatal(n, err)
		}
		got, err := ReadMessage(d, nil)
		if err != nil || got.Len() != size || got.TransportInfo() != (MessageInfo{Stream: 3, PPID: 47, Unordered: true}) {
			t.Fatal(got, err)
		}
	}
	for _, ppid := range []uint32{0, 46, 47} {
		m.records <- dtlssctp.Message{PPID: ppid, Payload: []byte{1, 2}}
		b := []byte{3}
		n, _, err := d.ReadMessage(b)
		if n != 0 || err == nil || b[0] != 3 || (ppid == 47) != errors.Is(err, ErrMessageTooLarge) {
			t.Fatal(ppid, n, err)
		}
	}
	for _, cause := range []error{nil, dtlssctp.ErrInvalidStream, dtlssctp.ErrMessageTooLarge} {
		m.writeErr = cause
		var stream uint16
		want := ErrInvalidStream
		if cause == nil {
			stream = 4
		}
		if cause == dtlssctp.ErrMessageTooLarge {
			want = ErrMessageTooLarge
		}
		_, err := d.WriteMessage(t.Context(), []byte("x"), MessageInfo{Stream: stream})
		var we *WriteError
		if !errors.As(err, &we) || we.Delivery != NotSent || !errors.Is(err, want) {
			t.Fatal(err)
		}
	}
	if err := d.Close(); err != nil || m.closes.Load() != 1 || m.aborts.Load() != 0 {
		t.Fatal(err)
	}
}

func TestDTLSDeadlines(t *testing.T) {
	d, m := mockDTLSTransport(endpointIdentity(t))
	done := make(chan error, 1)
	go func() { _, err := d.Read(make([]byte, 1)); done <- err }()
	for until := time.Now().Add(time.Second); m.reads.Load() == 0 && time.Now().Before(until); {
		time.Sleep(time.Millisecond)
	}
	if err := d.SetDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("pending read ignored deadline")
	}
	if _, err := d.Write([]byte{1}); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	if err := d.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
}

func TestDTLSAuthorizeBeforeDiameter(t *testing.T) {
	x := endpointIdentity(t)
	d, m := mockDTLSTransport(x)
	denied := errors.New("denied")
	x.AuthorizePeer = func(_ context.Context, s SecurityState) error {
		if !s.MutualAuth {
			t.Error("missing evidence")
		}
		return denied
	}
	r := testRuntime(t, ServerLimits{}, Timeouts{})
	srv := &Server{Runtime: r, OnNewConnection: func(Conn) { t.Error("unauthorized peer") }}
	_, err := srv.AdoptConn(t.Context(), d, testDTLSEndpoint(t, x), RoleServer)
	if !errors.Is(err, ErrUnauthorizedPeer) || !errors.Is(err, denied) || m.reads.Load() != 0 || m.writes.Load() != 0 || m.aborts.Load() != 1 {
		t.Fatal(err)
	}
	waitRuntime(t, r, runtimeIdle)
}

type dtlsRetireHandler struct{ events chan RetirementReason }

func (*dtlsRetireHandler) ServeDIAM(Conn, *Message) {}
func (h *dtlsRetireHandler) HandleRetire(_ Conn, reason RetirementReason) error {
	h.events <- reason
	return nil
}
func TestDTLSRestart(t *testing.T) {
	for _, path := range []string{"read", "write"} {
		t.Run(path, func(t *testing.T) {
			x := endpointIdentity(t)
			d, m := mockDTLSTransport(x)
			h := &dtlsRetireHandler{events: make(chan RetirementReason, 2)}
			r := testRuntime(t, ServerLimits{}, Timeouts{})
			srv := &Server{Runtime: r, Handler: h, OnConnectionRestart: func(Conn, Conn, RetirementReason) { t.Error("renewed DTLS") }}
			c, err := srv.AdoptConn(t.Context(), d, testDTLSEndpoint(t, x), RoleServer)
			if err != nil {
				t.Fatal(err)
			}
			w := c.(*response)
			gone := w.CloseNotify()
			if path == "read" {
				close(m.restart)
			} else {
				m.writeErr = dtlssctp.ErrAssociationRestart
				_, err = w.Write(make([]byte, 64))
				if !errors.Is(err, ErrDTLSAssociationRestart) || !errors.Is(err, dtlssctp.ErrAssociationRestart) || m.aborts.Load() != 1 || !w.Closed() {
					t.Fatal("write did not abort synchronously", err)
				}
			}
			for _, done := range []<-chan struct{}{gone, w.DispatchDone()} {
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatal("restart did not close")
				}
			}
			if w.Generation() != 1 || w.RetirementReason() != DTLSAssociationRestart || w.Security().Protected() || len(h.events) != 1 || <-h.events != DTLSAssociationRestart {
				t.Fatal("restart leaked generation")
			}
			if _, err := w.Write(make([]byte, 64)); !errors.Is(err, ErrConnectionRetired) {
				t.Fatal(err)
			}
			_ = d.Close()
			if m.closes.Load() != 0 || m.aborts.Load() != 1 {
				t.Fatal("incorrect restart shutdown")
			}
			waitRuntime(t, r, runtimeIdle)
		})
	}
}

func TestDTLSHandshakeAdmission(t *testing.T) {
	x := endpointIdentity(t)
	ep := testDTLSEndpoint(t, x)
	r := testRuntime(t, ServerLimits{MaxConcurrentHandshakes: 1}, Timeouts{})
	srv := &Server{Runtime: r, OnNewConnection: func(Conn) { t.Error("published incomplete handshake") }}
	l := &runtimeListener{sockets: make(chan net.Conn, 2), done: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- srv.serveEndpoint(t.Context(), l, ep) }()
	var calls atomic.Int32
	var engines []*mockDTLS
	for range 2 {
		d, m := mockDTLSTransport(x)
		m.handshake = func(ctx context.Context) error { calls.Add(1); <-ctx.Done(); return ctx.Err() }
		engines = append(engines, m)
		l.sockets <- d
	}
	waitRuntime(t, r, func(s RuntimeStats) bool {
		return s.ActiveConnections == 2 && s.ActiveHandshakes == 1 && calls.Load() == 1
	})
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrServerClosed) {
		t.Fatal(err)
	}
	waitRuntime(t, r, runtimeIdle)
	for _, m := range engines {
		if m.aborts.Load() != 1 || m.closes.Load() != 0 || m.reads.Load() != 0 {
			t.Fatal("handshake not aborted")
		}
	}
}

func TestDTLSDialBudget(t *testing.T) {
	x := endpointIdentity(t)
	ep, err := NewDTLSSCTP(Address{Host: "peer.test"}, SCTPOptions{}, DTLSSCTPConfig{X509: x, HandshakeTimeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	r := testRuntime(t, ServerLimits{}, Timeouts{})
	srv := &Server{Runtime: r}
	_, err = srv.dialEndpointWithContext(t.Context(), ep, func(ctx context.Context) (net.Conn, error) {
		if stats := r.Stats(); stats.ActiveHandshakes != 1 || stats.ActiveConnections != 1 {
			t.Errorf("dial not admitted: %+v", stats)
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	waitRuntime(t, r, runtimeIdle)
}

func TestDTLSSuppliedPeerTrust(t *testing.T) {
	x := endpointIdentity(t)
	d, m := mockDTLSTransport(x)
	d.supplied = true
	x.TrustRoots = x509.NewCertPool()
	srv := new(Server)
	c, err := srv.AdoptConn(t.Context(), d, testDTLSEndpoint(t, x), RoleClient)
	if c != nil || !errors.Is(err, ErrUnauthorizedPeer) || m.aborts.Load() != 1 || m.reads.Load() != 0 {
		t.Fatal(err)
	}
}

func TestDTLSServerOnly(t *testing.T) {
	x := endpointIdentity(t)
	for _, mode := range []AuthenticationMode{RequireMutualX509, AllowServerAuthenticationOnly} {
		x.Authentication = mode
		d, m := mockDTLSTransport(x)
		m.st.LocalCertPresented = false
		m.st.MutualAuthentication = false
		srv := new(Server)
		c, err := srv.AdoptConn(t.Context(), d, testDTLSEndpoint(t, x), RoleClient)
		if mode == RequireMutualX509 {
			if !errors.Is(err, ErrMutualAuthRequired) {
				t.Fatal(err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !c.(*response).Closed() || m.closes.Load() != 1 || m.aborts.Load() != 0 {
			t.Fatal("graceful DTLS shutdown")
		}
	}
}

func TestDTLSRestartFencesQueuedWriter(t *testing.T) {
	x := endpointIdentity(t)
	d, m := mockDTLSTransport(x)
	r := testRuntime(t, ServerLimits{}, Timeouts{})
	srv := &Server{Runtime: r}
	c, err := srv.AdoptConn(t.Context(), d, testDTLSEndpoint(t, x), RoleClient)
	if err != nil {
		t.Fatal(err)
	}
	w := c.(*response)
	if err := w.lockWrite(); err != nil {
		t.Fatal(err)
	}
	defer w.unlockWrite()
	done := make(chan error, 1)
	go func() { _, err := w.Write(make([]byte, 64)); done <- err }()
	waitRuntime(t, r, func(s RuntimeStats) bool { return s.WriteWaiters == 1 })
	close(m.restart)
	select {
	case err := <-done:
		if !errors.Is(err, ErrConnectionRetired) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("restart waited for write gate")
	}
	waitRuntime(t, r, runtimeIdle)
	if m.aborts.Load() != 1 || m.closes.Load() != 0 || m.writes.Load() != 0 {
		t.Fatal("queued write escaped restart")
	}
}

func TestDTLSLifetime(t *testing.T) {
	x := endpointIdentity(t)
	d, m := mockDTLSTransport(x)
	ep, err := NewDTLSSCTP(Address{Host: "peer.test"}, SCTPOptions{}, DTLSSCTPConfig{X509: x, Limits: DTLSSCTPLimits{MaxLifetime: 20 * time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := new(Server).AdoptConn(t.Context(), d, ep, RoleClient)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.(*response).DispatchDone():
	case <-time.After(time.Second):
		t.Fatal("lifetime not enforced")
	}
	if !c.Closed() || m.aborts.Load() != 1 {
		t.Fatal("expired connection still usable")
	}
}

func TestDTLSDeadlinesRejectedAfterClose(t *testing.T) {
	x := endpointIdentity(t)
	d, _ := mockDTLSTransport(x)
	if err := d.Abort(); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour)
	if err := d.SetReadDeadline(future); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("SetReadDeadline after Abort = %v, want net.ErrClosed", err)
	}
	if err := d.SetWriteDeadline(future); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("SetWriteDeadline after Abort = %v, want net.ErrClosed", err)
	}
	if err := d.SetDeadline(future); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("SetDeadline after Abort = %v, want net.ErrClosed", err)
	}
}

func TestDTLSObserverEventsAndPPIDClassification(t *testing.T) {
	x := endpointIdentity(t)
	d, m := mockDTLSTransport(x)
	got := make(chan EventKind, 32)
	srv := &Server{Observer: ObserverFunc(func(e Event) {
		got <- e.Kind
	})}
	ep := testDTLSEndpoint(t, x)
	c, err := srv.AdoptConn(t.Context(), d, ep, RoleClient)
	if err != nil {
		t.Fatal(err)
	}
	snap := Snapshot(c)
	if len(snap.Local) == 0 || len(snap.Remote) == 0 || snap.Transport != DTLSOverSCTP {
		t.Fatalf("Snapshot missing DTLS addresses: %+v", snap)
	}
	close(m.restart)
	select {
	case <-c.(*response).DispatchDone():
	case <-time.After(time.Second):
		t.Fatal("restart did not finish connection")
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if stats := srv.Stats(); stats.AssociationRestarts != 1 {
		t.Fatalf("AssociationRestarts = %d, want 1", stats.AssociationRestarts)
	}
	seen := make(map[EventKind]bool)
	deadline := time.After(time.Second)
	for !seen[EventHandshakeStarted] || !seen[EventHandshakeCompleted] || !seen[EventAssociationRestarted] || !seen[EventSecurityGenerationRetired] {
		select {
		case k := <-got:
			seen[k] = true
		case <-deadline:
			t.Fatalf("missing DTLS observer events; seen=%v", seen)
		}
	}
	// Invalid PPID classifies cleanly as ReasonInvalidPPID.
	d2, m2 := mockDTLSTransport(x)
	m2.records <- dtlssctp.Message{Payload: make([]byte, 20), PPID: DiameterSCTPPPID}
	_, _, ppidErr := d2.ReadMessage(make([]byte, 64))
	if !errors.Is(ppidErr, ErrInvalidPPID) || ClassifyReason(ppidErr) != ReasonInvalidPPID {
		t.Fatalf("ppidErr = %v (reason=%s), want ErrInvalidPPID", ppidErr, ClassifyReason(ppidErr))
	}
	if ClassifyReason(ErrDTLSAssociationRestart) != ReasonAssociationRestart || ClassifyReason(dtlssctp.ErrAuthRequired) != ReasonSCTPAuthUnavailable {
		t.Fatal("DTLS reason classification mismatch")
	}
}
