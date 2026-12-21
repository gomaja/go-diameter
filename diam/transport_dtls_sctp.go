package diam

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gomaja/go-diameter/diam/internal/resource"
	dtlssctp "github.com/gomaja/go-dtls-sctp"
)

var (
	ErrUnsupportedPlatform    = fmt.Errorf("diam: transport unsupported on this platform: %w", dtlssctp.ErrUnsupportedPlatform)
	ErrDTLSAssociationRestart = fmt.Errorf("diam: DTLS association restarted: %w", dtlssctp.ErrAssociationRestart)
)

type dtlsRestartError struct{}

func (*dtlsRestartError) Error() string { return ErrDTLSAssociationRestart.Error() }
func (*dtlsRestartError) Unwrap() error { return ErrDTLSAssociationRestart }

func (l DTLSSCTPLimits) engineLimits() dtlssctp.Limits {
	pending := l.MaxBufferedBytes
	if pending == 0 || l.MaxPendingEpochBytes > 0 && l.MaxPendingEpochBytes < pending {
		pending = l.MaxPendingEpochBytes
	}
	return dtlssctp.Limits{
		MaxHandshakeMessage: l.MaxHandshakeMessage, MaxHandshakeBytes: l.MaxHandshakeBytes,
		MaxFragments: l.MaxHandshakeFragments, MaxCertificateBytes: l.MaxCertificateBytes,
		MaxCertificates: l.MaxCertificates, MaxPendingMessages: l.MaxBufferedRecords, MaxPendingBytes: pending,
		MaxDrainMessages: l.MaxDrainMessages, MaxRecordsPerEpoch: l.MaxRecords,
	}
}

func (e *Endpoint) validateDTLS() error {
	o := e.options
	if o.PartialReliability || o.Config != nil && (o.Config.AllowUnspecifiedPPID || o.Config.PartialReliability != nil && *o.Config.PartialReliability) {
		return fmt.Errorf("%w: DTLS requires reliable SCTP and PPID 47", ErrInvalidEndpoint)
	}
	// RFC 6083 §3.2. The engine installs its own record-capable buffers.
	if o.PartialDeliveryPoint > 0 && o.PartialDeliveryPoint < dtlssctp.MaxRecordSize ||
		o.Config != nil && (o.Config.ReadBuffer != nil && *o.Config.ReadBuffer < dtlssctp.MaxRecordSize || o.Config.WriteBuffer != nil && *o.Config.WriteBuffer < dtlssctp.MaxRecordSize) {
		return fmt.Errorf("%w: insufficient SCTP record capacity", ErrInvalidEndpoint)
	}
	l := e.security.Limits
	if min(l.MaxHandshakeMessage, l.MaxHandshakeBytes, l.MaxHandshakeFragments, l.MaxCertificateBytes, l.MaxCertificates, l.MaxBufferedRecords, l.MaxBufferedBytes, l.MaxPendingEpochBytes, l.MaxDrainMessages) < 0 || l.MaxLifetime < 0 || l.MaxRecords == 1 || l.MaxRecords > 1<<48 {
		return fmt.Errorf("%w: invalid DTLS limits", ErrInvalidEndpoint)
	}
	// Match the engine's reassembly defaults when validating related limits.
	message, total, cert := l.MaxHandshakeMessage, l.MaxHandshakeBytes, l.MaxCertificateBytes
	if message == 0 {
		message = 1 << 20
	}
	if total == 0 {
		total = 2 << 20
	}
	if cert == 0 {
		cert = (1 << 20) - 3
	}
	if message > 0xffffff || total < message || cert > message-3 {
		return fmt.Errorf("%w: inconsistent DTLS handshake limits", ErrInvalidEndpoint)
	}
	x := &e.security.X509
	if x.TLSConfig != nil || x.MinVersion != 0 && x.MinVersion != tls.VersionTLS12 && x.MinVersion != dtlssctp.VersionDTLS12 {
		return fmt.Errorf("%w: DTLS 1.2 requires native configuration", ErrInvalidEndpoint)
	}
	x.MinVersion = tls.VersionTLS12
	// The engine implements the ECDHE AES-GCM subset of the TLS policy.
	suites := endpointSuites[:4]
	if x.CipherSuites == nil {
		x.CipherSuites = suites
	}
	for _, suite := range x.CipherSuites {
		if !slices.Contains(suites, suite) {
			return fmt.Errorf("%w: unsupported DTLS cipher suite", ErrInvalidEndpoint)
		}
	}
	return nil
}

func (e Endpoint) dtlsConfig(role Role) *dtlssctp.Config {
	d := e.security
	x := d.X509
	id := x.Identity
	cfg := &dtlssctp.Config{
		RootCAs: x.TrustRoots, ClientCAs: x.TrustRoots, ServerName: e.peerName(role),
		CipherSuites: slices.Clone(x.CipherSuites), ClientAuth: dtlssctp.RequireAndVerifyClientCert,
		RequirePeerForwardTSNAuth: new(d.RequirePeerForwardTSNAuth), InteropPolicy: dtlssctp.InteropDefault,
		HandshakeTimeout: d.HandshakeTimeout, Limits: d.Limits.engineLimits(),
		SCTP: *e.sctpConfig(), ControlPPID: DiameterDTLSSCTPPPID,
	}
	cfg.SCTP.DefaultSndInfo.PPID = DiameterDTLSSCTPPPID
	if e.options.PartialDeliveryPoint != 0 {
		cfg.SCTP.PartialDeliveryPoint = new(e.options.PartialDeliveryPoint)
	}
	if d.StrictFinishedAuthKey {
		cfg.InteropPolicy = dtlssctp.InteropStrict
	}
	if x.Authentication == AllowServerAuthenticationOnly {
		cfg.ClientAuth = dtlssctp.NoClientCert
	}
	if len(id.Certificate.Certificate) > 0 {
		cfg.Certificates = []tls.Certificate{id.Certificate}
	}
	if get := id.GetCertificate; get != nil {
		cfg.GetCertificate = func(h *dtlssctp.ClientHelloInfo) (*tls.Certificate, error) {
			return get(&tls.ClientHelloInfo{ServerName: h.ServerName, CipherSuites: h.CipherSuites, SupportedCurves: h.SupportedCurves, SignatureSchemes: h.SignatureSchemes, SupportedVersions: []uint16{tls.VersionTLS12}})
		}
	}
	cfg.GetClientCertificateContext = id.GetClientCertificateContext
	if get := id.GetClientCertificate; cfg.GetClientCertificateContext == nil && get != nil {
		cfg.GetClientCertificateContext = func(ctx context.Context, req *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return get(req)
		}
	}
	return cfg
}

// dtlsConn is the message-oriented subset of the engine, shared by both roles.
type dtlsConn interface {
	HandshakeContext(context.Context) error
	ConnectionState() dtlssctp.ConnectionState
	ReadMessage(context.Context) (dtlssctp.Message, error)
	WriteMessage(context.Context, dtlssctp.Message) error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	LocalAddrs() ([]netip.AddrPort, error)
	RemoteAddrs() ([]netip.AddrPort, error)
	CloseContext(context.Context) error
	Abort() error
}

type dtlsSCTPConn struct {
	dtlsConn
	read, write dtlsDeadline
	restarted   atomic.Bool
	abortOnce   sync.Once
	abortErr    error
	owner       *physicalConn
	supplied    bool
	lifetime    atomic.Pointer[time.Timer]
}

var (
	_ dtlsConn    = (*dtlssctp.Conn)(nil)
	_ net.Conn    = (*dtlsSCTPConn)(nil)
	_ messageConn = (*dtlsSCTPConn)(nil)
)

func (*dtlsSCTPConn) Transport() Transport { return DTLSOverSCTP }
func (*dtlsSCTPConn) MaxMessageSize() int  { return MaxDTLSSCTPMessageBytes }
func (c *dtlsSCTPConn) Streams() StreamInfo {
	st := c.ConnectionState()
	return StreamInfo{Inbound: st.InStreams, Outbound: st.OutStreams}
}
func (c *dtlsSCTPConn) OutboundStreams() uint16 { return c.Streams().Outbound }
func (c *dtlsSCTPConn) Security() SecurityState {
	if c.restarted.Load() {
		return SecurityState{}
	}
	if c.owner != nil {
		if state := c.owner.security.Load(); state != nil {
			return *state
		}
		return SecurityState{}
	}
	return SecurityStateFromDTLS(c.ConnectionState())
}
func (c *dtlsSCTPConn) Read(dst []byte) (int, error) {
	n, _, err := c.ReadMessage(dst)
	return n, err
}
func (c *dtlsSCTPConn) Write(b []byte) (int, error) {
	return c.WriteMessage(context.Background(), b, MessageInfo{})
}

func (c *dtlsSCTPConn) ReadMessage(dst []byte) (int, MessageInfo, error) {
	if c.restarted.Load() {
		return 0, MessageInfo{}, &dtlsRestartError{}
	}
	ctx, done := c.read.begin(context.Background())
	defer done()
	if err := ctx.Err(); err != nil {
		return 0, MessageInfo{}, deadlineError(ctx, err)
	}
	m, err := c.dtlsConn.ReadMessage(ctx)
	if err = c.check(err); err != nil {
		return 0, MessageInfo{}, deadlineError(ctx, err)
	}
	info := MessageInfo{Stream: m.Stream, PPID: m.PPID, Unordered: m.Unordered}
	// RFC 6733 §§2.1.1, 11.5. Plaintext and unspecified PPIDs are never DTLS.
	if m.PPID != DiameterDTLSSCTPPPID {
		return 0, info, &ppidError{info: info, transport: "DTLS/SCTP"}
	}
	if limit := min(len(dst), MaxDTLSSCTPMessageBytes); len(m.Payload) > limit {
		return 0, info, &MessageSizeError{Transport: DTLSOverSCTP, Size: len(m.Payload), Maximum: limit}
	}
	return copy(dst, m.Payload), info, nil
}
func (c *dtlsSCTPConn) WriteMessage(ctx context.Context, b []byte, info MessageInfo) (int, error) {
	if c.restarted.Load() {
		return 0, wrapWriteError(WriteGate, NotSent, &dtlsRestartError{})
	}
	if err := CheckMessageSize(c, len(b)); err != nil {
		return 0, err
	}
	if info.Stream >= c.OutboundStreams() {
		return 0, wrapWriteError(WriteGate, NotSent, ErrInvalidStream)
	}
	ctx, done := c.write.begin(ctx)
	defer done()
	if err := ctx.Err(); err != nil {
		return 0, wrapWriteError(WriteGate, NotSent, deadlineError(ctx, err))
	}
	err := c.check(c.dtlsConn.WriteMessage(ctx, dtlssctp.Message{Payload: b, Stream: info.Stream, Unordered: info.Unordered, PPID: DiameterDTLSSCTPPPID}))
	switch {
	case err == nil:
		return len(b), nil
	case errors.Is(err, dtlssctp.ErrMessageTooLarge):
		return 0, wrapWriteError(WriteTransport, NotSent, errors.Join(ErrMessageTooLarge, err))
	case errors.Is(err, dtlssctp.ErrInvalidStream):
		return 0, wrapWriteError(WriteTransport, NotSent, errors.Join(ErrInvalidStream, err))
	default:
		return 0, deadlineError(ctx, err)
	}
}

// RFC 6083 §4.2 and RFC 9260 §5.2.4.1 (verified erratum 7387).
// Fence both directions before waking the reader or returning to a writer.
func (c *dtlsSCTPConn) check(err error) error {
	if isDTLSRestart(err) || c.restarted.Load() {
		c.restarted.Store(true)
		if c.owner != nil {
			c.owner.restartDTLS()
		} else {
			_ = c.Abort()
		}
		return &dtlsRestartError{}
	}
	return err
}
func (c *dtlsSCTPConn) stopTimers() {
	c.read.close()
	c.write.close()
	if timer := c.lifetime.Load(); timer != nil {
		timer.Stop()
	}
}
func (c *dtlsSCTPConn) Abort() error {
	c.abortOnce.Do(func() {
		c.stopTimers()
		c.abortErr = c.dtlsConn.Abort()
	})
	return c.abortErr
}
func (c *dtlsSCTPConn) Close() error { return c.CloseContext(context.Background()) }
func (c *dtlsSCTPConn) CloseContext(ctx context.Context) error {
	defer c.stopTimers()
	if c.restarted.Load() {
		return c.Abort()
	}
	// RFC 6083 §4.9. The engine drains and exchanges close_notify.
	return c.check(c.dtlsConn.CloseContext(ctx))
}

// A net.Conn deadline also applies to operations already blocked in the
// engine. A fixed context.WithDeadline cannot be extended or cleared.
type dtlsDeadline struct {
	mu     sync.Mutex
	at     time.Time
	closed bool
	active map[context.Context]context.CancelCauseFunc
	timer  *time.Timer
}

func (d *dtlsDeadline) begin(parent context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(parent)
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		cancel(net.ErrClosed)
		return ctx, func() { cancel(nil) }
	}
	if d.active == nil {
		d.active = make(map[context.Context]context.CancelCauseFunc)
	}
	d.active[ctx] = cancel
	if !d.at.IsZero() && !time.Now().Before(d.at) {
		cancel(os.ErrDeadlineExceeded)
	}
	d.mu.Unlock()
	return ctx, func() {
		d.mu.Lock()
		delete(d.active, ctx)
		d.mu.Unlock()
		cancel(nil)
	}
}
func (d *dtlsDeadline) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	d.at = time.Time{}
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	for _, cancel := range d.active {
		cancel(net.ErrClosed)
	}
}
func (d *dtlsDeadline) set(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return net.ErrClosed
	}
	d.at = t
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	if !t.IsZero() {
		d.timer = time.AfterFunc(time.Until(t), func() {
			d.mu.Lock()
			defer d.mu.Unlock()
			if !d.closed && d.at.Equal(t) {
				for _, cancel := range d.active {
					cancel(os.ErrDeadlineExceeded)
				}
			}
		})
	}
	return nil
}
func deadlineError(ctx context.Context, err error) error {
	if errors.Is(err, context.Canceled) {
		cause := context.Cause(ctx)
		if errors.Is(cause, os.ErrDeadlineExceeded) {
			return os.ErrDeadlineExceeded
		}
		if errors.Is(cause, net.ErrClosed) {
			return net.ErrClosed
		}
	}
	return err
}
func (c *dtlsSCTPConn) SetDeadline(t time.Time) error {
	return errors.Join(c.read.set(t), c.write.set(t))
}
func (c *dtlsSCTPConn) SetReadDeadline(t time.Time) error  { return c.read.set(t) }
func (c *dtlsSCTPConn) SetWriteDeadline(t time.Time) error { return c.write.set(t) }

type dtlsSetup struct {
	ep       Endpoint
	role     Role
	admitted bool
}

func isDTLSRestart(err error) bool {
	return errors.Is(err, dtlssctp.ErrAssociationRestart)
}

func (e Endpoint) dtlsTimeout(r *Runtime) time.Duration {
	limit := e.security.HandshakeTimeout
	if limit == 0 {
		limit = 15 * time.Second // dtlssctp.Config default
	}
	if r != nil {
		limit = min(limit, r.timeouts.Handshake)
	}
	return limit
}

// DialContext includes the handshake. Accepted sockets enter here instead
// from establish, after tracking, so Accept never waits for a DTLS flight.
func (s *Server) admitDTLS(parent context.Context, ep Endpoint, a *admission) (context.Context, func(), error) {
	until := time.Now().Add(ep.dtlsTimeout(s.runtime))
	if a != nil {
		until = earliestExpiry(until, a.handshakeDeadline)
	}
	ctx, cancel := context.WithDeadline(parent, until)
	stop := context.AfterFunc(s.shutdownContext(), cancel)
	var permit *resource.Permit
	var err error
	var stopRuntime func() bool
	if r := s.runtime; r != nil {
		stopRuntime = context.AfterFunc(r.ctx, cancel)
		permit, err = r.controller.Acquire(ctx, s.stopSignal(), resource.Handshakes, 1, resource.Policy)
	}
	release := func() {
		permit.Release()
		if stopRuntime != nil {
			stopRuntime()
		}
		stop()
		cancel()
	}
	return ctx, release, err
}

func (c *conn) establishDTLS(ctx context.Context, setup *dtlsSetup) (string, error) {
	p := c.owner
	d := p.rwc.(*dtlsSCTPConn)
	ep, role := setup.ep, setup.role
	if !setup.admitted {
		wait, release, err := c.server.admitDTLS(ctx, ep, p.admission)
		defer release()
		if err != nil {
			return "admission", err
		}
		ctx = wait
	}
	if err := d.check(d.HandshakeContext(ctx)); err != nil {
		return "handshake", err
	}
	st := d.ConnectionState()
	if st.RestartGeneration != 0 {
		return "handshake", d.check(dtlssctp.ErrAssociationRestart)
	}
	if !st.HandshakeComplete || st.Version != dtlssctp.VersionDTLS12 || !slices.Contains(ep.security.X509.CipherSuites, st.CipherSuite) ||
		role == RoleServer && !st.LocalCertPresented || ep.security.StrictFinishedAuthKey && (!st.PeerFinishedAuthKnown || st.PeerFinishedAuthKeyID != st.ActiveAuthKeyID) {
		return "authorization", ErrUnauthorizedPeer
	}
	if d.supplied {
		// The original handshake may have used a different trust pool.
		cs := tls.ConnectionState{PeerCertificates: st.PeerCertificates, VerifiedChains: st.VerifiedChains}
		if err := ep.verifyPeerChain(&cs, role); err != nil {
			return "authorization", fmt.Errorf("%w: %w", ErrUnauthorizedPeer, err)
		}
		st.VerifiedChains = cs.VerifiedChains
		var longest time.Time
		for _, chain := range cs.VerifiedChains {
			var expiry time.Time
			for _, cert := range chain {
				expiry = earliestExpiry(expiry, cert.NotAfter)
			}
			if expiry.After(longest) {
				longest = expiry
			}
		}
		st.ValidUntil = earliestExpiry(st.ValidUntil, longest)
	}
	state, err := ep.authorizeSecurity(ctx, role, SecurityStateFromDTLS(st))
	if err != nil {
		return "authorization", err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || d.restarted.Load() {
		return "authorization", net.ErrClosed
	}
	p.security.Store(&state)
	if lifetime := ep.security.Limits.MaxLifetime; lifetime > 0 {
		d.lifetime.Store(time.AfterFunc(lifetime, func() { _ = p.abort() }))
	}
	return "", nil
}

// A restart is terminal even during a write, before the next read can
// observe the same error. Never wait for the physical write gate here.
func (p *physicalConn) restartDTLS() {
	p.dtlsRestartOnce.Do(func() {
		p.mu.Lock()
		c := p.current
		c.retirement.Store(uint32(DTLSAssociationRestart))
		prev := p.security.Swap(nil)
		c.fenceWrites()
		c.closed.Store(true)
		p.closed = true
		p.mu.Unlock()
		c.server.counters.restarts.Add(1)
		var sec SecuritySummary
		if prev != nil {
			sec = prev.Summary()
		}
		c.emit(Event{Kind: EventAssociationRestarted, Layer: LayerDTLS, Security: sec, Outcome: OutcomeFailure, Reason: ReasonAssociationRestart})
		c.emit(Event{Kind: EventSecurityGenerationRetired, Layer: LayerDTLS, Security: sec, Outcome: OutcomeFailure, Reason: ReasonAssociationRestart})
		_ = p.abort()
	})
}
