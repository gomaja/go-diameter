package diam

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/gomaja/go-diameter/diam/internal/transport"
	dtlssctp "github.com/gomaja/go-dtls-sctp"
	"github.com/gomaja/go-sctp"
)

type Role uint8

const (
	RoleServer Role = iota + 1
	RoleClient
)

type StreamInfo struct{ Inbound, Outbound uint16 }

func (e Endpoint) network() string { return e.address.Family.Network(e.kind) }
func (e Endpoint) target() string {
	return net.JoinHostPort(e.address.Host, strconv.Itoa(int(e.address.Port)))
}
func (e Endpoint) sctpTarget(ctx context.Context) (*sctp.Addr, error) {
	if len(e.address.RemoteAddrs) > 0 {
		return &sctp.Addr{IPs: e.Address().RemoteAddrs, Port: e.address.Port}, nil
	}
	return sctp.ResolveAddrContext(ctx, e.network(), e.target())
}
func (e Endpoint) sctpConfig() *sctp.Config {
	o := e.options
	c := buildSCTPConfig(o.Config, o.PartialReliability)
	if o.InitMsg.OutStreams != 0 {
		c.InitMsg.OutStreams = o.InitMsg.OutStreams
	}
	if o.InitMsg.MaxInStreams != 0 {
		c.InitMsg.MaxInStreams = o.InitMsg.MaxInStreams
	}
	c.InitMsg.MaxAttempts = o.InitMsg.MaxAttempts
	c.InitMsg.MaxInitTimeout = o.InitMsg.MaxInitTimeout
	return c
}

func (e Endpoint) dial(ctx context.Context) (net.Conn, error) {
	if e.kind == DTLSOverSCTP && !nativeDTLS {
		return nil, ErrUnsupportedPlatform
	}
	a := e.Address()
	bind := len(a.LocalAddrs) > 0 || a.LocalPort != 0
	if e.kind.IsSCTP() {
		target, err := e.sctpTarget(ctx)
		if err != nil {
			return nil, err
		}
		var local *sctp.Addr
		if bind {
			local = &sctp.Addr{IPs: a.LocalAddrs, Port: a.LocalPort}
		}
		if e.kind == DTLSOverSCTP {
			return e.dialDTLS(ctx, local, target)
		}
		raw, err := e.sctpConfig().Dial(ctx, e.network(), local, target)
		if err != nil {
			return nil, err
		}
		return newRestartSCTPConn(raw), nil
	}
	var d net.Dialer
	if bind {
		local := &net.TCPAddr{Port: int(a.LocalPort)}
		if len(a.LocalAddrs) > 0 {
			ip := a.LocalAddrs[0]
			local.IP = ip.AsSlice()
			local.Zone = ip.Zone()
		}
		d.LocalAddr = local
	}
	return d.DialContext(ctx, e.network(), e.target())
}

// DialEndpoint uses ctx through authorization, then transfers ownership to Conn.
func (srv *Server) DialEndpoint(ctx context.Context, ep Endpoint) (Conn, error) {
	if ep.kind == DTLSOverSCTP && !nativeDTLS {
		return nil, ErrUnsupportedPlatform
	}
	if err := ep.validateRole(RoleClient); err != nil {
		return srv.rejectDial(ep.kind, err)
	}
	return srv.open(ctx, nil, ep.dial, &ep, RoleClient, ep.kind)
}

// ListenAndServeEndpoint owns the listener. Host or RemoteAddrs specifies
// its bind address. LocalAddrs and LocalPort are outbound bind options.
func (srv *Server) ListenAndServeEndpoint(ctx context.Context, ep Endpoint) (err error) {
	if ep.kind == DTLSOverSCTP && !nativeDTLS {
		return ErrUnsupportedPlatform
	}
	if err := ep.validateRole(RoleServer); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	l, err := ep.listen(ctx)
	if err != nil {
		return err
	}
	l = &onceCloseListener{Listener: l}
	defer closeOwnedListener(l, &err)
	return srv.ServeEndpoint(ctx, l, ep)
}

func (e Endpoint) listen(ctx context.Context) (net.Listener, error) {
	if !e.kind.IsSCTP() {
		var lc net.ListenConfig
		return lc.Listen(ctx, e.network(), e.target())
	}
	if e.kind == DTLSOverSCTP && !nativeDTLS {
		return nil, ErrUnsupportedPlatform
	}
	addr, err := e.sctpTarget(ctx)
	if err != nil {
		return nil, err
	}
	if e.kind == DTLSOverSCTP {
		return e.listenDTLS(ctx, addr)
	}
	raw, err := e.sctpConfig().Listen(e.network(), addr)
	if err != nil {
		return nil, err
	}
	return sctpListener{Listener: raw}, nil
}

// ServeEndpoint leaves l open on normal return. Cancellation closes l to
// interrupt Accept and cancels pending handshakes. Use Close or Shutdown
// to terminate established sessions.
func (srv *Server) ServeEndpoint(ctx context.Context, l net.Listener, ep Endpoint) error {
	if ep.kind == DTLSOverSCTP && !nativeDTLS {
		return ErrUnsupportedPlatform
	}
	return srv.serveEndpoint(ctx, l, ep)
}

func (srv *Server) serveEndpoint(ctx context.Context, l net.Listener, ep Endpoint) error {
	if err := ep.validateRole(RoleServer); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if l == nil {
		return ErrInvalidEndpoint
	}
	if _, owned := l.(*onceCloseListener); !owned {
		l = &onceCloseListener{Listener: l}
	}
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	err := srv.serveListener(ctx, l, &ep)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// AdoptableConn is the common address and ownership surface of net.Conn
// and *dtlssctp.Conn. AdoptConn accepts only those two transport types.
type AdoptableConn interface {
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	Close() error
}

// AdoptConn takes exclusive ownership, closing the transport on failure.
// A raw DTLS socket must already have negotiated SCTP-AUTH. For a supplied
// *dtlssctp.Conn the caller owns the engine settings and local identity.
// Diameter verifies the peer again against the endpoint trust policy.
// Malformed chains remain caller-owned because Close may itself recurse.
func (srv *Server) AdoptConn(ctx context.Context, raw AdoptableConn, ep Endpoint, role Role) (Conn, error) {
	if ep.kind == DTLSOverSCTP && !nativeDTLS {
		if _, internal := raw.(*dtlsSCTPConn); !internal {
			if socket, ok := raw.(net.Conn); ok {
				closeInspected(socket)
			}
			return nil, ErrUnsupportedPlatform
		}
	}
	switch v := raw.(type) {
	case *dtlssctp.Conn:
		if v == nil || !nativeDTLS {
			return nil, ErrInvalidEndpoint
		}
		return srv.open(ctx, &dtlsSCTPConn{dtlsConn: v, supplied: true}, nil, &ep, role, ep.kind)
	case net.Conn:
		return srv.open(ctx, v, nil, &ep, role, ep.kind)
	default:
		return nil, ErrInvalidEndpoint
	}
}

func (srv *Server) adoptConn(raw net.Conn) (*conn, error) {
	return srv.prepareConn(raw, nil, RoleClient)
}

func (srv *Server) prepareConn(original net.Conn, policy *Endpoint, role Role) (*conn, error) {
	base, secure, err := transport.InspectConn(original)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidEndpoint, err)
	}
	var ep Endpoint
	if policy != nil {
		ep = *policy
	}
	rw := original
	fail := func(err error) (*conn, error) { _ = original.Close(); return nil, err }
	raw, isRaw := base.(*sctp.Conn)
	adapter, adapted := base.(*SCTPConn)
	_, isDTLS := base.(*dtlsSCTPConn)
	isSCTP := isRaw || adapted || isDTLS
	if isSCTP && (secure || ep.kind == TLSOverTCP) {
		return fail(ErrTLSOverSCTPUnsupported)
	}
	_, directTLS := original.(*tls.Conn)
	if secure && !directTLS {
		return fail(fmt.Errorf("%w: opaque TLS wrapper", ErrInvalidEndpoint))
	}
	ev := tlsEvidence{supplied: secure}
	if isDTLS && ep.kind != DTLSOverSCTP {
		return fail(ErrInvalidEndpoint)
	}
	if policy != nil {
		if err = ep.validateRole(role); err != nil {
			return fail(err)
		}
		if ep.kind == DTLSOverSCTP {
			d, ok := original.(*dtlsSCTPConn)
			if ok && d.owner != nil {
				return nil, fmt.Errorf("%w: DTLS connection already owned", ErrInvalidEndpoint)
			}
			if !ok {
				socket, ok := original.(*sctp.Conn)
				if !ok {
					return fail(ErrInvalidEndpoint)
				}
				d, err = ep.adoptDTLS(socket, role)
				if err != nil {
					_ = socket.Abort()
					return nil, err
				}
			}
			c := srv.newConn(d)
			c.handshakeDone = make(chan struct{})
			c.owner.pendingDTLS = &dtlsSetup{ep: ep, role: role}
			return c, nil
		}
		_, tcp := base.(*net.TCPConn)
		if ep.kind.IsSCTP() != isSCTP || secure && ep.kind != TLSOverTCP || !tcp && !isSCTP && ep.protection != AllowUnprotectedDevelopment {
			return fail(fmt.Errorf("%w: incompatible transport %T", ErrInvalidEndpoint, base))
		}
		if ep.kind == TLSOverTCP && !secure {
			rw = ep.wrapTLS(original, role, &ev)
		}
	}
	if isRaw {
		if _, ok := original.(*sctp.Conn); !ok {
			return fail(fmt.Errorf("%w: hidden SCTP socket", ErrInvalidEndpoint))
		}
		rw, err = NewSCTPConn(raw)
		if err != nil {
			return fail(err)
		}
		adapter = rw.(*SCTPConn)
	}
	if adapter != nil {
		if ep.Valid() {
			if _, ok := rw.(MultistreamConn); !ok || adapter.Conn == nil {
				return fail(ErrInvalidEndpoint)
			}
			if err = ep.configureAssociation(adapter.Conn); err != nil {
				return fail(err)
			}
		}
		cfg := srv.SCTPConfig
		if ep.Valid() {
			cfg = ep.options.Config
		}
		if cfg != nil {
			adapter.allowZero = cfg.AllowUnspecifiedPPID
		}
	}
	c := srv.newConn(rw)
	p := c.owner
	p.original = original
	if ep.kind == TLSOverTCP {
		p.original = rw
	}
	p.kind = TCP
	if _, native := rw.(messageConn); native && kindOf(rw).IsSCTP() {
		p.kind = kindOf(rw)
	} else if isSCTP {
		p.kind = SCTP
	}
	if _, ok := rw.(*tls.Conn); ok {
		p.kind = TLSOverTCP
	}
	if p.kind == TLSOverTCP {
		p.pendingTLS = &tlsSetup{policy: policy, role: role, evidence: &ev}
	}
	if p.kind == TLSOverTCP && !ep.Valid() && c.tlsState.Load() != nil {
		if _, err = c.establish(context.Background()); err != nil {
			return fail(err)
		}
	}
	if p.kind != TLSOverTCP {
		st := SecurityStatePlaintext(ep.protection)
		p.security.Store(&st)
	}
	return c, nil
}

func (e Endpoint) configureAssociation(c *sctp.Conn) error {
	if n := e.options.PartialDeliveryPoint; n > 0 {
		if err := c.SetPartialDeliveryPoint(n); err != nil {
			return err
		}
	}
	cfg := e.options.Config
	if cfg == nil {
		return nil
	}
	if cfg.NoDelay != nil {
		if err := c.SetNoDelay(*cfg.NoDelay); err != nil {
			return err
		}
	}
	if cfg.DelayedSACK != nil {
		if err := c.SetDelayedSACK(cfg.DelayedSACK); err != nil {
			return err
		}
	}
	if cfg.ReadBuffer != nil {
		if err := c.SetReadBuffer(*cfg.ReadBuffer); err != nil {
			return err
		}
	}
	if cfg.WriteBuffer != nil {
		return c.SetWriteBuffer(*cfg.WriteBuffer)
	}
	return nil
}

type tlsSetup struct {
	policy   *Endpoint
	role     Role
	evidence *tlsEvidence
}

// establish is shared by synchronous adoption and the tracked accept loop.
// Publish evidence before allowing Diameter callbacks or reads.
func (c *conn) establish(ctx context.Context) (stageName string, resultErr error) {
	p := c.owner
	setup := p.pendingDTLS
	var tc *tls.Conn
	if setup != nil {
		p.pendingDTLS = nil
		defer close(c.handshakeDone)
	} else {
		var ok bool
		tc, ok = c.rwc.(*tls.Conn)
		if !ok || p.security.Load() != nil {
			return "", ctx.Err()
		}
	}
	started := time.Now()
	completed := false
	c.server.counters.handshakes.Add(1)
	c.emit(Event{Kind: EventHandshakeStarted, Layer: LayerSecurity})
	defer func() {
		c.server.counters.handshakes.Add(-1)
		e := Event{Kind: EventHandshakeCompleted, Layer: LayerSecurity, Outcome: OutcomeSuccess, Duration: time.Since(started)}
		if resultErr != nil || !completed {
			c.server.counters.failed.Add(1)
			e.Kind = EventHandshakeFailed
			e.Outcome = OutcomeFailure
			if resultErr != nil {
				e.Reason = ClassifyReason(resultErr)
			} else {
				e.Reason = ReasonInternalError
			}
			if stageName == "authorization" {
				c.emit(Event{Kind: EventAuthenticationRejected, Layer: LayerSecurity, Reason: e.Reason, Outcome: OutcomeRejected})
			}
		}
		c.emit(e)
	}()
	if setup != nil {
		stage, err := c.establishDTLS(ctx, setup)
		if err != nil {
			return stage, err
		}
		completed = true
		return "", nil
	}
	if c.tlsState.Load() == nil {
		defer close(c.handshakeDone)
		if stage, err := c.handshakeTLS(ctx, tc); err != nil {
			return stage, err
		}
	}
	cs := tc.ConnectionState()
	var ep Endpoint
	var role Role
	var ev tlsEvidence
	if setup := p.pendingTLS; setup != nil {
		if setup.policy != nil {
			ep = *setup.policy
		}
		role = setup.role
		ev = *setup.evidence
		p.pendingTLS = nil
	}
	state, err := ep.tlsState(ctx, cs, role, ev)
	if err != nil {
		return "authorization", err
	}
	p.security.Store(&state)
	c.tlsState.Store(&cs)
	completed = true
	return "", nil
}
