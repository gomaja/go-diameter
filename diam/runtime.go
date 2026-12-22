package diam

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"reflect"
	"sync"
	"time"

	"github.com/gomaja/go-diameter/diam/internal/transport"

	"github.com/gomaja/go-diameter/diam/internal/resource"
)

// Runtime shares admission across listeners, dialers and peer managers.
// Construct it with NewRuntime before sharing it.
type Runtime struct {
	Observer        Observer
	dispatcher      observerDispatcher
	limits          ServerLimits
	timeouts        Timeouts
	controller      *resource.Controller
	abort, shutdown *resource.Pool
	ctx             context.Context
	cancel          context.CancelFunc
	mu              sync.Mutex
	live            map[*physicalConn]struct{}
}

// NewRuntime validates the configuration and fills individual zero fields with finite defaults.
func NewRuntime(l ServerLimits, t Timeouts) (*Runtime, error) {
	if !defaults(&l, &t) {
		return nil, ErrInvalidLimits
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Runtime{
		limits:   l,
		timeouts: t,
		ctx:      ctx,
		cancel:   cancel,
		live:     make(map[*physicalConn]struct{}),
		abort:    resource.NewPool(l.MaxAbortWorkers),
		shutdown: resource.NewPool(l.MaxShutdownWorkers),
		controller: resource.New(map[string]int64{
			resource.Connections:     int64(l.MaxConnections),
			resource.Handshakes:      int64(l.MaxConcurrentHandshakes),
			resource.Unauthenticated: int64(l.MaxUnauthenticated),
			resource.Handlers:        int64(l.MaxTotalHandlers),
			resource.QueuedHandlers:  int64(l.MaxTotalQueuedHandlers),
			resource.Pending:         int64(l.MaxPendingRequests),
			resource.Waiters:         int64(l.MaxWriteWaiters),
			resource.Buffered:        l.MaxBufferedBytes,
			resource.Queued:          l.MaxQueuedBytes,
		}, l.SaturationPolicy == RejectImmediately),
	}, nil
}

// RuntimeStats contains independently sampled gauges and cumulative rejection
// counts. Byte gauges measure frame data, excluding Go object overhead.
type RuntimeStats struct {
	ObserverDrops, ObserverFailures                               uint64
	ActiveConnections, ActiveHandshakes, Unauthenticated          int64
	ActiveHandlers, QueuedHandlers, PendingRequests, WriteWaiters int64
	BufferedBytes, QueuedBytes                                    int64
	Rejections                                                    map[string]uint64
}

// Stats returns a fresh snapshot. Callers may modify its Rejections map.
func (r *Runtime) Stats() RuntimeStats {
	c := r.controller
	return RuntimeStats{ObserverDrops: r.dispatcher.Drops.Load(), ObserverFailures: r.dispatcher.Failures.Load(),
		ActiveConnections: c.Used(resource.Connections),
		ActiveHandshakes:  c.Used(resource.Handshakes),
		Unauthenticated:   c.Used(resource.Unauthenticated),
		ActiveHandlers:    c.Used(resource.Handlers),
		QueuedHandlers:    c.Used(resource.QueuedHandlers),
		PendingRequests:   c.Used(resource.Pending),
		WriteWaiters:      c.Used(resource.Waiters),
		BufferedBytes:     c.Used(resource.Buffered),
		QueuedBytes:       c.Used(resource.Queued),
		Rejections:        c.Rejections(),
	}
}

// Close stops admission and schedules remaining transports for abort.
// For graceful draining, shut down the owners before closing their runtime.
func (r *Runtime) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil {
		return
	}
	r.dispatcher.Close()
	r.controller.Close()
	r.cancel()
	for p := range r.live {
		r.abort.Submit(func() { _ = p.abort() })
	}
}

// ResourceController exposes the internal accounting domain to protocol adapters.
func (r *Runtime) ResourceController() *resource.Controller {
	if r == nil {
		return nil
	}
	return r.controller
}
func (r *Runtime) AbortPool() *resource.Pool { return r.abort }
func (w *response) Runtime() *Runtime        { return w.conn.server.runtime }

// ErrCapabilitiesExpired means the runtime deadline won the admission decision.
var ErrCapabilitiesExpired = errors.New("diam: capabilities exchange expired")

// CommitCapabilities completes the capabilities exchange for this generation.
// Repeated commits on a live generation and untracked connections are no-ops.
func CommitCapabilities(c Conn) error {
	w, ok := ConnAs[*response](c)
	if !ok || w.conn.owner.admission == nil {
		return nil
	}
	g := w.conn
	p := g.owner
	// Same lock order as renewal. Retirement and close cannot cross the
	// generation check while we decide admission.
	p.mu.Lock()
	defer p.mu.Unlock()
	a := p.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.current != g || p.current != g || g.retirement.Load() != 0:
		return ErrConnectionRetired
	case a.phase == admissionExpired:
		return ErrCapabilitiesExpired
	case p.closed || g.closed.Load() || g.writeFenced.Load() || a.phase == admissionReleased:
		return net.ErrClosed
	}
	a.finishLocked(admissionAdmitted)
	return nil
}

// MarkAuthenticated completes admission without reporting an expired generation.
func MarkAuthenticated(c Conn) { _ = CommitCapabilities(c) }

// Protocol handlers admit work independently of the transport. Both layers
// must charge the same runtime, even through nested middleware.
func (s *Server) checkHandlerRuntime() (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("diam: handler panicked during runtime discovery")
		}
	}()
	type runtimeOwner interface{ DiameterRuntime() *Runtime }
	seen := make(map[any]struct{})
	const maxHandlerChain = 1024
	for cur, depth := s.Handler, 0; cur != nil && depth < maxHandlerChain; depth++ {
		if v := reflect.ValueOf(cur); v.IsValid() && v.Comparable() {
			if _, dup := seen[cur]; dup {
				break
			}
			seen[cur] = struct{}{}
		}
		if owner, ok := cur.(runtimeOwner); ok {
			if owner.DiameterRuntime() != s.Runtime || s.Limits != (ServerLimits{}) {
				return errors.New("diam: conflicting handler and server runtimes")
			}
		}
		u, ok := cur.(interface{ Unwrap() Handler })
		if !ok {
			break
		}
		cur = u.Unwrap()
	}
	return nil
}

func (s *Server) initRuntime() error {
	s.runtimeOnce.Do(func() {
		s.mu.Lock()
		s.runtimeInit = true
		s.mu.Unlock()
		if s.runtimeErr = s.checkHandlerRuntime(); s.runtimeErr != nil {
			return
		}
		s.runtime = s.Runtime
		if s.Limits != (ServerLimits{}) {
			if s.runtime != nil {
				s.runtimeErr = ErrInvalidLimits
				return
			}
			s.runtime, s.runtimeErr = NewRuntime(s.Limits, Timeouts{})
		}
		if s.runtime != nil && (s.runtime.controller == nil || s.MaxConcurrentHandlers < 0 || s.MaxQueuedHandlers < 0) {
			s.runtimeErr = ErrInvalidLimits
		}
	})
	if s.runtimeErr != nil {
		return s.runtimeErr
	}
	if s.Limits == (ServerLimits{}) && s.Runtime != s.runtime {
		return errors.New("diam: server runtime changed after initialization")
	}
	return s.checkHandlerRuntime()
}

func (s *Server) handlerLimits() (int, int) {
	n, q := s.MaxConcurrentHandlers, s.MaxQueuedHandlers
	if r := s.runtime; r != nil {
		if n == 0 || n > r.limits.MaxConcurrentHandlers {
			n = r.limits.MaxConcurrentHandlers
		}
		if q == 0 || q > r.limits.MaxQueuedHandlers {
			q = r.limits.MaxQueuedHandlers
		}
	}
	return n, q
}

type admissionPhase uint8

const (
	admissionPending admissionPhase = iota
	admissionAdmitted
	admissionExpired
	admissionReleased
)

type admission struct {
	stats              *serverCounters
	r                  *Runtime
	connection, unauth *resource.Permit
	mu                 sync.Mutex
	timer              *time.Timer
	phase              admissionPhase
	current            *conn
	handshakeDeadline  time.Time
}

// finishLocked leaves pending exactly once. Preserve the winning decision
// through transport teardown so a late commit can still report expiration.
func (a *admission) finishLocked(phase admissionPhase) {
	if a.phase != admissionPending {
		return
	}
	a.phase = phase
	if a.timer != nil {
		a.timer.Stop()
		a.timer = nil
	}
	a.stats.awaiting.Add(-1)
	a.unauth.Release()
}

func (a *admission) release() {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.finishLocked(admissionReleased)
	a.mu.Unlock()
	a.connection.Release()
}

func (p *physicalConn) releaseAdmission() {
	if a := p.admission; a != nil {
		a.r.mu.Lock()
		delete(a.r.live, p)
		a.r.mu.Unlock()
		a.release()
	}
}

func (c *conn) startCapabilities() {
	if a := c.owner.admission; a != nil {
		a.mu.Lock()
		if a.current == c && a.phase == admissionPending && a.timer == nil {
			a.timer = time.AfterFunc(a.r.timeouts.Capabilities, c.expireCapabilities)
		}
		a.mu.Unlock()
	}
}

func (c *conn) expireCapabilities() {
	a := c.owner.admission
	a.mu.Lock()
	if a.current != c || a.phase != admissionPending {
		a.mu.Unlock()
		return
	}
	a.finishLocked(admissionExpired)
	a.mu.Unlock()
	// The worker may run after renewal. Only abort this generation.
	a.r.abort.Submit(func() { _ = c.abort() })
}

func (s *Server) reserve(ctx context.Context) (*admission, error) {
	if err := s.initRuntime(); err != nil {
		return nil, err
	}
	r := s.runtime
	if r == nil {
		return nil, nil
	}
	stop := s.stopSignal()
	p, err := r.controller.Acquire(ctx, stop, resource.Connections, 1, resource.Policy)
	if err != nil {
		return nil, err
	}
	u, err := r.controller.Acquire(ctx, stop, resource.Unauthenticated, 1, resource.Policy)
	if err != nil {
		p.Release()
		return nil, err
	}
	s.counters.awaiting.Add(1)
	return &admission{stats: &s.counters, r: r, connection: p, unauth: u}, nil
}

func (c *conn) attach(a *admission) bool {
	if a == nil {
		return true
	}
	p := c.owner
	p.admission = a
	a.current = c
	p.writeGate.controller = a.r.controller
	a.r.mu.Lock()
	defer a.r.mu.Unlock()
	if a.r.ctx.Err() != nil {
		return false
	}
	a.r.live[p] = struct{}{}
	return true
}

// DialWithContext reserves capacity before invoking a custom transport dialer.
// A returned TLS connection is negotiated under the same handshake budget.
func (s *Server) DialWithContext(ctx context.Context, dial func(context.Context) (net.Conn, error)) (Conn, error) {
	kind := TCP
	if isSCTPNetwork(s.Network) {
		kind = SCTP
	}
	return s.open(ctx, nil, dial, nil, RoleClient, kind)
}

// DialEndpointWithContext validates ep and reserves runtime capacity before
// invoking dial, then enforces ep's transport and security policy on the result.
func (s *Server) DialEndpointWithContext(ctx context.Context, ep Endpoint, dial func(context.Context) (net.Conn, error)) (Conn, error) {
	if ep.kind == DTLSOverSCTP && !nativeDTLS {
		return s.rejectDial(ep.kind, ErrUnsupportedPlatform)
	}
	return s.dialEndpointWithContext(ctx, ep, dial)
}

func (s *Server) dialEndpointWithContext(ctx context.Context, ep Endpoint, dial func(context.Context) (net.Conn, error)) (Conn, error) {
	if err := ep.validateRole(RoleClient); err != nil {
		return s.rejectDial(ep.kind, err)
	}
	return s.open(ctx, nil, dial, &ep, RoleClient, ep.kind)
}

func (s *Server) shutdownContext() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dialCtx == nil {
		s.dialCtx, s.stopDials = context.WithCancel(context.Background())
		if s.closed {
			s.stopDials()
		}
	}
	return s.dialCtx
}

func (s *Server) open(ctx context.Context, raw net.Conn, dial func(context.Context) (net.Conn, error), ep *Endpoint, role Role, kind Transport) (result Conn, resultErr error) {
	var started time.Time
	if dial != nil {
		started = time.Now()
		s.emit(Event{Layer: LayerTransport, Kind: EventDialStarted, Direction: DirectionOutbound, Transport: kind})
	}
	defer func() {
		if resultErr == nil {
			return
		}
		if role == RoleServer {
			s.rejected(resultErr)
			return
		}
		s.limit(resultErr)
		if dial != nil {
			s.emit(Event{Layer: LayerTransport, Kind: EventDialFailed, Direction: DirectionOutbound, Transport: kind, Outcome: OutcomeFailure, Reason: ClassifyReason(resultErr), Duration: time.Since(started)})
		}
	}()
	if err := s.initRuntime(); err != nil {
		closeInspected(raw)
		return nil, err
	}
	if s.runtime != nil {
		limit := s.runtime.timeouts.Connect
		if _, secure := raw.(*tls.Conn); raw != nil && (secure || ep != nil && ep.kind == TLSOverTCP) {
			limit = min(limit, s.runtime.timeouts.Handshake)
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
		shutdown := s.shutdownContext()
		stopRuntime := context.AfterFunc(s.runtime.ctx, cancel)
		defer stopRuntime()
		stop := context.AfterFunc(shutdown, cancel)
		defer stop()
	}
	a, err := s.reserve(ctx)
	if err != nil {
		closeInspected(raw)
		return nil, err
	}
	transferred := false
	attached := false
	tracked := false
	defer func() {
		if !transferred && !attached {
			a.release()
		}
	}()
	if ep != nil && ep.kind == DTLSOverSCTP {
		wait, release, admitErr := s.admitDTLS(ctx, *ep, a)
		defer release()
		if admitErr != nil {
			closeInspected(raw)
			return nil, admitErr
		}
		ctx = wait
	}
	if dial != nil {
		raw, err = dial(ctx)
		if err != nil {
			closeInspected(raw)
			return nil, err
		}
	}
	c, err := s.prepareConn(raw, ep, role)
	if err != nil {
		return nil, err
	}
	c.accepted = role == RoleServer
	if setup := c.owner.pendingDTLS; setup != nil {
		setup.admitted = true
	}
	defer func() {
		if !transferred {
			_ = c.owner.abortTransport()
			if attached {
				c.owner.releaseAdmission()
			}
			if tracked {
				c.finishInit(false)
				c.finishGeneration()
				s.untrackConn(c)
				close(c.owner.done)
			}
		}
	}()
	if !c.attach(a) {
		return nil, ErrRuntimeClosed
	}
	attached = true
	if c.accepted || a != nil || c.owner.pendingDTLS != nil {
		if !s.trackConn(c) {
			return nil, ErrServerClosed
		}
		tracked = true
	}
	if ep != nil || a != nil || dial != nil {
		if _, err = c.establish(ctx); err != nil {
			return nil, err
		}
	}
	transferred = true
	c.registered()
	if c.Transport() != TLSOverTCP || c.owner.security.Load() != nil {
		c.owner.establishedAt.Store(time.Now().UnixNano())
	}
	if dial != nil {
		c.emit(Event{Kind: EventDialCompleted, Layer: LayerTransport, Outcome: OutcomeSuccess, Duration: time.Since(started)})
	}
	go c.serve()
	return c.writer, nil
}

// Malformed wrapper chains remain caller-owned because Close may recurse.
func closeInspected(raw net.Conn) {
	if _, _, err := transport.InspectConn(raw); err == nil {
		_ = raw.Close()
	}
}

// One socket may wait on the accept loop of each busy listener. Idle listeners
// consume no slots. The handshake deadline starts as soon as the socket is ours.
func (s *Server) reserveAccepted(ctx context.Context, raw net.Conn, ep *Endpoint) (*admission, error) {
	_, secure := raw.(*tls.Conn)
	if s.runtime == nil || !secure && (ep == nil || !ep.kind.IsSecure()) {
		return s.reserve(ctx)
	}
	timeout := s.runtime.timeouts.Handshake
	if ep != nil && ep.kind == DTLSOverSCTP {
		timeout = ep.dtlsTimeout(s.runtime)
	}
	wait, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	a, err := s.reserve(wait)
	if err == nil {
		a.handshakeDeadline, _ = wait.Deadline()
	}
	return a, err
}
