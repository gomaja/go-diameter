package peer

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/internal/base"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
	"github.com/gomaja/go-diameter/diam/internal/resource"
	"github.com/gomaja/go-diameter/diam/internal/transport"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

func deferWriteClose(c diam.Conn) transport.WriteCloseGuard {
	for c != nil {
		if guard, ok := transport.DeferWriteClose(c); ok {
			return guard
		}
		if n, ok := c.(interface{ Unwrap() diam.Conn }); ok {
			c = n.Unwrap()
		} else {
			return transport.WriteCloseGuard{}
		}
	}
	return transport.WriteCloseGuard{}
}

func abortConnection(c diam.Conn) {
	if c == nil {
		return
	}
	for cur := c; cur != nil; {
		if _, ok := transport.Abort(cur); ok {
			return
		}
		u, hasUnwrap := cur.(interface{ Unwrap() diam.Conn })
		if !hasUnwrap {
			break
		}
		cur = u.Unwrap()
	}
	if raw := c.Connection(); raw != nil {
		if aborter, ok := raw.(interface{ Abort() error }); ok {
			_ = aborter.Abort()
		}
	}
	c.Close()
}

// transportDeadlineConn reuses a single per-session wrapper on session.writer()
// so Message.WriteToContext uses the pooled serializer while passing the
// manager-owned write deadline explicitly into native connections without
// allocating a derived deadline context or altering SCTPWriteTimeoutPolicy.
type transportDeadlineConn struct {
	diam.Conn
	deadline time.Time
}

func (dc *transportDeadlineConn) Unwrap() diam.Conn { return dc.Conn }

func (dc *transportDeadlineConn) WriteStreamContext(ctx context.Context, b []byte, stream uint) (int, error) {
	if !dc.deadline.IsZero() {
		if n, err, ok := transport.WriteWithTransportDeadline(dc.Conn, ctx, b, stream, true, dc.deadline); ok {
			return n, err
		}
		writeCtx, cancel := context.WithDeadline(ctx, dc.deadline)
		n, err := dc.Conn.WriteStreamContext(writeCtx, b, stream)
		cancel()
		return n, err
	}
	return dc.Conn.WriteStreamContext(ctx, b, stream)
}

// ErrQueueFull reports that a session's outbound application write queue is
// saturated. Manager fails over unsent application requests to another eligible
// peer without closing the healthy connection, and returns ErrQueueFull when no
// eligible alternate can admit the request.
var ErrQueueFull = diam.ErrQueueFull

var errQueueFull = ErrQueueFull

// queueCharge follows one queue entry. Store the admission size so later
// edits cannot change the debit.
type queueCharge struct {
	permit *resource.Permit
	size   int64
}

// Protocol holds, overload jobs and channel producers use different locks.
// Reserve the local balance atomically before charging the shared runtime.
func (s *session) chargeQueue(size int64) (queueCharge, *queueRejection) {
	limit := s.m.cfg.Limits.MaxQueuedBytes
	for {
		used := s.queuedBytes.Load()
		if size < 0 || limit > 0 && size > limit-used {
			return queueCharge{}, &queueRejection{ErrQueueFull, diam.ResourceQueuedBytes, limit, used}
		}
		if s.queuedBytes.CompareAndSwap(used, used+size) {
			break
		}
	}
	p, err := s.m.cfg.Runtime.ResourceController().Acquire(context.Background(), s.closed, resource.Queued, size, resource.Reject)
	if err != nil {
		s.queuedBytes.Add(-size)
		return queueCharge{}, runtimeRejection(err)
	}
	return queueCharge{permit: p, size: size}, nil
}

func (s *session) releaseQueue(q queueCharge) {
	q.permit.Release()
	s.queuedBytes.Add(-q.size)
}

type writeRequest struct {
	queued         queueCharge
	protocolToken  uint64
	protocolSource protocol.Input
	msg            *diam.Message
	ctx            context.Context
	enqueuedAt     time.Time
	deadline       time.Time
	closeAfter     bool
	pending        *pendingRequest
	required       bool
	reply          *diam.ProtocolErrorEvent
	replyDelivery  *protocolDelivery
}
type incoming struct {
	queued     queueCharge
	receivedAt time.Time
	sequence   uint64
	msg        *diam.Message
	err        *diam.MessageError
	delivery   *protocolDelivery
}
type protocolWrite struct {
	ticket     *diam.RequestWrite
	command    uint32
	fatalReply *fatalReplyCompletion
	workDone   func()
}

// Retain the full frame charge even when only some AVPs decoded
// (RFC 6733 §3, Verified Erratum 3805).
func retainedSize(msg *diam.Message) int64 {
	if msg == nil {
		return 0
	}
	size, err := msg.SerializedLength()
	if err != nil {
		return -1
	}
	return max(int64(size), int64(msg.Header.MessageLength))
}

type heldInput struct {
	queued     queueCharge
	input      protocol.Input
	workDone   func()
	fatalReply *fatalReplyCompletion
}

func (s *session) releaseHeldInputs(held []heldInput) {
	for i := range held {
		s.releaseQueue(held[i].queued)
		if held[i].fatalReply != nil {
			held[i].fatalReply.complete()
		}
		if held[i].workDone != nil {
			held[i].workDone()
		}
	}
}

type session struct {
	advertisedApplications []uint32
	negotiatedApplications []uint32
	remoteRelay            bool

	exchange              protocol.ExchangeObservation
	capabilitiesStart     time.Time
	security              diam.SecurityState
	abortScheduled        sync.Once
	execMu                sync.Mutex
	execClosed            bool
	appExec               *peerAppExecutor
	overloadExec          *peerOverloadExecutor
	handlersInFlight      atomic.Int64
	handlerConn           *requestHandlerConn
	coreMu                sync.Mutex
	core                  *protocol.Core
	coreID                protocol.Connection
	startup               []protocol.Effect
	held                  []heldInput // guarded by coreMu
	heldBytes             int64       // guarded by coreMu
	heldClosed            bool        // guarded by coreMu; prevents post-close Hold installation
	beforeHoldInstall     func()      // test-only hook between trackConnectionWork and held install
	beforeRoutingPublish  func()      // test-only barrier after CEA replay
	beforeOverloadAddWork func()      // test-only hook before overload Manager.tryAddWork
	replayingWorkDone     func()      // actor-only transport work token during replayHeld
	coreEffects           []protocol.Effect
	coreEffectSpare       []protocol.Effect
	coreTimers            [protocol.ReceiverDisconnectTimer + 1]Timer
	coreWrites            map[uint64]protocolWrite
	coreTimeouts          chan protocol.Input
	retired               atomic.Bool
	closing               atomic.Bool // logical Closing, before DPR/DPA effects
	terminal              atomic.Bool // committed rejection or local close, before transport completion
	dpaCompleted          atomic.Bool // local DPR/DPA completed; closeOwnedSessions should close directly without waiting on s.closed
	forceClosed           atomic.Bool // asynchronous abort/close already started; actor teardown must not block in synchronous Close()
	retireErr             error
	acceptCleaned         bool // guarded by Manager.mu
	admitted              atomic.Bool
	ceaState              atomic.Uint32 // 0=idle, 1=publishing, 2=cancelled (mutually exclusive CEA publish vs shutdown)
	ceaWritten            atomic.Bool   // responder CEA physically written and committed on actor
	watchdogInterval      time.Duration
	watchdogStream        uint
	retireOnce            sync.Once
	meta                  *smpeer.Metadata
	m                     *Manager
	requests              *diam.PendingRequests
	c                     diam.Conn
	actor                 *actor
	gen                   uint64
	inbound               bool
	firstMu               sync.Mutex
	writes                chan writeRequest
	appWriteLimit         int // reserves headroom in writes for base protocol controls when > 0
	beforeAdmission       func()
	afterAdmission        func()
	beforePublication     func(*diam.Message)
	beforeInFlightScan    func() // observes drain inspection in tests; nil in use
	ingressMu             sync.Mutex
	queuedBytes           atomic.Int64
	ingressSequence       uint64 // guarded by ingressMu; successful admissions only
	ingressClosed         bool
	ingress               chan incoming
	closed                chan struct{}
	sealOnce              sync.Once
	transportCloseOnce    sync.Once
	transportAbortOnce    sync.Once
	deadlineConn          transportDeadlineConn // owned exclusively by session.writer()
	cerRequest            *diam.Message
}

func (m *Manager) newSession(c diam.Conn, a *actor, gen uint64, inbound bool) *session {
	writeCap := m.writeQueueCap()
	ctrlReserve := max(16, min(writeCap, 64))
	s := &session{
		security:      base.ConnectionSecurity(c),
		m:             m,
		c:             c,
		actor:         a,
		gen:           gen,
		inbound:       inbound,
		writes:        make(chan writeRequest, writeCap+ctrlReserve),
		appWriteLimit: writeCap,
		ingress:       make(chan incoming, m.ingressQueueCap()),
		closed:        make(chan struct{}),
	}
	s.handlerConn = &requestHandlerConn{Conn: c, s: s}
	if err := s.initProtocol(); err != nil {
		m.reportLocal(s, nil, "peer: protocol initialization failed; closing connection", err)
		c.Close()
		return nil
	}
	if tracker, ok := diam.ConnAs[interface{ PendingRequests() *diam.PendingRequests }](c); ok {
		s.requests = tracker.PendingRequests()
	}
	// Close sets closing under this lock before it waits for session workers.
	m.mu.Lock()
	if m.closing || c.Closed() || !s.securityLive() || a != nil && (a.retiring.Load() || !a.leaseLive()) {
		m.mu.Unlock()
		s.close()
		return nil
	}
	m.sessions[c] = s
	m.wg.Add(3)
	m.mu.Unlock()
	if inbound {
		s.runProtocol(protocol.Input{Kind: protocol.Start}, s.takeStartup(), nil)
	}
	go s.writer()
	go s.watch()
	go s.dispatch()
	return s
}
func (s *session) enqueue(msg *diam.Message) error {
	return s.enqueueIncoming(incoming{msg: msg})
}
func (s *session) enqueueIncoming(in incoming) error {
	var rejected *queueRejection
	if s.m.cfg.Observer != nil || s.m.cfg.LogMode != 0 {
		defer func() { s.observeQueue(rejected) }()
	}
	s.ingressMu.Lock()
	defer s.ingressMu.Unlock()
	if s.ingressClosed || s.isRetired() {
		return net.ErrClosed
	}
	if in.msg != nil {
		size := in.msg.Len()
		// A malformed frame can have only a partially decoded AVP tree.
		if in.err != nil && in.msg.Header != nil {
			size = max(size, int(in.msg.Header.MessageLength))
		}
		in.queued, rejected = s.chargeQueue(int64(size))
		if rejected != nil {
			return rejected.err
		}
	}
	in.receivedAt = s.m.now()
	in.sequence = s.ingressSequence + 1
	select {
	case s.ingress <- in:
		s.ingressSequence = in.sequence
		return nil
	default:
		s.releaseQueue(in.queued)
		rejected = fullQueue(cap(s.ingress))
		return errQueueFull
	}
}

func (s *session) receiveBarrier() uint64 {
	s.ingressMu.Lock()
	defer s.ingressMu.Unlock()
	return s.ingressSequence
}
func (s *session) dispatch() {
	defer s.m.wg.Done()
	defer func() {
		a, gen := s.binding()
		if a != nil && !s.isRetired() {
			// RFC 6733 §5.5.4: answers read on this connection reach the
			// actor before its disconnect can fail their pending requests over.
			a.post(event{kind: connGone, s: s, gen: gen})
		}
	}()
	dispatch := func(in incoming) {
		s.releaseQueue(in.queued)
		if s.isRetired() {
			if in.delivery != nil {
				in.delivery.finish()
			}
			return
		}
		if in.delivery == nil {
			if in.err != nil {
				if a, _ := s.binding(); a != nil {
					a.post(event{kind: wireEvent, s: s, msg: in.msg, messageErr: in.err, receivedAt: in.receivedAt, receiveSequence: in.sequence})
				} else {
					s.applyProtocol(protocol.Input{Kind: protocol.Receive, Message: in.msg, Error: in.err, ErrorInput: true, At: in.receivedAt, Sequence: in.sequence}, nil)
				}
			} else {
				s.m.processDIAMAt(s, in.msg, in.receivedAt, in.sequence)
			}
			return
		}
		d := in.delivery
		if in.err != nil {
			if a, _ := s.binding(); a != nil {
				a.commit(event{kind: wireEvent, s: s, msg: in.msg, messageErr: in.err, receivedAt: in.receivedAt, receiveSequence: in.sequence}, d)
			} else {
				s.applyProtocol(protocol.Input{Kind: protocol.Receive, Message: in.msg, Error: in.err, ErrorInput: true, At: in.receivedAt, Sequence: in.sequence}, d)
			}
		} else {
			s.m.processDIAMAt(s, in.msg, in.receivedAt, in.sequence, d)
		}
		d.finish()
	}

	for {
		select {
		case <-s.closed:
			// Closure seals admission. Drain every message admitted before it;
			// the actor receives connGone only after those wire events.
			for {
				select {
				case in := <-s.ingress:
					dispatch(in)
				default:
					return
				}
			}
		case in := <-s.ingress:
			dispatch(in)
		case in := <-s.coreTimeouts:
			s.postProtocol(in)
		}
	}
}
func (s *session) binding() (*actor, uint64) {
	s.firstMu.Lock()
	defer s.firstMu.Unlock()
	return s.actor, s.gen
}
func (s *session) bind(a *actor, gen uint64) bool {
	s.firstMu.Lock()
	if a.retiring.Load() || !a.leaseLive() {
		s.firstMu.Unlock()
		s.close()
		return false
	}
	if s.isRetired() {
		s.firstMu.Unlock()
		return false
	}
	s.actor = a
	s.gen = gen
	s.firstMu.Unlock()
	return true
}
func (s *session) send(msg *diam.Message, closeAfter bool) error {
	return s.sendWrite(writeRequest{msg: msg, closeAfter: closeAfter})
}
func (s *session) sendWrite(w writeRequest) error {
	var rejected *queueRejection
	if s.m.cfg.Observer != nil || s.m.cfg.LogMode != 0 {
		defer func() { s.observeQueue(rejected) }()
	}
	if w.msg == nil {
		return ErrInvalidRequest
	}
	size := w.msg.Len()
	if err := diam.CheckMessageSize(s.c, size); err != nil {
		return err
	}
	if s.beforeAdmission != nil {
		s.beforeAdmission()
	}
	if !s.leaseAllowsWrite(w) {
		return ErrLeaseExpired
	}
	s.ingressMu.Lock()
	defer s.ingressMu.Unlock()
	if s.isRetired() {
		return errors.Join(net.ErrClosed, diam.ErrConnectionRetired)
	}
	select {
	case <-s.closed:
		return net.ErrClosed
	default:
	}
	if used := len(s.writes); w.pending != nil && s.appWriteLimit > 0 && used >= s.appWriteLimit {
		rejected = fullQueue(s.appWriteLimit)
		rejected.current = int64(used)
		return ErrQueueFull
	}
	w.queued, rejected = s.chargeQueue(int64(size))
	if rejected != nil {
		return rejected.err
	}
	if w.closeAfter {
		// A queued terminal answer must veto renewal even while its writer
		// is stalled (RFC 6733 §§2.5, 5.3, 7.1.3).
		s.terminal.Store(true)
	}
	select {
	case s.writes <- w:
		return nil
	default:
		s.releaseQueue(w.queued)
		rejected = fullQueue(cap(s.writes))
		return ErrQueueFull
	}
}
func (s *session) releaseControl(hop uint32) {
	s.m.pendingMu.Lock()
	delete(s.m.controls[s], hop)
	if len(s.m.controls[s]) == 0 {
		delete(s.m.controls, s)
	}
	s.m.pendingMu.Unlock()
}

const (
	ceaStateIdle       uint32 = 0
	ceaStatePublishing uint32 = 1
	ceaStateCancelled  uint32 = 2
)

func (s *session) close() {
	s.sealClose(true, false)
	s.closeTransport(false)
}
func (s *session) closeObserved() {
	s.sealClose(false, false)
	s.closeTransport(false)
}

// forceCloseAsync seals all in-memory session state and pending-request
// failover synchronously without blocking on physical transport teardown or
// configured loggers, then aborts/closes the underlying connection asynchronously.
func (s *session) forceCloseAsync() {
	s.forceClosed.Store(true)
	s.sealClose(true, true)
	s.scheduleAbort()
}

var droppedLogWorkers = resource.NewPool(2)
var fallbackAbortPool = resource.NewPool(diam.DefaultServerLimits().MaxAbortWorkers)

func (s *session) abortWorkers() *resource.Pool {
	if s.m != nil && s.m.abortPool != nil {
		return s.m.abortPool
	}
	return fallbackAbortPool
}
func (s *session) scheduleAbort() {
	s.abortScheduled.Do(func() { s.abortWorkers().Submit(func() { s.closeTransport(true) }) })
}

func (s *session) sealClose(immediate, asyncLog bool) {
	if immediate {
		s.abortProtocol()
	}
	var (
		droppedHeld   []heldInput
		droppedWrites []protocolWrite
		droppedApp    []peerAppItem
	)
	s.sealOnce.Do(func() {
		s.coreMu.Lock()
		for i, timer := range s.coreTimers {
			if timer != nil {
				timer.Stop()
				s.coreTimers[i] = nil
			}
		}
		s.heldClosed = true
		droppedHeld = s.takeHeldLocked()
		for tok, pw := range s.coreWrites {
			if pw.fatalReply != nil {
				droppedWrites = append(droppedWrites, pw)
				pw.fatalReply = nil
				s.coreWrites[tok] = pw
			}
		}
		s.coreMu.Unlock()
		s.ingressMu.Lock()
		if immediate && !s.isRetired() {
			s.terminal.Store(true)
		}
		s.ingressClosed = true
		close(s.closed)
		s.ingressMu.Unlock()
		// Close executors and release all WaitGroup/work-tracker accounting
		// purely in-memory under sealOnce, deferring potentially blocking
		// diagnostic logging until after sealOnce completes.
		droppedApp = s.closeExecutors()
		s.m.pendingMu.Lock()
		if s.requests != nil {
			for hop := range s.m.controls[s] {
				s.requests.ReleaseControlHopByHop(hop)
			}
		}
		delete(s.m.controls, s)
		s.m.pendingMu.Unlock()
	})
	s.releaseHeldInputs(droppedHeld)
	for i := range droppedWrites {
		droppedWrites[i].fatalReply.complete()
	}
	if len(droppedApp) > 0 {
		logDropped := func() {
			for _, item := range droppedApp {
				s.m.logFailure(s, item.msg, "", slog.LevelWarn, "peer: request handler dropped; connection closed", net.ErrClosed)
			}
		}
		if asyncLog {
			droppedLogWorkers.Submit(logDropped)
		} else {
			logDropped()
		}
	}
	if immediate {
		s.m.failoverSession(s)
	}
}

func (s *session) closeTransport(abort bool) {
	if s.c == nil {
		return
	}
	if abort {
		s.transportAbortOnce.Do(func() {
			abortConnection(s.c)
		})
		return
	}
	s.transportCloseOnce.Do(func() {
		s.c.Close()
	})
}
func (s *session) writer() {
	defer s.m.wg.Done()
	defer func() {
		for {
			select {
			case w := <-s.writes:
				s.releaseQueue(w.queued)
				if w.protocolToken != 0 {
					s.finishProtocolWriter(w, protocol.SkippedStage, 0, diam.ErrConnectionRetired)
				}
			default:
				return
			}
		}
	}()
	for {
		select {
		case <-s.closed:
			return
		case w := <-s.writes:
			s.releaseQueue(w.queued)
			if s.writeOne(w) {
				return
			}
		}
	}
}

// writeOne retains a selected request's identifier until the native writer has
// returned, even if logical completion removed the Manager's pending entry.
func (s *session) writeOne(w writeRequest) bool {
	if w.protocolToken != 0 {
		return s.writeProtocol(w)
	}
	if s.isRetired() {
		return true
	}
	if w.pending != nil {
		if w.ctx != nil && w.ctx.Err() != nil {
			s.m.releaseAttempt(s, w.pending)
			s.m.complete(w.pending, nil, w.ctx.Err())
			return false
		}
		if !w.deadline.IsZero() && !time.Now().Before(w.deadline) {
			s.m.failoverUnsentAttempt(s, w.pending, &diam.WriteError{Stage: diam.WriteQueue, Delivery: diam.NotSent, Err: os.ErrDeadlineExceeded})
			return false
		}
		s.m.pendingMu.Lock()
		if w.pending.done || w.pending.current != s || s.isRetired() || s.closing.Load() {
			s.m.pendingMu.Unlock()
			return false
		}
		attempt, ok := w.pending.entries[s]
		if !ok || attempt.actor != nil && attempt.actor.removal.Load() != nil {
			s.m.pendingMu.Unlock()
			return false
		}
		if s.requests != nil {
			attempt.write = s.requests.PrepareManagedWrite(w.msg.Header, w.pending.permit)
		}
		w.pending.entries[s] = attempt
		// RFC 6733 §3: completion cannot free a selected writer's Hop-by-Hop
		// ID while it still owns a queued native write with that same header.
		if s.m.controls[s] == nil {
			s.m.controls[s] = make(map[uint32]struct{})
		}
		s.m.controls[s][attempt.hop] = struct{}{}
		s.m.pendingMu.Unlock()
		defer func() {
			if attempt.write != nil {
				attempt.write.Release()
			}
			s.releaseControl(attempt.hop)
		}()
	}
	if s.beforePublication != nil {
		s.beforePublication(w.msg)
	}
	if w.pending != nil && s.closing.Load() {
		return false
	}
	if !s.leaseAllowsWrite(w) {
		if w.pending != nil {
			return s.rejectLeasedRequest(w.pending)
		}
		if w.required {
			s.m.reportLocal(s, w.msg, "peer: write failed; closing connection", ErrLeaseExpired)
		}
		s.close()
		if w.reply != nil {
			w.replyDelivery.replyFailed(s.m, w.reply)
		}
		return true
	}
	if w.pending != nil {
		if w.ctx != nil && w.ctx.Err() != nil {
			s.m.releaseAttempt(s, w.pending)
			s.m.complete(w.pending, nil, w.ctx.Err())
			return false
		}
		if !w.deadline.IsZero() && !time.Now().Before(w.deadline) {
			s.m.failoverUnsentAttempt(s, w.pending, &diam.WriteError{Stage: diam.WriteQueue, Delivery: diam.NotSent, Err: os.ErrDeadlineExceeded})
			return false
		}
		// Mark attempt.writing only immediately before physical publication so
		// requests removed while still queued never set T on first transmission.
		s.m.pendingMu.Lock()
		if w.pending.done || w.pending.current != s || s.isRetired() || s.closing.Load() {
			s.m.pendingMu.Unlock()
			return false
		}
		attempt, ok := w.pending.entries[s]
		if !ok || attempt.actor != nil && attempt.actor.removal.Load() != nil {
			s.m.pendingMu.Unlock()
			return false
		}
		if attempt.actor != nil && (s.m.routeSession(attempt.actor, w.msg.Header.ApplicationID) != s || !attempt.actor.discoveryDestination(w.msg)) {
			s.m.pendingMu.Unlock()
			return s.rejectLeasedRequest(w.pending)
		}
		attempt.writing = true
		w.pending.entries[s] = attempt
		s.m.pendingMu.Unlock()
	}
	writeCloseGuard := deferWriteClose(s.c)
	defer writeCloseGuard.Release()
	var (
		n   int64
		err error
	)
	if w.pending != nil {
		writeCtx := w.ctx
		if writeCtx == nil {
			writeCtx = context.Background()
		}
		if !w.deadline.IsZero() {
			s.deadlineConn.Conn = s.c
			s.deadlineConn.deadline = w.deadline
			n, err = w.msg.WriteToContext(writeCtx, &s.deadlineConn)
			s.deadlineConn.deadline = time.Time{}
		} else if w.ctx != nil && w.ctx.Done() != nil {
			n, err = w.msg.WriteToContext(w.ctx, s.c)
		} else {
			n, err = w.msg.WriteTo(s.c)
		}
	} else {
		n, err = w.msg.WriteTo(s.c)
	}
	if err == nil && n != int64(w.msg.Len()) {
		err = io.ErrShortWrite
	}
	if err == nil {
		if w.pending != nil {
			s.m.markSent(w.pending)
		}
		if w.closeAfter {
			s.close()
			return true
		}
		return false
	}
	if !w.required && (errors.Is(err, diam.ErrConnectionClosing) || errors.Is(err, diam.ErrRequestCompleted)) {
		// Closing and logical completion already dispose of this unsent leg.
		// Rejection at the native gate must not close other pending work.
		return false
	}
	if !w.required && isMessageLocalWriteError(err, s.c) {
		if w.pending != nil {
			s.m.markUnsent(s, w.pending)
			if w.ctx != nil && w.ctx.Err() != nil {
				s.m.releaseAttempt(s, w.pending)
				s.m.complete(w.pending, nil, w.ctx.Err())
				return false
			}
			s.m.logFailure(s, w.msg, "", slog.LevelWarn, "peer: message-local write rejected; keeping connection open", err)
			s.m.failoverUnsentAttempt(s, w.pending, err)
		}
		return false
	}
	if w.pending != nil {
		var we *diam.WriteError
		if errors.As(err, &we) && we.Delivery == diam.NotSent {
			// Delivery == NotSent proves zero bytes reached the transport even
			// though the error is connection-fatal; record unsent before logging
			// so concurrent SUSPECT/retirement failover keeps T clear if no
			// prior leg transmitted (RFC 6733 §3).
			s.m.markUnsent(s, w.pending)
			s.m.reportLocal(s, w.msg, "peer: write failed; closing connection", err)
			if w.ctx != nil && w.ctx.Err() != nil {
				s.m.releaseAttempt(s, w.pending)
				s.m.complete(w.pending, nil, w.ctx.Err())
			} else {
				s.m.failoverUnsentAttempt(s, w.pending, err)
			}
			s.close()
			return true
		}
		s.m.markSent(w.pending)
	}
	s.m.reportLocal(s, w.msg, "peer: write failed; closing connection", err)
	s.close()
	if w.reply != nil {
		w.replyDelivery.replyFailed(s.m, w.reply)
	}
	return true
}

// isMessageLocalWriteError reports whether err is a typed WriteError proving
// zero bytes were handed to the transport while the underlying connection
// remains open and usable (for example EMSGSIZE, ErrInvalidStream, gate timeout,
// caller cancellation, or confirmed zero-byte SCTP timeout under
// SCTPWriteTimeoutKeep).
func isMessageLocalWriteError(err error, c diam.Conn) bool {
	if err == nil {
		return false
	}
	var we *diam.WriteError
	if !errors.As(err, &we) || we.Delivery != diam.NotSent {
		return false
	}
	if c != nil && c.Closed() {
		return false
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, diam.ErrConnectionRetired) {
		return false
	}
	return true
}

// RFC 6733 §§13.1–13.2: fence traffic at the deadline independently of
// callback scheduling. Expiry belongs to this generation, never its replacement.
func (s *session) securityLive() bool {
	until := s.security.ValidUntil
	return until.IsZero() || s.m.clockNow().Before(until)
}

func (s *session) securityLiveAt(now time.Time) bool {
	until := s.security.ValidUntil
	return until.IsZero() || now.Before(until)
}

func (s *session) watch() {
	defer s.m.wg.Done()
	var expired chan struct{}
	if until := s.security.ValidUntil; !until.IsZero() {
		expired = make(chan struct{})
		timer := s.m.cfg.Clock.AfterFunc(until.Sub(s.m.cfg.Now()), func() { close(expired) })
		defer timer.Stop()
	}
	var timedOut bool
	select {
	case <-connectionDone(s.c):
	case <-s.closed:
	case <-expired:
		timedOut = true
	}
	if !s.isRetired() {
		if timedOut {
			s.observe(diam.EventSecurityExpiring, diam.LayerSecurity, diam.OutcomeFailure, diam.ReasonCertificateExpired)
			s.sealClose(true, true)
			s.closeTransport(true)
		} else {
			s.closeObserved()
		}
	}
	// A local close seals s.closed before Conn.Close finishes. That Close
	// can be fenced by Server retirement while this watcher joins closeOnce.
	// Recheck afterward so unregister cannot bypass the actor acknowledgement.
	if s.isRetired() {
		_ = s.m.HandleRetire(s.c, func() diam.RetirementReason {
			if l, ok := diam.ConnAs[diam.ConnLifecycle](s.c); ok {
				return l.RetirementReason()
			}
			return diam.SCTPAssociationRestart
		}())
	} else {
		s.m.unregister(s)
	}
}

// connectionDone honors the first wrapper exposing either lifecycle interface.
// At the same layer DispatchDone takes precedence: it waits for already-decoded
// answers to reach handlers before peer failover. An outer CloseNotifier still
// intercepts closure instead of being bypassed for an inner DispatchDone.
func connectionDone(c diam.Conn) <-chan struct{} {
	for c != nil {
		switch n := c.(type) {
		case interface{ DispatchDone() <-chan struct{} }:
			return n.DispatchDone()
		case diam.CloseNotifier:
			return n.CloseNotify()
		case interface{ Unwrap() diam.Conn }:
			c = n.Unwrap()
		default:
			return nil
		}
	}
	return nil
}

// A narrower application or realm scope leaves other traffic authorized.
// Only loss of the connection's security or entire lease stops the writer.
func (s *session) rejectLeasedRequest(p *pendingRequest) bool {
	s.m.failoverUnsentAttempt(s, p, ErrLeaseExpired)
	a, _ := s.binding()
	if s.securityLive() && (a == nil || a.leaseLive()) {
		return false
	}
	s.close()
	return true
}

// A live lease scopes originated application requests, but permits answers to
// the peer's requests, including protocol errors (RFC 6733 §7.1.3).
// Expiry permits only disconnect and terminal rejection, never application traffic.
func (s *session) leaseAllowsWrite(w writeRequest) bool {
	if !s.securityLive() {
		return false
	}
	msg := w.msg
	a, _ := s.binding()
	if a == nil {
		return true
	}
	if a.leaseLive() {
		if msg == nil || msg.Header == nil || msg.Header.ApplicationID == 0 || msg.Header.CommandFlags&diam.RequestFlag == 0 {
			return true
		}
		return s.m.routeSession(a, msg.Header.ApplicationID) == s && a.discoveryDestination(msg)
	}
	if msg == nil || msg.Header == nil || msg.Header.ApplicationID != 0 {
		return false
	}
	return msg.Header.CommandCode == diam.DisconnectPeer || w.closeAfter && msg.Header.CommandCode == diam.CapabilitiesExchange && msg.Header.CommandFlags&diam.RequestFlag == 0
}
