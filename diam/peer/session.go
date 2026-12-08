package peer

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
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

var errQueueFull = errors.New("peer: queue full")

type writeRequest struct {
	protocolToken  uint64
	protocolSource protocol.Input
	msg            *diam.Message
	closeAfter     bool
	pending        *pendingRequest
	required       bool
	reply          *diam.ProtocolErrorEvent
	replyDelivery  *protocolDelivery
}
type incoming struct {
	receivedAt time.Time
	sequence   uint64
	msg        *diam.Message
	err        *diam.MessageError
	delivery   *protocolDelivery
}
type protocolWrite struct {
	ticket    *diam.RequestWrite
	command   uint32
	replyDone chan struct{}
}

type session struct {
	handlerSlots       chan struct{}
	handlersInFlight   atomic.Int64
	handlerConn        *requestHandlerConn
	coreMu             sync.Mutex
	core               *protocol.Core
	coreID             protocol.Connection
	startup            []protocol.Effect
	coreEffects        []protocol.Effect
	coreEffectSpare    []protocol.Effect
	coreTimers         [protocol.ReceiverDisconnectTimer + 1]Timer
	coreWrites         map[uint64]protocolWrite
	coreTimeouts       chan protocol.Input
	retired            atomic.Bool
	closing            atomic.Bool // logical Closing, before DPR/DPA effects
	terminal           atomic.Bool // committed rejection or local close, before transport completion
	retireErr          error
	acceptCleaned      bool // guarded by Manager.mu
	admitted           atomic.Bool
	retireOnce         sync.Once
	meta               *smpeer.Metadata
	m                  *Manager
	requests           *diam.PendingRequests
	c                  diam.Conn
	actor              *actor
	gen                uint64
	inbound            bool
	firstMu            sync.Mutex
	writes             chan writeRequest
	beforeAdmission    func()
	afterAdmission     func()
	beforePublication  func(*diam.Message)
	beforeInFlightScan func() // observes drain inspection in tests; nil in use
	ingressMu          sync.Mutex
	ingressSequence    uint64 // guarded by ingressMu; successful admissions only
	ingressClosed      bool
	ingress            chan incoming
	closed             chan struct{}
	closeOnce          sync.Once
	cerRequest         *diam.Message
}

func (m *Manager) newSession(c diam.Conn, a *actor, gen uint64, inbound bool) *session {
	s := &session{m: m, c: c, actor: a, gen: gen, inbound: inbound, writes: make(chan writeRequest, m.cfg.Limits.Events), ingress: make(chan incoming, m.cfg.Limits.Events), closed: make(chan struct{})}
	s.handlerSlots = make(chan struct{}, m.cfg.Limits.HandlersPerConnection)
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
	if m.closing || c.Closed() || a != nil && (a.retiring.Load() || !a.leaseLive()) {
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
	s.ingressMu.Lock()
	defer s.ingressMu.Unlock()
	if s.ingressClosed || s.isRetired() {
		return net.ErrClosed
	}
	in.receivedAt = s.m.now()
	in.sequence = s.ingressSequence + 1
	select {
	case s.ingress <- in:
		s.ingressSequence = in.sequence
		return nil
	default:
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
	if w.msg == nil {
		return ErrInvalidRequest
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
	if w.closeAfter {
		// A queued terminal answer must veto renewal even while its writer
		// is stalled (RFC 6733 §§2.5, 5.3, 7.1.3).
		s.terminal.Store(true)
	}
	select {
	case s.writes <- w:
		return nil
	default:
		return errQueueFull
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
func (s *session) close() {
	s.closeWithFailover(true)
}
func (s *session) closeObserved() {
	s.closeWithFailover(false)
}
func (s *session) closeWithFailover(immediate bool) {
	if immediate {
		s.abortProtocol()
	}
	s.closeOnce.Do(func() {
		s.coreMu.Lock()
		for i, timer := range s.coreTimers {
			if timer != nil {
				timer.Stop()
				s.coreTimers[i] = nil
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
		s.m.pendingMu.Lock()
		delete(s.m.controls, s)
		s.m.pendingMu.Unlock()
		if immediate {
			s.m.failoverSession(s)
		}
		s.c.Close()
	})
}
func (s *session) writer() {
	defer s.m.wg.Done()
	defer func() {
		for {
			select {
			case w := <-s.writes:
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
		s.m.pendingMu.Lock()
		if w.pending.done || w.pending.current != s || s.isRetired() || s.closing.Load() {
			s.m.pendingMu.Unlock()
			return false
		}
		attempt := w.pending.entries[s]
		attempt.writing = true
		if s.requests != nil {
			attempt.write = s.requests.PrepareWrite(w.msg.Header)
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
		if w.required {
			s.m.reportLocal(s, w.msg, "peer: write failed; closing connection", ErrLeaseExpired)
		}
		s.close()
		if w.reply != nil {
			w.replyDelivery.replyFailed(s.m, w.reply)
		}
		return true
	}
	writeCloseGuard := deferWriteClose(s.c)
	defer writeCloseGuard.Release()
	n, err := w.msg.WriteTo(s.c)
	if err == nil && w.required && n != int64(w.msg.Len()) {
		err = io.ErrShortWrite
	}
	if !w.required && (errors.Is(err, diam.ErrConnectionClosing) || errors.Is(err, diam.ErrRequestCompleted)) {
		// Closing and logical completion already dispose of this unsent leg.
		// Rejection at the native gate must not close other pending work.
		return false
	}
	if err != nil {
		s.m.reportLocal(s, w.msg, "peer: write failed; closing connection", err)
		s.close()
		if w.reply != nil {
			w.replyDelivery.replyFailed(s.m, w.reply)
		}
		return true
	}
	if w.closeAfter {
		s.close()
		return true
	}
	return false
}

func (s *session) watch() {
	defer s.m.wg.Done()
	select {
	case <-connectionDone(s.c):
	case <-s.closed:
	}
	if !s.isRetired() {
		s.closeObserved()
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

// A live lease scopes originated application requests, but permits answers to
// the peer's requests, including protocol errors (RFC 6733 §7.1.3).
// Expiry permits only disconnect and terminal rejection, never application traffic.
func (s *session) leaseAllowsWrite(w writeRequest) bool {
	msg := w.msg
	a, _ := s.binding()
	if a == nil {
		return true
	}
	if a.leaseLive() {
		if msg == nil || msg.Header == nil || msg.Header.ApplicationID == 0 || msg.Header.CommandFlags&diam.RequestFlag == 0 || a.discovery.Load() == nil {
			return true
		}
		realm, err := destination(msg, avp.DestinationRealm)
		return err == nil && a.discoveryMessageIdentities(msg) && a.discoveryRealm(realm) && a.discoveryAllows(msg.Header.ApplicationID)
	}
	if msg == nil || msg.Header == nil || msg.Header.ApplicationID != 0 {
		return false
	}
	return msg.Header.CommandCode == diam.DisconnectPeer || w.closeAfter && msg.Header.CommandCode == diam.CapabilitiesExchange && msg.Header.CommandFlags&diam.RequestFlag == 0
}
