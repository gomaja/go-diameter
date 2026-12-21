package peer

import (
	"fmt"
	"sync"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
)

// protocolDelivery reserves completion storage with the admitted work. The
// actor commits without calling an observer; the reporting worker delivers
// synchronously after releasing Server admission (RFC 6733 §§5.6, 5.6.1).
type protocolDelivery struct {
	priorReply *protocolDelivery
	done       chan struct{}
	once       sync.Once
	// delivered is guarded by replyMu; declaring it here keeps
	// protocolDelivery in its allocation size class.
	delivered     bool
	request       bool // consumer owns dispatch and the admitted handler accounting
	drainReject   bool // consumer owns non-blocking overload rejection during Drain
	notifications []diam.ProtocolErrorEvent
	replyMu       sync.Mutex
	failedReply   *diam.ProtocolErrorEvent
	fatalReply    *fatalReplyCompletion
}

func newProtocolDelivery() *protocolDelivery { return &protocolDelivery{done: make(chan struct{})} }
func (d *protocolDelivery) finish()          { d.once.Do(func() { close(d.done) }) }

// hasPendingDelivery checks whether off-actor delivery work is needed and
// atomically latches delivered=true when empty so a concurrent failedReply
// delivers directly rather than stranding in d.failedReply.
func (d *protocolDelivery) hasPendingDelivery() bool {
	if len(d.notifications) != 0 || d.request || d.drainReject {
		return true
	}
	d.replyMu.Lock()
	if d.failedReply != nil {
		d.replyMu.Unlock()
		return true
	}
	d.delivered = true
	d.replyMu.Unlock()
	return false
}

// A fatal decode decision may queue one answer before the reader closes the
// transport. Its completion is independent of actor feedback and reporting.
// Only that error path allocates channels or schedules a write-completion bound.
type fatalReplyCompletion struct {
	done    chan struct{}
	expired chan struct{}
	timer   Timer
	once    sync.Once
	claimed bool // true once a queued protocol write owns completing done
}

func newFatalReplyCompletion(clock Clock, timeout time.Duration, onExpire func()) *fatalReplyCompletion {
	r := &fatalReplyCompletion{done: make(chan struct{}), expired: make(chan struct{})}
	r.timer = clock.AfterFunc(timeout, func() {
		expiredNow := false
		r.once.Do(func() {
			expiredNow = true
		})
		if expiredNow {
			if onExpire != nil {
				onExpire()
			}
			close(r.expired)
		}
	})
	return r
}

func (r *fatalReplyCompletion) complete() {
	if r != nil {
		r.once.Do(func() {
			if r.timer != nil {
				r.timer.Stop()
			}
			close(r.done)
		})
	}
}

func (d *protocolDelivery) waitFatalReply(s *session) {
	if r := d.fatalReply; r != nil {
		defer r.timer.Stop()
		select {
		case <-r.done:
		case <-s.closed:
		case <-r.expired:
		}
	}
}
func (d *protocolDelivery) deliver(m *Manager) {
	for _, notification := range d.notifications {
		if d.priorReply != nil {
			d.priorReply.replyFailed(m, &notification)
		} else {
			m.HandleProtocolError(notification)
		}
	}
	d.replyMu.Lock()
	d.delivered = true
	failed := d.failedReply
	d.failedReply = nil
	d.replyMu.Unlock()
	if failed != nil {
		m.HandleProtocolError(*failed)
	}
}

// A receive decision admits at most one required reply. Its writer can finish
// before admission reporting starts, or while the admission observer is blocked.
// Retain that completion without blocking the writer or calling an observer
// under a lock; Queued must finish reporting before Failed starts reporting.
func (d *protocolDelivery) replyFailed(m *Manager, event *diam.ProtocolErrorEvent) {
	if d != nil {
		d.replyMu.Lock()
		if !d.delivered {
			d.failedReply = event
			d.replyMu.Unlock()
			return
		}
		d.replyMu.Unlock()
	}
	m.HandleProtocolError(*event)
}

type retirementCommand struct {
	s      *session
	reason diam.RetirementReason
	done   chan struct{}
}

func (a *actor) retirementMailbox() chan retirementCommand {
	a.ensureControls()
	return a.control
}

func (a *actor) commit(e event, d *protocolDelivery) {
	e.delivery = d
	select {
	case a.events <- e:
	case <-a.done:
		d.finish()
		return
	}
	select {
	case <-d.done:
	case <-a.done:
		d.finish()
	}
}

// HandleAccept creates admission once per accepted generation. SCTP restart
// notifications preserve the physical socket (RFC 9260 §5.2.4; RFC 6458 §6.1.1).
func (m *Manager) HandleAccept(c diam.Conn) func() {
	s := m.acceptConnection(c)
	return func() {
		if s != nil {
			s.closeObserved()
			m.mu.Lock()
			s.acceptCleaned = true
			delete(m.retiredSessions, c)
			m.mu.Unlock()
		}
	}
}

func retiredConnection(c diam.Conn) bool {
	l, ok := diam.ConnAs[diam.ConnLifecycle](c)
	return ok && l.RetirementReason() != 0
}
func (s *session) isRetired() bool { return s.retired.Load() || retiredConnection(s.c) }

// CanRenewAcceptedCER is a pure eligibility check. Ordered actor admission
// commits a preceding DPR before this check (RFC 6733 §§5.4, 5.6).
func (m *Manager) CanRenewAcceptedCER(c diam.Conn) bool {
	s := m.getSession(c)
	if s == nil || !s.inbound || s.security.Kind == diam.SecurityDTLS || s.isRetired() || s.terminal.Load() || c.Closed() || !s.admitted.Load() || m.isClosing() {
		return false
	}
	a, _ := s.binding()
	return a != nil && s.securityLive() && !a.retiring.Load() && a.leaseLive() && a.snapshot().State == ROpen && a.activeSession.Load() == s
}

// HandleRetire stops this generation without joining its writers or observers.
// The reserved mailbox is independent of ordinary peer event capacity. Server
// owns the write gate here; waiting for a writer would deadlock renewal.
func (m *Manager) HandleRetire(c diam.Conn, reason diam.RetirementReason) error {
	m.mu.RLock()
	s := m.sessions[c]
	if s == nil {
		s = m.retiredSessions[c]
	}
	m.mu.RUnlock()
	if s == nil {
		return nil
	}
	s.retireOnce.Do(func() {
		// Serialize the latch with answer completion and request reservations.
		m.pendingMu.Lock()
		s.retired.Store(true)
		m.pendingMu.Unlock()
		s.closeObserved()
		// Closing seals ingress and joins any local close already in flight.
		// Read the veto afterward: that close or a queued terminal answer may
		// have committed while retirement was waiting for the admission lock.
		if reason != diam.DTLSAssociationRestart && s.terminal.Load() {
			s.retireErr = fmt.Errorf("peer: terminal session decision cannot renew")
		}
		requests := m.claimRetiredRequests(s)
		a, _ := s.binding()
		if a != nil {
			cmd := retirementCommand{s: s, reason: reason, done: make(chan struct{})}
			select {
			case a.retirementMailbox() <- cmd:
			case <-a.done:
			}
			select {
			case <-cmd.done:
			case <-a.done:
			}
		}
		m.mu.Lock()
		if m.sessions[c] == s {
			delete(m.sessions, c)
		}
		if m.retiredSessions == nil {
			m.retiredSessions = make(map[diam.Conn]*session)
		}
		if reason != diam.DTLSAssociationRestart && s.inbound && !s.acceptCleaned {
			m.retiredSessions[c] = s
		}
		m.mu.Unlock()
		m.scheduleRetries(requests)
	})
	return s.retireErr
}

// Retire the affected leg, preserving a competing election candidate
// (RFC 6733 §§5.6, 5.6.4). Only plain SCTP can renew in place after restart.
func (a *actor) retireResponder(cmd retirementCommand) {
	s := cmd.s
	_, gen := s.binding()
	if s.core != nil {
		s.applyProtocol(protocol.Input{Kind: protocol.Retire, Reason: cmd.reason}, nil)
	}
	// RFC 6083 §4.2, RFC 6733 §§5.5.4, 5.6. Either leg can lose its
	// association. Use the normal disconnect transition, including election
	// and backoff, since no replacement CER can arrive on this socket.
	if cmd.reason == diam.DTLSAssociationRestart {
		err := fmt.Errorf("peer: generation %d retired: %w: %w", gen, diam.ErrConnectionRetired, diam.ErrDTLSAssociationRestart)
		a.onGoneWithReason(s, err)
		s.cerRequest, s.meta = nil, nil
		close(cmd.done)
		return
	}
	wasActive := a.active == s
	current := a.r == s
	if current {
		if a.pendingStopSession == s {
			a.pendingStopSession = nil
		}
		a.r = nil
		a.step(rDisc, s, nil)
		if !wasActive {
			a.meta = nil
			if a.active != nil && a.active.meta != nil {
				a.meta = a.active.meta.Clone()
			}
		}
	}
	if wasActive {
		a.scheduleReconnect()
	}
	s.cerRequest = nil
	s.meta = nil
	health := a.publishedWatchdog()
	if wasActive && a.everOpen {
		health = WatchdogDown
	}
	a.publishHealth(health, fmt.Errorf("peer: accepted session generation %d retired (%v): %w", gen, cmd.reason, diam.ErrConnectionRetired))
	close(cmd.done)
}

// RFC 6733 §5.5.4: claim each current attempt once, retaining other live legs
// and the logical request's deadline, End-to-End ID and attempted-peer set.
func (m *Manager) claimRetiredRequests(s *session) []*pendingRequest {
	m.pendingMu.Lock()
	defer m.pendingMu.Unlock()
	var requests []*pendingRequest
	for _, p := range m.pending[s] {
		var transmitted bool
		if attempt, ok := p.entries[s]; ok {
			unsent := !attempt.writing || attempt.unsent
			if attempt.write != nil {
				// Atomically detect pre-admission cancellation or settled
				// definitive NotSent before falling back to Cancel.
				if attempt.write.CancelIfUnsent() {
					unsent = true
				} else if !unsent {
					attempt.write.Cancel()
				}
			}
			transmitted = !unsent
			if attempt.actor != nil {
				attempt.actor.pendingCount--
			}
		}
		delete(p.entries, s)
		if transmitted {
			p.everSent = true
		}
		if !p.done && p.current == s {
			if !transmitted {
				p.current = nil
			}
			if !p.failovering {
				p.failovering = true
				requests = append(requests, p)
			}
		}
	}
	delete(m.pending, s)
	if s.requests != nil {
		for hop := range m.controls[s] {
			s.requests.ReleaseControlHopByHop(hop)
		}
	}
	delete(m.controls, s)
	return requests
}

var _ diam.AcceptHandler = (*Manager)(nil)
var _ diam.RetireHandler = (*Manager)(nil)
var _ diam.AcceptedCERHandler = (*Manager)(nil)
