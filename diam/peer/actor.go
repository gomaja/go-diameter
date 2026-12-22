package peer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
	"github.com/gomaja/go-diameter/diam/internal/transport"
	"github.com/gomaja/go-diameter/diam/internal/watchdog"
	"github.com/gomaja/go-diameter/diam/sm"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
	"github.com/gomaja/go-sctp"
)

type event struct {
	// testHook observes actor-owned state at an event boundary; nil in use.
	testHook        func()
	receivedAt      time.Time
	receiveSequence uint64
	delivery        *protocolDelivery
	messageErr      *diam.MessageError
	kind            psmEvent
	s               *session
	msg             *diam.Message
	meta            *smpeer.Metadata
	gen, token      uint64
	endpointIdx     int
	err             error
	cause           sm.DisconnectCause
	discovery       *discoveryCommand
	leaseState      *discoveryState
	input           protocol.Input
	replyDelivery   *protocolDelivery
}

const (
	discoveryStart   psmEvent = "discovery-start"
	discoveryStop    psmEvent = "discovery-stop"
	discoveryExpire  psmEvent = "discovery-expire"
	discoveryRefresh psmEvent = "discovery-refresh"
	coreEvent        psmEvent = "core"
	wireEvent        psmEvent = "wire"
	dialDone         psmEvent = "dial-done"
	connGone         psmEvent = "conn-gone"
	reconnectTimeout psmEvent = "reconnect-timeout"
)

// A single publication binds application authorization to its connection.
type actorRoutingState struct {
	session                         *session
	gen, policyRev                  uint64
	eligible, healthy               bool
	policyExcluded                  bool
	effectiveRelay, restrictInbound bool
	effectiveApps                   map[uint32]struct{}
}

type actor struct {
	reconnectAttempts atomic.Uint64
	nextReconnect     atomic.Int64
	discovery         atomic.Pointer[discoveryState]
	retiring          atomic.Bool
	retireCh          chan struct{}
	retireOnce        sync.Once
	removal           atomic.Pointer[peerRemoval]
	removalWake       chan struct{}
	ready             *discoveryReady
	leaseTimer        Timer
	leaseStop         chan struct{}
	dialCancel        context.CancelFunc
	controlOnce       sync.Once
	control           chan retirementCommand
	stopCh            chan struct{}
	stopOnce          sync.Once
	stopCause         atomic.Uint32
	forceCh           chan struct{}
	forceOnce         sync.Once
	stopSessionMu     sync.Mutex
	stopSessions      []*session
	stopSessionNotify chan struct{}
	delivery          *protocolDelivery
	m                 *Manager
	cfg               PeerConfig
	events            chan event
	done              chan struct{}
	state             PeerState
	i, r              *session
	pendingGen        uint64
	nextGen           uint64
	token             uint64
	timer             Timer
	meta              *smpeer.Metadata
	active            *session
	closeCause        sm.DisconnectCause
	snapshotValue     atomic.Value
	predicate         *predicateResult
	activeSession     atomic.Pointer[session]
	handlersInFlight  atomic.Int64
	routing           atomic.Pointer[actorRoutingState]
	pendingCount      int // guarded by Manager.pendingMu

	authenticatedGen    uint64
	lastAuthenticatedAt time.Time

	endpointIndex      int
	activeDialIndex    int
	hasActiveDialIndex bool

	tcTimer                 Timer
	tcToken                 uint64
	everOpen                bool
	dialing                 bool
	ownStop                 bool
	suppressReconnect       bool
	deferRoutingPublish     bool
	pendingStop             bool
	pendingStopCause        sm.DisconnectCause
	pendingStopSession      *session
	pendingStopSessionCause sm.DisconnectCause
	failures                int
}

func (a *actor) ensureControls() {
	a.controlOnce.Do(func() {
		a.retireCh = make(chan struct{})
		a.control = make(chan retirementCommand, 1)
		a.stopCh = make(chan struct{})
		a.forceCh = make(chan struct{})
		a.stopSessionNotify = make(chan struct{}, 1)
	})
}

func (a *actor) markRetiring() {
	a.ensureControls()
	a.retireOnce.Do(func() {
		a.retiring.Store(true)
		close(a.retireCh)
	})
}

func (a *actor) retireSignal() <-chan struct{} {
	a.ensureControls()
	return a.retireCh
}

func (a *actor) requestStop(cause sm.DisconnectCause) {
	a.ensureControls()
	a.stopOnce.Do(func() {
		a.stopCause.Store(uint32(cause))
		close(a.stopCh)
	})
}

func (a *actor) requestForceClose() {
	a.ensureControls()
	a.forceOnce.Do(func() {
		close(a.forceCh)
	})
}

func (a *actor) requestStopSession(s *session) {
	if s == nil {
		return
	}
	a.ensureControls()
	a.stopSessionMu.Lock()
	a.stopSessions = append(a.stopSessions, s)
	a.stopSessionMu.Unlock()
	select {
	case a.stopSessionNotify <- struct{}{}:
	default:
	}
}

func (a *actor) drainStopSessions() []*session {
	a.stopSessionMu.Lock()
	if len(a.stopSessions) == 0 {
		a.stopSessionMu.Unlock()
		return nil
	}
	sessions := a.stopSessions
	a.stopSessions = nil
	a.stopSessionMu.Unlock()
	return sessions
}

func (a *actor) connectTimeout() time.Duration {
	if a.cfg.ConnectTimeout > 0 {
		return a.cfg.ConnectTimeout
	}
	return a.m.cfg.Timers.Connect
}

func (a *actor) cerTimeout() time.Duration {
	if a.cfg.CERTimeout > 0 {
		return a.cfg.CERTimeout
	}
	return a.m.cfg.Timers.CER
}

func (a *actor) closingTimeout() time.Duration {
	if a.cfg.ClosingTimeout > 0 {
		return a.cfg.ClosingTimeout
	}
	return a.m.cfg.Timers.Closing
}

func (a *actor) watchdogTwInit() time.Duration {
	if a.cfg.Watchdog != nil && a.cfg.Watchdog.Interval > 0 {
		return a.cfg.Watchdog.Interval
	}
	return a.m.cfg.Timers.TwInit
}

func (a *actor) watchdogStream() uint {
	if a.cfg.Watchdog != nil {
		return a.cfg.Watchdog.Stream
	}
	return 0
}

func (a *actor) validateWatchdogStream(c diam.Conn) error {
	return diam.ValidateStream(c, a.watchdogStream())
}

func (a *actor) advanceFailedDialEndpoint() {
	if a.hasActiveDialIndex && len(a.cfg.Endpoints) > 0 {
		a.endpointIndex = (a.activeDialIndex + 1) % len(a.cfg.Endpoints)
	}
	a.hasActiveDialIndex = false
}

func invalidateAuthentication(p *PeerSnapshot, rs *actorRoutingState) {
	p.Authenticated, p.Eligible = false, false
	p.AuthenticatedAt = time.Time{}
	p.IneligibleReason = IneligibleNotOpen
	p.PolicyExcluded, p.PolicyReason = false, PolicyReasonNone
	p.EffectiveApplications = nil
	p.Transport = diam.TransportInvalid
	p.Security = diam.SecurityState{}
	p.SecuritySummary = diam.SecuritySummary{}
	p.SecurityValidUntil = time.Time{}
	p.ConnectionID = 0
	if rs != nil {
		rs.eligible, rs.healthy = false, false
		rs.policyExcluded, rs.effectiveRelay = false, false
		rs.effectiveApps = nil
	}
}

func (a *actor) publishedSnapshot() PeerSnapshot {
	v := a.snapshotValue.Load().(PeerSnapshot)
	if v.Authenticated {
		rs := a.routing.Load()
		if rs == nil || rs.gen != v.Generation || !liveSession(rs.session) {
			invalidateAuthentication(&v, nil)
		}
	}
	if d := a.discovery.Load(); d != nil {
		v.Dynamic, v.ExpiresAt = true, d.expires
	}
	a.checkLifetime(&v)
	return v
}

func liveSession(s *session) bool {
	return s != nil && !s.terminal.Load() && !s.isRetired() && !s.c.Closed()
}

func (a *actor) checkLifetime(p *PeerSnapshot) bool {
	switch {
	case a.retiring.Load():
		p.IneligibleReason = IneligibleRetiring
	case !p.SecurityValidUntil.IsZero() && !a.m.clockNow().Before(p.SecurityValidUntil):
		p.IneligibleReason = IneligibleSecurityExpired
	case !a.leaseLive():
		p.IneligibleReason = IneligibleLeaseExpired
	default:
		return true
	}
	p.Eligible = false
	return false
}

func (a *actor) snapshot() PeerSnapshot { return a.publishedSnapshot().clone() }

func (a *actor) prepareRouting(p *PeerSnapshot, d *discoveryState) *actorRoutingState {
	s := a.active
	if s != nil {
		p.ConnectionID = diam.ConnectionID(s.c)
		if tc, ok := diam.ConnAs[diam.TransportConn](s.c); ok {
			p.Transport = tc.Transport()
		}
		p.Security = s.security
		p.SecuritySummary = p.Security.Summary()
		p.SecurityValidUntil = p.Security.ValidUntil
		p.ExpiresAt = p.SecurityValidUntil
	}
	if d != nil {
		p.Dynamic, p.ExpiresAt = true, d.expires
	}
	if a.meta != nil && (a.state == IOpen || a.state == ROpen || a.state == Closing) {
		p.Realm = a.meta.OriginRealm
		if s != nil {
			p.AdvertisedApplications, p.RemoteRelay = s.advertisedApplications, s.remoteRelay
			p.NegotiatedApplications = s.negotiatedApplications
			p.Applications = p.NegotiatedApplications
		}
	}
	// RFC 6733 §§5.3, 5.6. Recovery and local policy never undo a
	// successful capabilities commit.
	p.Authenticated = (a.state == IOpen || a.state == ROpen) && a.authenticatedGen == p.Generation &&
		!a.lastAuthenticatedAt.IsZero() && liveSession(s)
	if p.Authenticated {
		p.AuthenticatedAt = a.lastAuthenticatedAt
	}
	rs := a.evaluatePolicy(p, d)
	// The transport can close while user policy runs.
	if p.Authenticated && !liveSession(s) {
		invalidateAuthentication(p, rs)
	}
	healthy := false
	switch {
	case a.ownStop:
		p.IneligibleReason = IneligibleStopping
	case !p.Authenticated || s.inbound && (!s.ceaWritten.Load() || a.deferRoutingPublish):
		p.IneligibleReason = IneligibleNotOpen
	case p.PolicyExcluded:
		// Retain the specific exclusion even during watchdog recovery.
		healthy = p.Watchdog == WatchdogOkay
	case p.Watchdog == WatchdogReopen:
		// RFC 3539 §3.4.1 item 5. Wait for three successful probes.
		p.IneligibleReason = IneligibleRecovering
	case p.Watchdog != WatchdogOkay:
		p.IneligibleReason = IneligibleWatchdog
	default:
		healthy = true
		p.Eligible = true
	}
	lifetimeOK := a.checkLifetime(p)
	rs.eligible = p.Eligible
	rs.healthy = healthy && lifetimeOK
	return rs
}

// publishedWatchdog is the last health published for peer observers. The core
// owns live watchdog progress; publication stays at the adapter's event boundary.
func (a *actor) publishedWatchdog() WatchdogState {
	if value := a.snapshotValue.Load(); value != nil {
		return value.(PeerSnapshot).Watchdog
	}
	return WatchdogInitial
}
func (a *actor) publish(err error) { a.publishHealth(a.publishedWatchdog(), err) }
func (a *actor) publishHealth(health WatchdogState, err error) {
	prev, hasPrev := a.snapshotValue.Load().(PeerSnapshot)
	gen := a.nextGen
	switch {
	case a.active != nil:
		gen = a.active.gen
	case a.state == WaitICEA && a.i != nil:
		gen = a.i.gen
	case a.state == WaitConnAck && a.dialing:
		gen = a.pendingGen
	}
	p := PeerSnapshot{Host: a.cfg.Host, State: a.state, Generation: gen, Watchdog: health}
	p.LastAuthenticatedAt = a.lastAuthenticatedAt
	p.LastFailureReason = prev.LastFailureReason
	if health == WatchdogSuspect {
		p.LastFailureReason = diam.ReasonTimeout
	} else if err != nil && (health == prev.Watchdog || health == WatchdogDown) {
		p.LastFailureReason = peerReason(err)
	}
	publishedActive := a.active != nil && (!a.active.inbound || (a.active.ceaWritten.Load() && !a.deferRoutingPublish))
	rs := a.prepareRouting(&p, a.discovery.Load())
	a.routing.Store(rs)
	a.snapshotValue.Store(p)
	a.transitions(prev, p, err)
	if publishedActive {
		a.activeSession.Store(a.active)
	} else {
		a.activeSession.Store(nil)
	}
	if p.Dynamic && publishedActive && p.Authenticated && health == WatchdogOkay && (p.Eligible || p.PolicyExcluded) {
		a.publishDiscoveryRoutes()
		a.signalReady(nil)
	} else if err != nil {
		a.signalReady(err)
	}
	if err != nil || !hasPrev || prev.State != a.state || a.state == IOpen || a.state == ROpen || a.state == Closed {
		a.m.notify(PeerEvent{Peer: p.clone(), Reason: err})
	}
}
func (a *actor) notify(err error) { a.m.notify(PeerEvent{Peer: a.snapshot(), Reason: err}) }
func (a *actor) post(e event) {
	select {
	case a.events <- e:
	case <-a.done:
	}
}
func (a *actor) run() {
	a.ensureControls()
	control := a.control
	stopCh := a.stopCh
	forceCh := a.forceCh
	stopSessionNotify := a.stopSessionNotify
	leaseStop := a.leaseStop
	defer a.m.wg.Done()
	defer a.finishRemoval()
	defer close(a.done)
	defer a.m.forgetRetiredActor(a)
	defer a.closeOwnedSessions()
	for {
		select {
		case cmd := <-control:
			a.retireResponder(cmd)
		case <-forceCh:
			a.forceShutdown()
			forceCh = nil
		case <-stopCh:
			a.handleEvent(event{kind: stop, cause: sm.DisconnectCause(a.stopCause.Load())})
			stopCh = nil
		case <-stopSessionNotify:
			for _, s := range a.drainStopSessions() {
				a.handleStopSession(s, sm.DisconnectRebooting)
			}
		default:
			select {
			case cmd := <-control:
				a.retireResponder(cmd)
			case <-forceCh:
				a.forceShutdown()
				forceCh = nil
			case <-stopCh:
				a.handleEvent(event{kind: stop, cause: sm.DisconnectCause(a.stopCause.Load())})
				stopCh = nil
			case <-stopSessionNotify:
				for _, s := range a.drainStopSessions() {
					a.handleStopSession(s, sm.DisconnectRebooting)
				}
			case <-a.removalWake:
				a.progressRemoval()
			case <-leaseStop:
				a.handleEvent(event{kind: discoveryStop})
				leaseStop = nil
			case e := <-a.events:
				a.handleEvent(e)
			}
		}
		if a.state == Closed && (a.m.isClosing() || a.removal.Load() != nil || a.discovery.Load() != nil && a.ownStop) {
			if a.dialCancel != nil {
				a.dialCancel()
			}
			if a.leaseTimer != nil {
				a.leaseTimer.Stop()
			}
			a.signalReady(ErrLeaseExpired)
			a.stopTimer()
			a.stopReconnect()
			return
		}
	}
}

func (a *actor) forceShutdown() {
	if r := a.removal.Load(); r != nil && r.err == nil {
		r.err = net.ErrClosed
	}
	a.ownStop = true
	a.pendingStop = false
	a.pendingStopSession = nil
	a.markRetiring()
	if a.dialCancel != nil {
		a.dialCancel()
	}
	a.stopTimer()
	a.stopReconnect()
	if a.i != nil {
		a.i.forceCloseAsync()
		a.i = nil
	}
	if a.r != nil {
		a.r.forceCloseAsync()
		a.r = nil
	}
	a.active = nil
	a.meta = nil
	if a.state != Closed {
		a.setState(Closed, errors.New("peer: shutdown forced"))
	}
}

func (a *actor) closeSession(s *session) {
	if s == nil {
		return
	}
	if a.removal.Load() != nil || s.forceClosed.Load() {
		s.forceCloseAsync()
		return
	}
	s.close()
}

// handleStopSession gracefully disconnects only the targeted bound responder
// session without retiring the actor or disrupting an unrelated initiator or
// replacement session on that peer.
func (a *actor) handleStopSession(s *session, cause sm.DisconnectCause) {
	if s == nil {
		return
	}
	if r := a.removal.Load(); r != nil {
		cause = r.cause
	}
	if s != a.r && s != a.active {
		a.closeSession(s)
		return
	}
	if s == a.active && a.state == Closing {
		// Already disconnecting gracefully; remain idempotent without
		// interrupting the active DPR/DPA exchange.
		return
	}
	d := newProtocolDelivery()
	a.delivery = d
	switch {
	case s == a.active && a.state == ROpen:
		if !s.ceaWritten.Load() {
			if !s.ceaState.CompareAndSwap(ceaStateIdle, ceaStateCancelled) {
				// Writer already claimed ceaStatePublishing: CEA may already be
				// on the wire; defer graceful DPR until WrittenStage commits
				// without overwriting any pending manager-level shutdown cause.
				a.pendingStopSession = s
				a.pendingStopSessionCause = cause
				return
			}
			a.closeSession(s)
			a.r = nil
			a.active = nil
			a.meta = nil
			reason := errors.New("peer: listener shutdown during handshake")
			a.setState(Closed, reason)
			a.lostConnection(reason)
		} else {
			a.closeCause = cause
			a.step(stop, s, nil)
		}
	case s == a.r:
		a.closeSession(s)
		a.r = nil
		a.step(rDisc, s, nil)
	default:
		a.closeSession(s)
	}
	a.delivery = nil
	d.finish()
	if d.hasPendingDelivery() {
		a.m.wg.Add(1)
		go func() {
			defer a.m.wg.Done()
			d.deliver(a.m)
		}()
	}
}

// A writer can report failure after an event accepted its reply without any
// admission notices. Finalize that delivery too, with observers off the actor.
func (a *actor) handleEvent(e event) {
	d := e.delivery
	if d == nil {
		d = newProtocolDelivery()
	}
	a.delivery = d
	d.priorReply = e.replyDelivery
	a.handle(e)
	a.delivery = nil
	d.finish()
	if e.delivery == nil && d.hasPendingDelivery() {
		a.m.wg.Add(1)
		s, msg := e.s, e.msg
		go func() {
			defer a.m.wg.Done()
			d.deliver(a.m)
			if d.request {
				s.dispatchRequest(msg)
			} else if d.drainReject {
				s.enqueueOverloadRejection(msg)
			}
		}()
	}
}

func (m *Manager) isClosing() bool { m.mu.RLock(); v := m.closing; m.mu.RUnlock(); return v }
func (a *actor) stopTimer() {
	a.token++
	if a.timer != nil {
		a.timer.Stop()
		a.timer = nil
	}
}
func (a *actor) arm(d time.Duration) {
	a.stopTimer()
	token := a.token
	a.timer = a.m.cfg.Clock.AfterFunc(d, func() { a.post(event{kind: timeout, token: token}) })
}
func (a *actor) setState(s PeerState, err error) { a.state = s; a.publish(err) }
func (a *actor) fail(err error) {
	a.failWithLog(slog.LevelWarn, "peer: protocol error", err)
}
func (a *actor) failLocal(operation string, err error) {
	a.failWithLog(slog.LevelError, "peer: "+operation+" failed; closing connection", fmt.Errorf("peer: %s: %w", operation, err))
}
func (a *actor) failWithLog(level slog.Level, text string, err error) {
	s := a.active
	if s == nil {
		s = a.i
	}
	if s == nil {
		s = a.r
	}
	a.m.logFailure(s, nil, string(a.cfg.Host), level, text, fmt.Errorf("peer: closing connection: %w", err))
	if r := a.removal.Load(); r != nil && (a.state == Closing || a.pendingStop) && r.err == nil {
		r.err = err
	}
	if a.state == WaitConnAck || a.state == WaitConnAckElect || a.state == WaitICEA || a.state == WaitReturns {
		a.advanceFailedDialEndpoint()
	}
	a.stopTimer()
	a.deferRoutingPublish = false
	a.pendingStop = false
	a.pendingStopSession = nil
	if a.i != nil {
		a.closeSession(a.i)
		a.i = nil
	}
	if a.r != nil {
		a.closeSession(a.r)
		a.r = nil
	}
	a.active = nil
	a.meta = nil
	a.setState(Closed, err)
	a.lostConnection(err)
}
func (a *actor) handle(e event) {
	if e.testHook != nil {
		e.testHook()
		return
	}
	if a.handleDiscovery(e) {
		return
	}
	// Dial completion releases worker ownership even if its transport retired
	// while queued. Other events from that transport remain stale.
	if e.kind == dialDone {
		if e.s != nil && e.s.isRetired() {
			e.s.close()
			e.s = nil
			e.err = diam.ErrConnectionRetired
		}
		a.onDial(e)
		return
	}
	if e.kind == coreEvent {
		if e.s != nil {
			e.s.applyProtocol(e.input, a.delivery)
		}
		return
	}
	if e.s != nil && e.s.isRetired() {
		return
	}

	if e.kind == reconnectTimeout {
		if e.token == a.tcToken {
			a.tcTimer = nil
			a.reconnectTick()
		}
		return
	}
	if e.kind == timeout {
		if e.token != a.token && e.token != 0 {
			return
		}
		if a.state == Closed || (a.active != nil && a.active.isRetired()) {
			return
		}
		if r := a.removal.Load(); r != nil && a.pendingStop {
			r.err = context.DeadlineExceeded
			a.forceShutdown()
			return
		}
		a.step(timeout, nil, nil)
		return
	}
	if e.kind == start {
		// RFC 6733 §5.4.3: a BUSY or DO_NOT_WANT_TO_TALK_TO_YOU DPR received
		// before Start also suppresses the first dial.
		if a.state == Closed && !a.m.isClosing() && !a.suppressReconnect && a.leaseLive() && !a.ownStop {
			a.startDial()
		}
		return
	}
	if e.kind == stop {
		a.stop(e.cause)
		return
	}
	if e.kind == connGone {
		if e.s != nil && e.s.core != nil {
			e.s.applyProtocol(protocol.Input{Kind: protocol.TransportLost}, a.delivery)
		}
		a.onGone(e.s)
		a.m.failoverSession(e.s)
		return
	}
	if e.kind == rConnCER {
		a.onCER(e)
		return
	}
	if e.kind == wireEvent {
		a.onWire(e)
		return
	}
}
func (a *actor) startDial() {
	if a.retiring.Load() || a.dialing || !a.leaseLive() || a.ownStop || len(a.cfg.Endpoints) == 0 {
		return
	}
	a.dialing = true
	a.nextGen++
	gen := a.nextGen
	a.pendingGen = gen
	endpoints := a.cfg.Endpoints
	startIdx := a.endpointIndex % len(endpoints)
	a.activeDialIndex = startIdx
	a.hasActiveDialIndex = true
	perEndpoint := a.connectTimeout()
	aggregate := perEndpoint * time.Duration(len(endpoints))
	// When cycling through multiple endpoints, allow small scheduling/cleanup
	// headroom on the aggregate context and actor timer so the final endpoint
	// receives its full per-endpoint budget.
	actorBudget := aggregate
	if len(endpoints) > 1 {
		actorBudget += min(perEndpoint/2, 250*time.Millisecond)
	}
	m := a.m
	ctx, cancel := context.WithTimeout(m.startContext(), actorBudget)
	a.dialCancel = cancel
	a.arm(actorBudget)
	// Publish Wait-Conn-Ack with the attempt's generation before launching the
	// dial goroutine so Peers() and OnPeerEvent observe the attempt in order.
	a.setState(WaitConnAck, nil)
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer cancel()
		var lastErr error
		// Keep the configured security floor across retries, even when rotation
		// starts the next dial at a weaker endpoint after authentication failed.
		floor := securityFloor(endpoints)
		for offset := range len(endpoints) {
			if err := ctx.Err(); err != nil {
				lastErr = errors.Join(lastErr, err)
				break
			}
			idx := (startIdx + offset) % len(endpoints)
			if endpoints[idx].securityLevel() < floor {
				continue
			}
			epCtx, epCancel := context.WithTimeout(ctx, perEndpoint)
			s, err := m.dialEndpoint(epCtx, endpoints[idx], a, gen)
			epCancel()
			if err == nil {
				a.finishDial(ctx, s, gen, idx)
				return
			}
			lastErr = errors.Join(lastErr, err)
		}
		a.post(event{kind: dialDone, gen: gen, err: lastErr, endpointIdx: (startIdx + 1) % len(endpoints)})
	}()
}

// finishDial transfers a successful dial to the actor, or closes it if its
// authorization ended before delivery.
func (a *actor) finishDial(ctx context.Context, s *session, gen uint64, endpointIdx int) {
	err := ctx.Err()
	if a.removal.Load() != nil {
		err = ErrPeerRemoving
	} else if a.retiring.Load() || !a.leaseLive() {
		err = ErrLeaseExpired
	}
	if err != nil {
		s.close()
		// Completion owns the pending generation even when the successful
		// transport became unusable before the actor could receive it.
		a.post(event{kind: dialDone, gen: gen, err: err, endpointIdx: endpointIdx + 1})
		return
	}
	select {
	case a.events <- event{kind: dialDone, s: s, gen: gen, endpointIdx: endpointIdx}:
	case <-a.done:
		s.close()
	}
}

func (m *Manager) dialEndpoint(ctx context.Context, e Endpoint, a *actor, gen uint64) (*session, error) {
	if err := validateEndpointTLS(e); err != nil {
		return nil, err
	}
	network := e.Network
	if network == "" {
		network = "tcp"
	}
	ready := make(chan *session, 1)
	srv := &diam.Server{
		Observer: m.transportObserver(), LogMode: m.cfg.LogMode,
		Runtime:                m.cfg.Runtime,
		SCTPPartialReliability: e.SCTPPartialReliability,
		SCTPConfig:             cloneSCTPConfig(m.cfg.SCTPConfig),
		SCTPWriteTimeoutPolicy: m.cfg.SCTPWriteTimeoutPolicy,
		DecodeLimits:           m.cfg.DecodeLimits,
		MaxConcurrentHandlers:  m.cfg.Limits.MaxConcurrentHandlers,
		Network:                network,
		Addr:                   e.Address,
		Handler:                m,
		Dict:                   m.cfg.Settings.Dict,
		WriteTimeout:           m.cfg.Timers.Write,
		Logger:                 m.cfg.Logger,
		OnNewConnection:        func(c diam.Conn) { ready <- m.newSession(c, a, gen, false) },
	}
	var c diam.Conn
	var err error
	if e.Endpoint.Valid() {
		if e.Endpoint.Transport() == diam.DTLSOverSCTP || m.cfg.Dial == nil {
			c, err = srv.DialEndpoint(ctx, e.Endpoint)
		} else {
			c, err = srv.DialEndpointWithContext(ctx, e.Endpoint, func(ctx context.Context) (net.Conn, error) {
				return m.cfg.Dial(ctx, e)
			})
		}
	} else if m.cfg.Dial != nil {
		c, err = srv.DialWithContext(ctx, func(ctx context.Context) (net.Conn, error) {
			raw, dialErr := m.cfg.Dial(ctx, e)
			if dialErr != nil {
				return nil, dialErr
			}
			if e.TLSConfig != nil {
				base, checkErr := transport.InspectTLSBase(raw)
				if checkErr != nil {
					return nil, checkErr
				}
				switch base.(type) {
				case *sctp.Conn, *diam.SCTPConn:
					_ = raw.Close()
					return nil, diam.ErrTLSOverSCTPUnsupported
				}
				cfg := e.TLSConfig.Clone()
				if cfg.ServerName == "" {
					cfg.ServerName, _, _ = net.SplitHostPort(e.Address)
				}
				raw = transport.TLSClient(raw, e.Address, cfg)
			}
			if err := ctx.Err(); err != nil {
				if _, _, checkErr := transport.InspectConn(raw); checkErr == nil {
					_ = raw.Close()
				}
				return nil, err
			}
			return raw, nil
		})
	} else {
		srv.LocalAddr, err = endpointLocalAddr(e)
		if err != nil {
			return nil, err
		}
		if e.TLSConfig != nil {
			srv.TLSConfig = e.TLSConfig.Clone()
			c, err = srv.DialTLSContext(ctx, "", "")
		} else {
			c, err = srv.DialContext(ctx)
		}
	}
	if err != nil {
		return nil, err
	}
	select {
	case s := <-ready:
		if s == nil {
			c.Close()
			return nil, errors.New("peer: manager closing")
		}
		return s, nil
	case <-ctx.Done():
		c.Close()
		return nil, ctx.Err()
	}
}
func (a *actor) onDial(e event) {
	if e.gen == a.pendingGen {
		a.dialing = false
	}
	if a.retiring.Load() || !a.leaseLive() || a.ownStop || e.gen != a.pendingGen || (a.state != WaitConnAck && a.state != WaitConnAckElect) {
		if e.s != nil {
			a.closeSession(e.s)
		}
		if a.state == Closed && a.tcTimer == nil {
			a.scheduleReconnect()
		}
		return
	}
	if e.err != nil {
		if len(a.cfg.Endpoints) > 0 {
			a.endpointIndex = e.endpointIdx % len(a.cfg.Endpoints)
		}
		a.hasActiveDialIndex = false
		if a.state == WaitConnAck {
			a.failLocal("dial", e.err)
		} else {
			a.m.logFailure(nil, nil, string(a.cfg.Host), slog.LevelError, "peer: dial failed", e.err)
			a.step(iNack, nil, nil)
			if a.state != Closed {
				a.notify(e.err)
			}
		}
		return
	}
	a.activeDialIndex = e.endpointIdx
	a.hasActiveDialIndex = true
	if e.s.c.Closed() || e.s.protocolSnapshot().Phase() >= protocol.Closed {
		a.advanceFailedDialEndpoint()
		a.failLocal("send CER", net.ErrClosed)
		return
	}
	a.i = e.s
	a.step(iAck, e.s, nil)
	if a.state == WaitReturns {
		a.elect()
	}
}
func (a *actor) onCER(e event) {
	if e.s == nil || e.meta == nil {
		return
	}
	if a.retiring.Load() || !a.leaseLive() || a.state == Closing || a.m.isClosing() || a.ownStop {
		a.m.report(e.s, e.msg, errors.New("peer: CER while closing; closing connection"))
		a.closeSession(e.s)
		a.protocolError(e.s.c, e.msg, diam.ProtocolHandshakeState, 0, true, diam.ProtocolReplyNone, 0)
		return
	}
	if compareIdentity(e.meta.OriginHost, a.cfg.Host) != 0 {
		a.m.report(e.s, e.msg, errors.New("peer: configured Origin-Host mismatch; closing connection"))
		e.s.close()
		a.protocolError(e.s.c, e.msg, diam.ProtocolCERRejected, 0, true, diam.ProtocolReplyNone, 0)
		return
	}
	if err := a.admitSession(e.s, e.meta); err != nil {
		a.signalReady(err)
		a.m.report(e.s, e.msg, err)
		e.s.applyProtocol(protocol.Input{Kind: protocol.RejectCandidate, Token: e.s.protocolSnapshot().Candidate(), ResultCode: diam.UnknownPeer, Message: e.msg}, a.delivery)
		return
	}
	if err := a.validateWatchdogStream(e.s.c); err != nil {
		a.m.reportLocal(e.s, e.msg, "peer: invalid watchdog stream; rejecting CER", err)
		e.s.applyProtocol(protocol.Input{Kind: protocol.RejectCandidate, Token: e.s.protocolSnapshot().Candidate(), ResultCode: diam.UnableToComply, Message: e.msg}, a.delivery)
		return
	}
	if a.state != Closed && a.state != WaitConnAck && a.state != WaitICEA && a.state != WaitConnAckElect && a.state != WaitReturns && a.state != IOpen && a.state != ROpen {
		a.m.report(e.s, e.msg, fmt.Errorf("peer: CER in state %s; closing connection", a.state))
		e.s.close()
		a.protocolError(e.s.c, e.msg, diam.ProtocolHandshakeState, 0, true, diam.ProtocolReplyNone, 0)
		return
	}
	if a.state == WaitConnAckElect || a.state == WaitReturns || a.state == IOpen || a.state == ROpen {
		a.step(rConnCER, e.s, e.msg)
		return
	}
	a.nextGen++
	if !e.s.bind(a, a.nextGen) {
		return
	}
	a.r = e.s
	e.s.cerRequest = e.msg
	e.s.meta = e.meta.Clone()
	a.meta = e.meta.Clone()
	a.step(rConnCER, e.s, e.msg)
	if a.state == WaitReturns {
		a.elect()
	}
}
func (a *actor) elect() {
	if a.r == nil || a.r.isRetired() {
		return
	}
	// RFC 6733 §5.6.4: compare ASCII case-folded octets; the winner discards I.
	switch compareIdentity(a.m.cfg.Settings.OriginHost, a.cfg.Host) {
	case 0:
		s := a.r
		a.fail(errors.New("peer: Origin-Host identity collision"))
		if s != nil {
			a.protocolError(s.c, s.cerRequest, diam.ProtocolHandshakeState, 0, true, diam.ProtocolReplyNone, 0)
		}
	case 1:
		if a.state == WaitReturns {
			a.step(winElection, a.r, nil)
		}
	}
}
func (a *actor) onWire(e event) {
	s := e.s
	if s == nil || s.isRetired() {
		return
	}
	if s != a.i && s != a.r || s.gen == 0 {
		msg := e.msg
		if msg != nil && msg.Header != nil && msg.Header.CommandFlags&diam.RequestFlag == 0 && msg.Header.ApplicationID != 0 {
			a.m.report(s, msg, errors.New("peer: answer on retired connection generation (RFC 6733 §6.2.1)"))
			a.protocolError(s.c, msg, diam.ProtocolUnexpectedMessage, 0, false, diam.ProtocolReplyNone, 0)
		}
		return
	}
	s.applyProtocol(protocol.Input{Kind: protocol.Receive, Message: e.msg, Error: e.messageErr, ErrorInput: e.messageErr != nil, At: e.receivedAt, Sequence: e.receiveSequence}, a.delivery)
}

func (a *actor) onGone(s *session) {
	a.onGoneWithReason(s, nil)
}

func (a *actor) onGoneWithReason(s *session, reason error) {
	if s == nil {
		return
	}
	if r := a.removal.Load(); r != nil && a.active == s && (a.pendingStop || a.state == Closing && s.terminal.Load()) && r.err == nil {
		r.err = net.ErrClosed
	}
	if s == a.i {
		old := a.state
		wasActive := s == a.active
		a.i = nil
		if old == WaitICEA || old == WaitReturns {
			a.advanceFailedDialEndpoint()
		}
		a.step(iDisc, s, nil)
		if a.state == Closed && (wasActive || old == WaitICEA) {
			if reason == nil {
				reason = errors.New("peer: initiator transport closed")
			}
			a.lostConnection(reason)
		}
		return
	}
	if s == a.r {
		if a.pendingStopSession == s {
			a.pendingStopSession = nil
		}
		wasActive := s == a.active
		a.r = nil
		a.step(rDisc, s, nil)
		if wasActive && a.state == Closed {
			if reason == nil {
				reason = errors.New("peer: responder transport closed")
			}
			a.lostConnection(reason)
		}
		return
	}
}
func (a *actor) stop(cause sm.DisconnectCause) {
	if r := a.removal.Load(); r != nil {
		// Close preempts application grace, preserving the committed cause.
		cause = r.cause
		if r.grace != nil {
			r.grace.Stop()
		}
	}
	a.ownStop = true
	a.markRetiring()
	if a.dialCancel != nil {
		a.dialCancel()
	}
	a.stopReconnect()
	if a.state == Closed {
		return
	}
	if (a.state == IOpen || a.state == ROpen) && (a.active == nil || !a.active.inbound || a.active.ceaWritten.Load()) {
		a.closeCause = cause
		a.step(stop, a.active, nil)
		return
	}
	if a.state == ROpen && a.active != nil && a.active.inbound {
		if !a.active.ceaState.CompareAndSwap(ceaStateIdle, ceaStateCancelled) {
			// Writer already claimed ceaStatePublishing: the peer may already
			// have received 2001 CEA. Defer DPR with manager shutdown cause
			// until WrittenStage transitions the core from SendingCEA to Open.
			a.pendingStop = true
			a.pendingStopCause = cause
			if a.removal.Load() != nil {
				a.arm(a.closingTimeout())
			}
			return
		}
	}
	if a.state == Closing {
		return
	}
	a.failWithLog(slog.LevelInfo, "peer: shutdown during handshake; closing connection", errors.New("peer: shutdown during handshake"))
}
func (a *actor) step(ev psmEvent, s *session, msg *diam.Message) {
	row, ok := transition(a.state, ev)
	if !ok {
		return
	}
	old := a.state
	a.state = row.next

	switch ev {
	case iAck:
		a.stopTimer()
		if a.i != nil {
			a.i.runProtocol(protocol.Input{Kind: protocol.Start}, a.i.takeStartup(), a.delivery)
		}
		if a.state == Closed {
			return
		}

	case iNack:
		if old == WaitConnAckElect {
			a.active = a.r
			a.stopTimer()
			if !a.sendCEA(a.r) {
				return
			}
		} else {
			a.failLocal("dial", errors.New("connection attempt failed"))
			return
		}
	case rConnCER:
		switch old {
		case Closed:
			a.active = a.r
			a.stopTimer()
			if !a.sendCEA(a.r) {
				return
			}
		case WaitConnAckElect, WaitReturns, IOpen, ROpen:
			a.m.report(s, msg, errors.New("peer: duplicate CER candidate; closing connection"))
			s.close()
			a.protocolError(s.c, msg, diam.ProtocolUnexpectedMessage, 0, true, diam.ProtocolReplyNone, 0)
		}
	case winElection, iDisc:
		switch old {
		case WaitReturns:
			if a.i != nil {
				a.i.close()
				a.i = nil
			}
			a.active = a.r
			a.stopTimer()
			if !a.sendCEA(a.r) {
				return
			}
		case IOpen, Closing:
			a.stopTimer()
			a.active = nil
			a.meta = nil
		}
	case rDisc:
		switch old {
		case ROpen, Closing:
			a.stopTimer()
			a.active = nil
			a.meta = nil
		case WaitReturns:
			// The surviving initiator retains its core CER deadline.
		}
	case timeout:
		if old == WaitConnAck || old == WaitConnAckElect || old == WaitICEA || old == WaitReturns {
			a.advanceFailedDialEndpoint()
		}
		connection := a.active
		if connection == nil {
			connection = a.i
		}
		if connection == nil {
			connection = a.r
		}
		kind := diam.ProtocolHandshakeTimeout
		if old == Closing {
			kind = diam.ProtocolDisconnectTimeout
		}
		a.fail(errors.New("peer: state timeout"))
		if connection != nil {
			a.protocolError(connection.c, nil, kind, 0, true, diam.ProtocolReplyNone, 0)
		}
		return
	case stop:
		a.stopTimer()
		if s != nil {
			s.applyProtocol(protocol.Input{Kind: protocol.Disconnect, Cause: uint32(a.closeCause)}, a.delivery)
		}
		if a.state == Closed {
			return
		}
	case iDPA, rDPA:
		a.stopTimer()
		// RFC 6733 §5.4.2. During shutdown closeOwnedSessions owns the
		// transport deadline, including the initiator and responder slots.
		if a.removal.Load() == nil && !a.m.isClosing() {
			s.close()
		} else if s != nil {
			s.dpaCompleted.Store(true)
		}
		a.active, a.meta = nil, nil
		if !a.ownStop && !a.m.isClosing() {
			reason := errors.New("peer: disconnected")
			if a.everOpen && a.publishedWatchdog() != WatchdogDown {
				a.lostConnection(reason)
			} else {
				a.publish(nil)
				a.lostConnection(reason)
			}
			return
		}

	}
	pendingCEA := a.active != nil && a.active.inbound && a.state == ROpen && !a.active.ceaWritten.Load()
	if !pendingCEA {
		if a.active != nil && a.active.inbound && (a.state == ROpen) && !a.active.isRetired() {
			a.active.admitted.Store(true)
		}
		if old != IOpen && old != ROpen && (a.state == IOpen || a.state == ROpen) {
			a.stopReconnect()
			if a.active != nil {
				a.syncProtocol(a.active, protocol.Input{Kind: protocol.ReleaseAdmission})
			}
			a.everOpen = true
			if a.state == Closed {
				return
			}
		}
		a.publish(nil)
	}
}
func (a *actor) sendCEA(s *session) bool {
	if s == nil {
		a.failLocal("send CEA", errors.New("missing responder"))
		return false
	}
	snapshot := s.protocolSnapshot()
	candidate := snapshot.Candidate()
	// Termination invalidates the activation token before native closure. A
	// validated CER still supplies provenance for the core's stale disposition.
	if candidate == 0 && snapshot.Capabilities().CER == nil {
		a.failLocal("send CEA", errors.New("missing CER"))
		return false
	}
	s.watchdogInterval = a.watchdogTwInit()
	s.watchdogStream = a.watchdogStream()
	s.applyProtocol(protocol.Input{
		Kind:                protocol.Activate,
		Token:               candidate,
		Message:             s.cerRequest,
		Recovery:            a.publishedWatchdog() == WatchdogDown,
		SetWatchdog:         true,
		Watchdog:            true,
		WatchdogInterval:    max(s.watchdogInterval, watchdog.MinimumTw),
		SetHandshakeTimeout: true,
		HandshakeTimeout:    a.cerTimeout(),
		SetClosingTimeout:   true,
		ClosingTimeout:      a.closingTimeout(),
	}, a.delivery)
	return !s.c.Closed() && !s.isRetired()
}

// Core admission selects this event; peer election decides which leg survives.
func (a *actor) openInitiator(s *session) {
	row, ok := transition(a.state, iCEA)
	if !ok {
		return
	}
	old := a.state
	a.state = row.next
	if a.hasActiveDialIndex && len(a.cfg.Endpoints) > 0 {
		a.endpointIndex = a.activeDialIndex % len(a.cfg.Endpoints)
	}
	a.hasActiveDialIndex = false
	a.stopTimer()
	a.stopReconnect()
	if old == WaitReturns && a.r != nil {
		a.r.close()
		a.r = nil
	}
	a.active = s
	a.meta = s.meta.Clone()
}

// dictionary preserves the configured parser identity; its nil fallback is
// the shared, initially base-only dict.Default.
func (m *Manager) dictionary() *dict.Parser {
	if m.cfg.Settings.Dict != nil {
		return m.cfg.Settings.Dict
	}
	return dict.Default
}
