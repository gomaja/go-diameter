package peer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/internal/executor"
	"github.com/gomaja/go-diameter/diam/internal/resource"
)

var (
	ErrNoRoute         = errors.New("peer: no route")
	ErrUnableToDeliver = errors.New("peer: unable to deliver")
	ErrRequestTimeout  = errors.New("peer: request timeout")
	ErrFailover        = errors.New("peer: failover exhausted")
	ErrPendingFull     = errors.New("peer: pending limit reached")
	ErrInvalidRequest  = errors.New("peer: invalid outbound request")
	ErrDraining        = errors.New("peer: manager is draining")
)

type sendResult struct {
	answer *diam.Message
	err    error
}
type pendingAttempt struct {
	hop          uint32
	generation   uint64
	actor        *actor
	writing      bool
	unsent       bool // settled definitive NotSent before failover detaches the attempt
	transferring bool // hold removal grace until retry admission settles
	grace        bool // allow an answer before administrative disconnect
	drain        bool // frozen at Closing; publication cannot create later eligibility
	write        *diam.RequestWrite
}
type pendingRequest struct {
	exactRoute                  bool // An exact first match forbids default fallback on every retry.
	floor                       securityLevel
	permit, clonePermit         *resource.Permit
	cloneRefs                   int // logical lifetime plus queued/running retry references; guarded by pendingMu
	msg                         *diam.Message
	ctx                         context.Context
	wait                        context.Context
	cancelWait                  context.CancelFunc
	directHost                  string // configured final destination selected on any leg (RFC 6733 §5.5.4)
	attemptedHosts              map[string]bool
	entries                     map[*session]pendingAttempt
	result                      chan sendResult
	done, failovering, everSent bool
	unsentRetry                 bool
	unsentCause                 error
	lastHop                     uint32
	current                     *session
}

func destination(msg *diam.Message, code uint32) (string, error) {
	var value string
	for _, field := range msg.AVP {
		if field == nil || field.Code != code || field.VendorID != 0 {
			continue
		}
		if value != "" {
			return "", fmt.Errorf("peer: duplicate destination AVP %d", code)
		}
		id, ok := field.Data.(datatype.DiameterIdentity)
		if !ok || len(id) == 0 {
			return "", fmt.Errorf("peer: malformed destination AVP %d", code)
		}
		value = identity(id)
	}
	return value, nil
}

func (m *Manager) clockNow() time.Time {
	if m.cfg.Now != nil {
		return m.cfg.Now()
	}
	return m.now()
}

func (m *Manager) usable(a *actor, app uint32) *session {
	return m.usableAt(a, app, m.clockNow())
}

func (m *Manager) usableAt(a *actor, app uint32, now time.Time) *session {
	s := m.routeSession(a, app)
	if s == nil || !a.leaseLiveAt(now) || !s.securityLiveAt(now) || !liveSession(s) {
		return nil
	}
	return s
}

// routeSession rechecks published eligibility without calling the configured
// clock or transport. Those checks must run before taking pendingMu.
func (m *Manager) routeSession(a *actor, app uint32) *session {
	if a == nil || a.retiring.Load() || !a.discoveryAllows(app) {
		return nil
	}
	rs := a.routing.Load()
	if rs == nil || !rs.eligible || !rs.allows(app) {
		return nil
	}
	if d := a.discovery.Load(); d != nil && (d.revoked || d.policyRev != rs.policyRev) {
		return nil
	}
	s := rs.session
	if s == nil || s.gen != rs.gen || s.retired.Load() || s.closing.Load() || s.terminal.Load() || (s.inbound && !s.ceaWritten.Load()) {
		return nil
	}
	select {
	case <-s.closed:
		return nil
	default:
		return s
	}
}

// sessionHealthyForTransmitted reports whether a session remains live and
// watchdog-healthy for an already-transmitted attempt whose routing policy
// was withdrawn while retryWithCause still held ownership.
func (m *Manager) sessionHealthyForTransmitted(a *actor, s *session) bool {
	if a == nil || a.retiring.Load() {
		return false
	}
	if d := a.discovery.Load(); d != nil && d.revoked {
		return false
	}
	rs := a.routing.Load()
	if rs == nil || !rs.healthy || rs.session != s || rs.gen != s.gen {
		return false
	}
	return !s.retired.Load() && !s.closing.Load() && !s.terminal.Load() && (!s.inbound || s.ceaWritten.Load()) && !isSessionClosed(s)
}

// selectPeer applies RFC 6733 §§6.1.1–6.1.6 for a request originating here.
// A configured Destination-Host is the final destination and cannot fail over.
// An unconfigured Destination-Host can be carried through a routed agent.
func (m *Manager) selectPeer(msg *diam.Message, excluded map[string]bool) (*actor, *session, error) {
	a, s, _, err := m.initialPeer(msg, excluded, 0)
	return a, s, err
}

func (m *Manager) initialPeer(msg *diam.Message, excluded map[string]bool, size int) (*actor, *session, bool, error) {
	now := m.clockNow()
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.selectPeerLocked(now, msg, excluded, plainTransport, false, size)
}

func (m *Manager) selectPeerLocked(now time.Time, msg *diam.Message, excluded map[string]bool, floor securityLevel, noDefaultFallback bool, size int) (*actor, *session, bool, error) {
	if msg == nil || msg.Header == nil {
		return nil, nil, false, ErrInvalidRequest
	}
	realm, err := destination(msg, avp.DestinationRealm)
	if err != nil {
		return nil, nil, false, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	if realm == "" {
		return nil, nil, false, fmt.Errorf("%w: missing Destination-Realm (RFC 6733 §6.1)", ErrNoRoute)
	}
	host, err := destination(msg, avp.DestinationHost)
	if err != nil {
		return nil, nil, false, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	if m.closing {
		return nil, nil, false, ErrFailover
	}
	if size == 0 {
		size = msg.Len()
	}
	if a := m.peers[host]; a != nil {
		// RFC 6733 §5.5.4: no alternate peer can deliver to an unavailable
		// configured final destination.
		if !excluded[host] && a.discoveryRealm(realm) && a.discoveryMessageIdentities(msg) {
			if s := m.usableAt(a, msg.Header.ApplicationID, now); s != nil && floor.allows(s.security) {
				if err := diam.CheckMessageSize(s.c, size); err != nil {
					return nil, nil, false, err
				}
				return a, s, false, nil
			}
		}
		return nil, nil, false, ErrUnableToDeliver
	}
	a, s, exact, err := m.selectRouteLocked(now, realm, msg.Header.ApplicationID, msg, excluded, floor, noDefaultFallback, size)
	if host != "" && errors.Is(err, ErrNoRoute) {
		return nil, nil, false, ErrUnableToDeliver
	}
	return a, s, exact, err
}

// selectRouteLocked requires m.mu.RLock and the normalized destination realm.
// A nil message queries realm and application eligibility only.
func (m *Manager) selectRouteLocked(now time.Time, realm string, app uint32, msg *diam.Message, excluded map[string]bool, floor securityLevel, noDefaultFallback bool, size int) (*actor, *session, bool, error) {
	if realm == "" {
		return nil, nil, false, ErrNoRoute
	}
	if strings.ContainsAny(realm, "* ") {
		return nil, nil, false, ErrInvalidRequest
	}

	// RFC 6733 §2.7: only an unmatched request uses the default. Even
	// expired dynamic entries count as matches until discovery removes them.
	table := m.routes.Load()
	key := routeKey{realm: realm, app: app}
	peers, exact := table.entries[key]
	dynamic := m.dynamicRoutes[key]
	exact = exact || len(dynamic) != 0
	if !exact {
		// RFC 6733 §§2.7, 5.5.4 and Verified Erratum 3806. Withdrawal
		// cannot expand an in-flight request's alternate peer set to the default.
		if noDefaultFallback {
			return nil, nil, false, ErrUnableToDeliver
		}
		var found bool
		peers, found = table.entries[routeKey{app: app}]
		if !found {
			return nil, nil, false, ErrNoRoute
		}
	}

	var sizeErr error
	candidate := func(a *actor) *session {
		if a == nil || excluded[identity(a.cfg.Host)] || !a.discoveryRealm(realm) || (msg != nil && !a.discoveryMessageIdentities(msg)) {
			return nil
		}
		// Preserve the preferred peer's policy when it is unavailable or
		// rejects the frame before transmission (RFC 6733 §§3, 5.5.4, 13.1).
		floor = max(floor, securityFloor(a.cfg.Endpoints))
		s := m.usableAt(a, app, now)
		if s == nil || !floor.allows(s.security) {
			return nil
		}
		if msg != nil {
			floor = max(floor, sessionFloor(s.security))
			if err := diam.CheckMessageSize(s.c, size); err != nil {
				sizeErr = err
				return nil
			}
		}
		return s
	}
	for _, name := range peers {
		a := m.peers[name]
		if s := candidate(a); s != nil {
			return a, s, exact, nil
		}
	}
	for _, r := range dynamic {
		if now.Before(r.expires) {
			if s := candidate(r.actor); s != nil {
				return r.actor, s, exact, nil
			}
		}
	}
	if sizeErr != nil {
		return nil, nil, false, sizeErr
	}
	return nil, nil, false, ErrUnableToDeliver
}

func (m *Manager) selectAlternate(p *pendingRequest, excluded map[string]bool) (*actor, *session, error) {
	now := m.clockNow()
	m.mu.RLock()
	defer m.mu.RUnlock()
	m.pendingMu.Lock()
	direct, floor := p.directHost != "", p.floor
	m.pendingMu.Unlock()
	if direct {
		return nil, nil, ErrUnableToDeliver
	}
	// Route lookup uses the pre-captured timestamp to avoid invoking the
	// application clock under m.mu. The destination pin and security floor share pendingMu.
	a, s, _, err := m.selectPeerLocked(now, p.msg, excluded, floor, p.exactRoute, int(p.msg.Header.MessageLength))
	if err == nil {
		// RFC 6733 §5.5.4. A final destination can be added after the
		// first send. Pin it before removal can race this reservation.
		if host, _ := destination(p.msg, avp.DestinationHost); host == identity(a.cfg.Host) {
			m.pendingMu.Lock()
			p.directHost = host
			m.pendingMu.Unlock()
		}
	}
	return a, s, err
}

func (m *Manager) cloneRequest(msg *diam.Message) (*diam.Message, error) {
	// Requests on the negotiated dictionary keep its generation across retries.
	dictionary := msg.Dictionary()
	snap := m.dictSnapshot
	if dictionary != m.dictionary() || snap == nil {
		snap = msg.DictionarySnapshot()
	}
	return msg.CloneWithSnapshot(snap)
}

// RFC 6733 §6.1.1. Validate local identities without modifying the caller's
// message or copying its AVP tree before pending admission.
func (m *Manager) requestSize(msg *diam.Message) (int, []*diam.AVP, error) {
	// RFC 6733 §4.1: Vendor-ID must not be set when the V flag is clear;
	// cloning normalizes that field to zero, which could alter identity checks.
	for _, field := range msg.AVP {
		if field == nil {
			return 0, nil, fmt.Errorf("%w: nil AVP", ErrInvalidRequest)
		}
		if field.VendorID != 0 && field.Flags&avp.Vbit == 0 {
			return 0, nil, fmt.Errorf("%w: AVP %d has Vendor-ID without V flag", ErrInvalidRequest, field.Code)
		}
	}
	size, err := msg.SerializedLength()
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	var missing []*diam.AVP
	for _, origin := range []struct {
		code  uint32
		local datatype.DiameterIdentity
		name  string
	}{
		{avp.OriginHost, m.cfg.Settings.OriginHost, "Origin-Host"},
		{avp.OriginRealm, m.cfg.Settings.OriginRealm, "Origin-Realm"},
	} {
		value, err := destination(msg, origin.code)
		if err != nil {
			return 0, nil, fmt.Errorf("%w: %s: %w", ErrInvalidRequest, origin.name, err)
		}
		if value == "" {
			field := diam.NewAVP(origin.code, avp.Mbit, 0, origin.local)
			size += field.Len()
			missing = append(missing, field)
		} else if value != identity(origin.local) {
			return 0, nil, fmt.Errorf("%w: %s does not match local identity", ErrInvalidRequest, origin.name)
		}
	}
	if size > diam.MaxMessageLength {
		return 0, nil, ErrInvalidRequest
	}
	return size, missing, nil
}

// Send copies and sends a locally originated request. Cancellation after the
// writer accepts bytes leaves the remote outcome ambiguous (RFC 6733 §5.5.4).
// A failover retransmission keeps the End-to-End ID and payload but sets T.
func (m *Manager) Send(ctx context.Context, msg *diam.Message) (*diam.Message, error) {
	if ctx == nil {
		return nil, ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// RFC 6733 §3 forbids the E bit on requests. Base exchanges belong to
	// the session state machine.
	if msg == nil || msg.Header == nil || msg.Header.Version != 1 || msg.Header.ApplicationID == 0 ||
		msg.Header.CommandFlags&(diam.RequestFlag|diam.ErrorFlag) != diam.RequestFlag {
		return nil, ErrInvalidRequest
	}
	switch msg.Header.CommandCode {
	case diam.CapabilitiesExchange, diam.DeviceWatchdog, diam.DisconnectPeer:
		return nil, ErrInvalidRequest
	}
	if !m.tryAdmitAppWork(&m.activeSends, nil) {
		if m.isClosing() {
			return nil, ErrFailover
		}
		return nil, ErrDraining
	}
	defer m.finishAppWork(&m.activeSends)
	size, missing, err := m.requestSize(msg)
	if err != nil {
		return nil, err
	}
	// RFC 6733 §6.1.4: a request addressed to this node is for local consumption.
	// Send does not loop a request back to this node's handlers.
	host, err := destination(msg, avp.DestinationHost)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	if host == identity(m.cfg.Settings.OriginHost) {
		return nil, fmt.Errorf("%w: local Destination-Host requires local dispatch", ErrInvalidRequest)
	}
	a, s, exact, err := m.initialPeer(msg, nil, size)
	if err != nil {
		// Preserve reject-immediately admission precedence for unroutable
		// traffic without consuming a pending slot on an impossible route.
		if !errors.Is(err, diam.ErrMessageTooLarge) && !errors.Is(err, ErrInvalidRequest) {
			if full := m.cfg.Runtime.ResourceController().RejectIfFull(resource.Pending); full != nil {
				return nil, full
			}
		}
		return nil, err
	}
	p := &pendingRequest{exactRoute: exact, floor: sessionFloor(s.security), ctx: ctx, result: make(chan sendResult, 1)}
	if host == identity(a.cfg.Host) {
		p.directHost = host
	}
	// One timer covers admission, ID generation, queueing and all retry legs.
	// Settle the request before waking any blocked permit or generator call.
	wait, cancel := context.WithCancel(ctx)
	defer cancel()
	p.wait, p.cancelWait = wait, cancel
	timer := m.cfg.Clock.AfterFunc(m.cfg.Timers.Request, func() {
		m.complete(p, nil, ErrRequestTimeout)
	})
	defer timer.Stop()
	// Settle p idempotently on any abnormal exit (for example a panicking custom
	// dictionary decoder during cloning) so pending and clone permits cannot leak.
	defer m.complete(p, nil, ErrFailover)
	if err = m.admitRequest(wait, p, msg, size, missing); err != nil {
		m.complete(p, nil, err)
		out := <-p.result
		return out.answer, out.err
	}
	var lastUnsentErr error
	excluded := make(map[string]bool)
	for {
		if err := ctx.Err(); err != nil {
			m.complete(p, nil, err)
			break
		}
		m.pendingMu.Lock()
		done := p.done
		m.pendingMu.Unlock()
		if done {
			break
		}
		err = m.reserveAndSend(p, a, s, false, false)
		if err == nil {
			break
		}
		if errors.Is(err, ErrPendingFull) || errors.Is(err, ErrQueueFull) || errors.Is(err, diam.ErrMessageTooLarge) {
			lastUnsentErr = err
		} else if !errors.Is(err, ErrFailover) {
			m.complete(p, nil, err)
			break
		}
		key := identity(a.cfg.Host)
		excluded[key] = true
		m.pendingMu.Lock()
		p.attemptedHosts[key] = true
		m.pendingMu.Unlock()
		a, s, err = m.selectAlternate(p, excluded)
		if err != nil {
			if errors.Is(err, diam.ErrMessageTooLarge) {
				lastUnsentErr = err
			}
			if lastUnsentErr != nil {
				m.complete(p, nil, lastUnsentErr)
			} else {
				m.complete(p, nil, ErrFailover)
			}
			break
		}
	}
	select {
	case out := <-p.result:
		return out.answer, out.err
	case <-ctx.Done():
		m.complete(p, nil, ctx.Err())
	}
	out := <-p.result
	return out.answer, out.err
}

func (m *Manager) reserveAndSend(p *pendingRequest, a *actor, s *session, retransmission, inRetry bool) error {
	// Keep transport callbacks and AVP length calculation outside pendingMu.
	if !a.leaseLive() || !s.securityLive() || s.isRetired() {
		return ErrFailover
	}
	sizeErr := diam.CheckMessageSize(s.c, p.msg.Len())
	m.pendingMu.Lock()
	if p.done {
		m.pendingMu.Unlock()
		return ErrFailover
	}
	if m.routeSession(a, p.msg.Header.ApplicationID) != s || !a.discoveryDestination(p.msg) {
		m.pendingMu.Unlock()
		return ErrFailover
	}
	if sizeErr != nil {
		m.pendingMu.Unlock()
		return sizeErr
	}
	if a.pendingCount >= m.cfg.Limits.PendingPerPeer {
		m.pendingMu.Unlock()
		return ErrPendingFull
	}
	entries := m.pending[s]
	if entries == nil {
		entries = make(map[uint32]*pendingRequest)
		m.pending[s] = entries
	}
	// RFC 6733 §3: set the T flag only when a previous attempt was transmitted
	// or its delivery outcome is uncertain, never after an unsent rejection.
	setRetransmit := retransmission && p.everSent
	// RFC 6733 §3: Hop-by-Hop is unique among outstanding requests on this
	// connection. Scanning skips occupied IDs after uint32 wrap.
	hop := m.nextHopIDLocked(s, p.lastHop, retransmission)
	attempt := *p.msg
	header := *p.msg.Header
	header.HopByHopID = hop
	if setRetransmit {
		header.CommandFlags |= diam.RetransmittedFlag
	} else {
		header.CommandFlags &^= diam.RetransmittedFlag
	}
	attempt.Header = &header
	entries[hop] = p
	m.pendingAttempts++
	p.entries[s] = pendingAttempt{hop: hop, generation: s.gen, actor: a}
	a.pendingCount++
	p.lastHop = hop
	p.current = s
	p.floor = max(p.floor, sessionFloor(s.security))
	p.unsentRetry = false
	p.unsentCause = nil
	p.attemptedHosts[identity(a.cfg.Host)] = true
	m.pendingMu.Unlock()
	var enqueuedAt, writeDeadline time.Time
	if m.cfg.Timers.Write > 0 {
		enqueuedAt = time.Now()
		writeDeadline = enqueuedAt.Add(m.cfg.Timers.Write)
	}
	if err := s.sendWrite(writeRequest{msg: &attempt, ctx: p.ctx, enqueuedAt: enqueuedAt, deadline: writeDeadline, pending: p}); err != nil {
		stillOwner := m.releaseUnsentAttempt(s, p, inRetry)
		if !stillOwner {
			// Concurrent failover or completion already claimed this request
			// (for example, s.close() ran between reservation and sendWrite).
			return nil
		}
		if errors.Is(err, diam.ErrMessageTooLarge) {
			return err
		}
		if errors.Is(err, ErrQueueFull) {
			m.logFailure(s, &attempt, "", slog.LevelWarn, "peer: outbound write queue full; failing over request", err)
			return ErrQueueFull
		}
		m.logFailure(s, &attempt, "", slog.LevelWarn, "peer: outbound send admission rejected; failing over request", err)
		return ErrFailover
	}
	if s.afterAdmission != nil {
		s.afterAdmission()
	}
	return nil
}

func (m *Manager) markSent(p *pendingRequest) {
	m.pendingMu.Lock()
	p.everSent = true
	m.pendingMu.Unlock()
}

func (m *Manager) markUnsent(s *session, p *pendingRequest) {
	m.pendingMu.Lock()
	if attempt, ok := p.entries[s]; ok {
		attempt.unsent = true
		p.entries[s] = attempt
	}
	m.pendingMu.Unlock()
}

func (m *Manager) releaseUnsentAttempt(s *session, p *pendingRequest, inRetry bool) bool {
	m.pendingMu.Lock()
	defer m.pendingMu.Unlock()
	if attempt, ok := p.entries[s]; ok {
		m.releasePendingLocked(s, p, attempt)
		delete(p.entries, s)
	}
	if p.done || p.current != s {
		return false
	}
	if !inRetry && p.failovering {
		return false
	}
	p.current = nil
	return true
}

func (m *Manager) releaseAttempt(s *session, p *pendingRequest) {
	m.pendingMu.Lock()
	if attempt, ok := p.entries[s]; ok {
		m.releasePendingLocked(s, p, attempt)
		delete(p.entries, s)
	}
	if p.current == s {
		p.current = nil
	}
	m.pendingMu.Unlock()
}

func (m *Manager) failoverUnsentAttempt(s *session, p *pendingRequest, cause error) {
	m.pendingMu.Lock()
	attempt, ok := p.entries[s]
	if ok {
		m.releasePendingLocked(s, p, attempt)
		delete(p.entries, s)
	}
	if p.done || p.current != s {
		m.pendingMu.Unlock()
		return
	}
	if p.failovering {
		// An active retry loop owns this logical request and has not yet
		// released ownership after reserveAndSend. Hand this unsent failure
		// back to that loop so it immediately tries the next eligible peer.
		p.unsentRetry = true
		p.unsentCause = cause
		p.current = nil
		m.pendingMu.Unlock()
		return
	}
	p.failovering = true
	p.current = nil
	m.pendingMu.Unlock()
	m.scheduleRetry(p, cause)
}

func (m *Manager) scheduleRetries(requests []*pendingRequest) {
	for _, p := range requests {
		m.scheduleRetry(p, nil)
	}
}

type retryTask struct {
	request     *pendingRequest
	cause       error
	hasCloneRef bool
}

// The caller has claimed p.failovering and released pendingMu. Never park
// a writer, actor or retirement callback waiting for a worker (RFC 6733 §5.5.4).
func (m *Manager) scheduleRetry(p *pendingRequest, cause error) {
	if !m.tryAddWork() {
		m.complete(p, nil, ErrFailover)
		return
	}
	m.pendingMu.Lock()
	hasCloneRef := false
	if p.clonePermit != nil {
		p.cloneRefs++
		hasCloneRef = true
	}
	m.pendingMu.Unlock()
	status := m.retries.Submit(retryTask{request: p, cause: cause, hasCloneRef: hasCloneRef})
	if status == executor.Admitted {
		return
	}
	if hasCloneRef {
		m.releaseRetryCloneRef(p)
	}
	defer m.wg.Done()
	if status == executor.Full {
		m.retryQueueRejections.Add(1)
		_, capacity := m.retries.Limits()
		m.emit(fullQueue(capacity).event())
		// Preserve answer grace when an administrative transfer cannot start.
		m.pendingMu.Lock()
		p.failovering = false
		waiting := p.done || p.finishRemovalTransferLocked(false)
		m.pendingMu.Unlock()
		if waiting {
			return
		}
		m.complete(p, nil, errors.Join(ErrFailover, ErrQueueFull))
		return
	}
	m.complete(p, nil, ErrFailover)
}

func (m *Manager) runRetry(task retryTask) {
	defer m.wg.Done()
	m.retryWithCause(task.request, task.cause)
}

func (m *Manager) releaseRetryTask(task retryTask) {
	if task.hasCloneRef {
		m.releaseRetryCloneRef(task.request)
	}
}

func (m *Manager) releaseRetryCloneRef(p *pendingRequest) {
	m.pendingMu.Lock()
	releaseCloneRefLocked(p)
	m.pendingMu.Unlock()
}

func releaseCloneRefLocked(p *pendingRequest) {
	if p.clonePermit == nil {
		return
	}
	p.cloneRefs--
	if p.cloneRefs <= 0 {
		p.clonePermit.Release()
		p.clonePermit = nil
		p.cloneRefs = 0
	}
}

func (m *Manager) nextHopIDLocked(s *session, avoid uint32, skipAvoid bool) uint32 {
	for {
		hop := atomic.AddUint32(&m.nextHop, 1)
		_, business := m.pending[s][hop]
		_, control := m.controls[s][hop]
		if !business && !control && (s.requests == nil || !s.requests.HasHopByHop(hop)) && (!skipAvoid || hop != avoid) {
			return hop
		}
	}
}

func requestAnswerHeader(p *pendingRequest, attempt pendingAttempt) *diam.Message {
	header := *p.msg.Header
	header.HopByHopID = attempt.hop
	header.CommandFlags &^= diam.RequestFlag | diam.RetransmittedFlag
	return &diam.Message{Header: &header}
}

// releasePendingLocked removes native ownership with the Manager reservation,
// including cancellation and failover legs that no longer await an answer.
func (m *Manager) releasePendingLocked(s *session, p *pendingRequest, attempt pendingAttempt) {
	if attempt.write != nil {
		attempt.write.Cancel()
	} else if s.requests != nil {
		s.requests.MatchAnswer(requestAnswerHeader(p, attempt), true)
	}
	if m.pending[s][attempt.hop] == p {
		m.pendingAttempts--
		delete(m.pending[s], attempt.hop)
		if attempt.actor != nil {
			attempt.actor.pendingCount--
			if attempt.grace || attempt.transferring {
				attempt.actor.signalRemoval()
			}
		}
		if len(m.pending[s]) == 0 {
			delete(m.pending, s)
		}
	}
}

func (m *Manager) complete(p *pendingRequest, answer *diam.Message, err error) {
	m.pendingMu.Lock()
	m.completeLocked(p, answer, err)
	m.pendingMu.Unlock()
}

// completeLocked settles one logical request, including every leg still
// eligible to answer (RFC 6733 §§5.5.4, 6.2.1). Only the winner publishes to
// the single-slot result channel. The caller holds pendingMu.
func (m *Manager) completeLocked(p *pendingRequest, answer *diam.Message, err error) bool {
	if p.done {
		return false
	}
	p.done = true
	for s, attempt := range p.entries {
		m.releasePendingLocked(s, p, attempt)
	}
	p.entries = nil
	delete(m.logicalPending, p)
	releaseCloneRefLocked(p)
	p.permit.Release()
	if p.cancelWait != nil {
		p.cancelWait()
	}
	p.result <- sendResult{answer: answer, err: err}
	return true
}

func (m *Manager) receiveAnswer(s *session, answer *diam.Message, delivery ...*protocolDelivery) {
	if answer == nil || answer.Header == nil {
		return
	}
	m.pendingMu.Lock()
	if s.isRetired() {
		m.pendingMu.Unlock()
		return
	}
	p := m.pending[s][answer.Header.HopByHopID]
	if p == nil || p.done {
		m.pendingMu.Unlock()
		m.report(s, answer, errors.New("peer: unmatched answer (RFC 6733 §6.2.1)"))
		m.protocolError(s.c, answer, diam.ProtocolUnexpectedMessage, 0, false, diam.ProtocolReplyNone, 0, delivery...)
		return
	}
	_, generation := s.binding()
	attempt, present := p.entries[s]
	if !present || attempt.generation != generation || !answerMatches(p, answer) {
		m.pendingMu.Unlock()
		m.report(s, answer, errors.New("peer: unmatched or mismatched answer (RFC 6733 §6.2.1)"))
		m.protocolError(s.c, answer, diam.ProtocolUnexpectedMessage, 0, false, diam.ProtocolReplyNone, 0, delivery...)
		return
	}
	m.completeLocked(p, answer, nil)
	m.pendingMu.Unlock()
}

// pendingAnswerLocked applies receiveAnswer's connection/generation/header
// ownership and the frozen publication boundary: Closing drains requests sent
// admitted before its latch, excluding queued reservations (RFC 6733 §§3, 5.6, 6.2.1).
// Caller holds pendingMu; no parser or hook runs here.
func (m *Manager) pendingAnswerLocked(s *session, answer *diam.Message) *pendingRequest {
	if s.isRetired() || answer == nil || answer.Header == nil {
		return nil
	}
	p := m.pending[s][answer.Header.HopByHopID]
	if p == nil || p.done {
		return nil
	}
	_, generation := s.binding()
	attempt, present := p.entries[s]
	if !present || !attempt.drain || attempt.generation != generation || !answerMatches(p, answer) {
		return nil
	}
	return p
}

func (m *Manager) matchesPendingAnswer(s *session, answer *diam.Message) bool {
	m.pendingMu.Lock()
	defer m.pendingMu.Unlock()
	return m.pendingAnswerLocked(s, answer) != nil
}

// receiveClosingAnswer completes admitted work without producing an unmatched
// answer hook if cancellation or completion raced with the Closing gate.
func (m *Manager) receiveClosingAnswer(s *session, answer *diam.Message) {
	m.pendingMu.Lock()
	p := m.pendingAnswerLocked(s, answer)
	if p == nil {
		m.pendingMu.Unlock()
		return
	}
	m.completeLocked(p, answer, nil)
	m.pendingMu.Unlock()
}

// closeAdmission freezes the drain set before disconnect effects. An unsent
// reservation follows the same failover path as transport closure, while sent
// requests keep their existing connection and generation (RFC 6733 §§5.4–5.6).
func (m *Manager) closeAdmission(s *session) {
	m.pendingMu.Lock()
	if s.requests != nil {
		s.requests.CloseAdmission()
	}
	s.closing.Store(true)
	var unsent []*pendingRequest
	for _, p := range m.pending[s] {
		attempt := p.entries[s]
		attempt.drain = attempt.writing && !attempt.unsent
		if s.requests != nil {
			// Writer selection precedes the native physical write gate. The
			// connection tracker owns the shared gate/Closing admission decision.
			attempt.drain = s.requests.MatchAnswer(requestAnswerHeader(p, attempt), false)
		}
		p.entries[s] = attempt
		if p.done || attempt.drain {
			continue
		}
		m.releasePendingLocked(s, p, attempt)
		delete(p.entries, s)
		if p.current == s {
			p.current = nil
			if !p.failovering {
				p.failovering = true
				unsent = append(unsent, p)
			}
		}
	}
	if len(m.pending[s]) == 0 {
		delete(m.pending, s)
	}
	m.pendingMu.Unlock()
	m.scheduleRetries(unsent)
}

func (m *Manager) hasInFlightRequests(s *session) bool {
	m.pendingMu.Lock()
	defer m.pendingMu.Unlock()
	for _, p := range m.pending[s] {
		attempt, present := p.entries[s]
		// Send tracks application work; CER/DWR/DPR use separate controls.
		// Closing froze this set at native write-gate admission, before its latch.
		if present && !p.done && attempt.generation == s.gen && attempt.drain {
			return true
		}
	}
	return false
}

func answerMatches(p *pendingRequest, answer *diam.Message) bool {
	return p.msg.Header.EndToEndID == answer.Header.EndToEndID &&
		p.msg.Header.CommandCode == answer.Header.CommandCode &&
		p.msg.Header.ApplicationID == answer.Header.ApplicationID &&
		answer.Header.CommandFlags&(diam.RequestFlag|diam.RetransmittedFlag) == 0
}

func (m *Manager) failoverSession(s *session) {
	if s == nil {
		return
	}
	m.pendingMu.Lock()
	var requests, failed []*pendingRequest
	for hop, p := range m.pending[s] {
		attempt, ok := p.entries[s]
		if !ok {
			delete(m.pending[s], hop)
			m.pendingAttempts--
			continue
		}
		if attempt.actor != nil && attempt.actor.removal.Load() != nil && isSessionClosed(s) {
			// A removed leg can no longer win the answer race. A transferred
			// request retains only its other legs. Grace ends with this session.
			m.releasePendingLocked(s, p, attempt)
			delete(p.entries, s)
			if p.current == s && !p.done {
				if attempt.grace {
					failed = append(failed, p)
				} else if !p.failovering {
					p.failovering = true
					requests = append(requests, p)
				}
			}
			continue
		}
		// Atomically distinguish an attempt that never reached the transport
		// (not yet admitted to the native write gate, or settled definitive
		// NotSent) from one whose publication is in flight or sent/uncertain.
		unsent := !attempt.writing || attempt.unsent
		if attempt.write != nil && attempt.write.CancelIfUnsent() {
			unsent = true
		}
		if unsent {
			// Definitely unsent: cancel and detach without setting everSent so
			// the next peer sends with T clear unless an earlier leg transmitted
			// (RFC 6733 §3).
			m.releasePendingLocked(s, p, attempt)
			delete(p.entries, s)
			if !p.done && p.current == s {
				p.current = nil
				if !p.failovering {
					p.failovering = true
					requests = append(requests, p)
				}
			}
			continue
		}
		if !p.done && p.current == s {
			// Publication started or completed; delivery outcome is uncertain.
			p.everSent = true
			if !p.failovering {
				p.failovering = true
				requests = append(requests, p)
			}
		}
	}
	if len(m.pending[s]) == 0 {
		delete(m.pending, s)
	}
	m.pendingMu.Unlock()
	for _, p := range failed {
		m.complete(p, nil, ErrFailover)
	}
	m.scheduleRetries(requests)
}

// failoverAllPending settles every remaining logical request when the Manager
// shuts down so no Send caller can remain stranded past Manager.Close.
func (m *Manager) failoverAllPending() {
	m.pendingMu.Lock()
	for p := range m.logicalPending {
		m.completeLocked(p, nil, ErrFailover)
	}
	m.pendingMu.Unlock()
}

func isSessionClosed(s *session) bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

// finishRemovalTransferLocked runs under pendingMu. An alternate that
// rejected queue admission may already have cleared p.current.
func (p *pendingRequest) finishRemovalTransferLocked(placed bool) bool {
	restored := false
	for s, attempt := range p.entries {
		if !attempt.transferring {
			continue
		}
		attempt.transferring = false
		if !placed && !restored && !isSessionClosed(s) && !s.closing.Load() && !attempt.unsent {
			attempt.grace = true
			p.current = s
			restored = true
		}
		p.entries[s] = attempt
		attempt.actor.signalRemoval()
	}
	return restored
}

func (m *Manager) retryWithCause(p *pendingRequest, cause error) {
	m.pendingMu.Lock()
	if p.done {
		p.failovering = false
		m.pendingMu.Unlock()
		return
	}
	excluded := maps.Clone(p.attemptedHosts)
	m.pendingMu.Unlock()
	m.failovers.Add(1)
	m.emit(diam.Event{Kind: diam.EventPeerFailover, Layer: diam.LayerPeer, Reason: peerReason(cause)})
	lastErr := cause
	for {
		a, s, err := m.selectAlternate(p, excluded)
		if err != nil {
			m.pendingMu.Lock()
			if errors.Is(err, diam.ErrMessageTooLarge) {
				lastErr = err
			}
			everSent := p.everSent
			p.failovering = false
			waiting := p.done || p.finishRemovalTransferLocked(false)
			m.pendingMu.Unlock()
			if waiting {
				return
			}
			if lastErr != nil {
				if !everSent {
					m.complete(p, nil, lastErr)
				} else {
					m.complete(p, nil, fmt.Errorf("%w: %w", ErrFailover, lastErr))
				}
			} else {
				m.complete(p, nil, ErrFailover)
			}
			return
		}
		if err := m.reserveAndSend(p, a, s, true, true); err != nil {
			if errors.Is(err, ErrPendingFull) || errors.Is(err, ErrQueueFull) || errors.Is(err, diam.ErrMessageTooLarge) {
				lastErr = err
			}
			excluded[identity(a.cfg.Host)] = true
			continue
		}
		retired := s.isRetired()
		live := a.leaseLive() && s.securityLive()
		m.pendingMu.Lock()
		if p.done {
			p.failovering = false
			m.pendingMu.Unlock()
			return
		}
		if p.unsentRetry {
			if p.unsentCause != nil {
				lastErr = p.unsentCause
			}
			p.unsentRetry = false
			p.unsentCause = nil
			excluded[identity(a.cfg.Host)] = true
			m.pendingMu.Unlock()
			continue
		}
		attempt, attached := p.entries[s]
		needsRetry := false
		if !attached {
			// Concurrent retirement, closing admission, or unsent release
			// detached this attempt while we still held retry ownership.
			if p.current == s {
				p.current = nil
			}
			needsRetry = true
		} else if p.current == s {
			sessionDead := retired || s.retired.Load() || isSessionClosed(s)
			closingUnsent := s.closing.Load() && !attempt.drain
			// Removal can commit while this loop still owns the retry.
			// A sent leg may retain answer ownership in Closing even when
			// the loop must immediately transfer the request to another peer.
			lostRoute := !s.closing.Load() && (!live || m.routeSession(a, p.msg.Header.ApplicationID) != s)
			unusable := !attempt.grace && (a.removal.Load() != nil || lostRoute)
			if sessionDead || closingUnsent || unusable {
				unsent := !attempt.writing || attempt.unsent || closingUnsent
				if attempt.write != nil && attempt.write.CancelIfUnsent() {
					unsent = true
				}
				if !unsent {
					p.everSent = true
					// A routing-policy withdrawal preserves an already-transmitted
					// attempt on a live, healthy session so its valid answer can
					// complete the request (RFC 6733 §§5.5.4, 6.2).
					if sessionDead || closingUnsent || a.removal.Load() != nil || !live || !m.sessionHealthyForTransmitted(a, s) {
						needsRetry = true
					}
				} else {
					m.releasePendingLocked(s, p, attempt)
					delete(p.entries, s)
					p.current = nil
					needsRetry = true
				}
			}
		}
		if needsRetry {
			excluded[identity(a.cfg.Host)] = true
			m.pendingMu.Unlock()
			continue
		}
		p.failovering = false
		p.finishRemovalTransferLocked(true)
		m.pendingMu.Unlock()
		// A writer can close the newly queued leg right after releasing
		// failovering; recheck so that closure cannot be missed.
		if isSessionClosed(s) {
			m.failoverSession(s)
		}
		return
	}
}

type admissionObserverKey struct{}

// WithRequestAdmission returns a context whose observer receives the assigned
// End-to-End Identifier once per admitted Send, before the first attempt.
// Admission does not guarantee delivery. The observer runs synchronously
// outside manager locks and should return promptly.
func WithRequestAdmission(ctx context.Context, observe func(uint32)) context.Context {
	return context.WithValue(ctx, admissionObserverKey{}, observe)
}

// admitRequest charges the retained copy separately from the transient
// clone buffer and from each session's write queue. Size includes any local
// origin AVPs and padding (RFC 6733 §3, Verified Erratum 3805).
func (m *Manager) admitRequest(ctx context.Context, p *pendingRequest, msg *diam.Message, size int, missing []*diam.AVP) error {
	c := m.cfg.Runtime.ResourceController()
	permit, err := c.Acquire(ctx, m.closingCh, resource.Pending, 1, resource.Policy)
	if err != nil {
		return err
	}
	m.pendingMu.Lock()
	select {
	case <-m.closingCh:
		m.completeLocked(p, nil, ErrFailover)
	default:
	}
	if p.done {
		m.pendingMu.Unlock()
		permit.Release()
		return ErrFailover
	}
	p.permit = permit
	m.logicalPending[p] = struct{}{}
	m.pendingMu.Unlock()

	clonePermit, err := c.Acquire(ctx, m.closingCh, resource.Queued, int64(size), resource.Policy)
	if err != nil {
		return err
	}
	m.pendingMu.Lock()
	if p.done {
		m.pendingMu.Unlock()
		clonePermit.Release()
		return ErrFailover
	}
	p.clonePermit = clonePermit
	p.cloneRefs = 1
	m.pendingMu.Unlock()

	copy, err := m.cloneAdmitted(ctx, msg, size)
	if err != nil {
		return err
	}
	for _, field := range missing {
		copy.AddAVP(field)
	}
	copy.SetContext(p.ctx)
	// RFC 6733 §3. Only a retransmission after failover carries T.
	copy.Header.CommandFlags &^= diam.RetransmittedFlag
	id, err := m.nextEndToEndID(ctx, 0, m.closingCh, nil)
	if err != nil {
		return err
	}
	copy.Header.EndToEndID = id
	m.pendingMu.Lock()
	if p.done {
		m.pendingMu.Unlock()
		return ErrFailover
	}
	p.msg = copy
	p.entries = make(map[*session]pendingAttempt)
	p.attemptedHosts = make(map[string]bool)
	m.pendingMu.Unlock()
	if observe, _ := ctx.Value(admissionObserverKey{}).(func(uint32)); observe != nil {
		observe(id)
	}
	return nil
}

func (m *Manager) cloneAdmitted(ctx context.Context, msg *diam.Message, size int) (*diam.Message, error) {
	buffer, err := m.cfg.Runtime.ResourceController().Acquire(ctx, m.closingCh, resource.Buffered, int64(size), resource.Policy)
	if err != nil {
		return nil, err
	}
	defer buffer.Release()
	copy, err := m.cloneRequest(msg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return copy, nil
}
