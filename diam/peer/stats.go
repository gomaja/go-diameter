package peer

import (
	"errors"
	"slices"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/internal/observe"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
)

// DuplicateStats reports cache occupancy, completed replays, and cumulative decisions.
type DuplicateStats struct {
	Entries, InFlight, Replayable, Tombstones, Waiters    int
	RetainedBytes                                         int // captures, cached templates and replay buffers
	Bytes                                                 int // alias for RetainedBytes
	Hits, Misses, AdmissionRejections, WaiterRejections   uint64
	Expirations, AnswerEvictions, Replays, ReplayFailures uint64
	Evictions                                             uint64 // Expirations + AnswerEvictions
}

func (d *duplicateSuppressor) stats() DuplicateStats {
	d.mu.Lock()
	defer d.mu.Unlock()
	v := d.totals
	v.Entries, v.InFlight, v.Waiters = len(d.entries), d.inFlight, d.waiters
	v.Replayable, v.Tombstones = d.replayable, d.tombstones
	v.Bytes, v.RetainedBytes = d.bytes, d.bytes
	v.Evictions = v.Expirations + v.AnswerEvictions
	return v
}

// ManagerStats combines peer and session gauges with cumulative operation counts.
type ManagerStats struct {
	PolicyExcludedPeers, RecoveringPeers                                             int
	TotalPeers, EligiblePeers, OpenPeers, ConnectingPeers, ClosedPeers, ClosingPeers int
	ActiveSessions                                                                   int
	// PendingRequests includes detached retries. PendingAttempts counts
	// all attached wire legs, including those still eligible for late answers.
	PendingRequests, PendingAttempts int
	// RetryQueueDepth excludes running workers. RetryQueueRejections and
	// CallbackDrops count full retry and OnPeerEvent queues respectively.
	RetryQueueDepth                                                 int
	RetryQueueRejections, CallbackDrops                             uint64
	Failovers, ReconnectsScheduled, ObserverDrops, ObserverFailures uint64
	Duplicates                                                      DuplicateStats
}

// Stats samples each accounting domain separately. A request retransmitted
// on multiple sessions counts once.
func (m *Manager) Stats() ManagerStats {
	v := ManagerStats{Failovers: m.failovers.Load(), ReconnectsScheduled: m.reconnects.Load(), ObserverDrops: m.observer.Drops.Load(), ObserverFailures: m.observer.Failures.Load()}
	actors, sessions := m.snapshotActors()
	v.TotalPeers = len(actors)
	v.ActiveSessions = sessions
	for _, a := range actors {
		p := a.publishedSnapshot()
		if p.Eligible {
			v.EligiblePeers++
		}
		if p.PolicyExcluded {
			v.PolicyExcludedPeers++
		}
		if p.Authenticated && p.Watchdog == WatchdogReopen {
			v.RecoveringPeers++
		}
		switch p.State {
		case Closed:
			v.ClosedPeers++
		case IOpen, ROpen:
			v.OpenPeers++
		case Closing:
			v.ClosingPeers++
		default:
			v.ConnectingPeers++
		}
	}
	m.pendingMu.Lock()
	v.PendingRequests, v.PendingAttempts = len(m.logicalPending), m.pendingAttempts
	m.pendingMu.Unlock()
	if m.retries != nil {
		_, v.RetryQueueDepth = m.retries.Stats()
	}
	v.RetryQueueRejections = m.retryQueueRejections.Load()
	v.CallbackDrops = m.callbackDrops.Load()
	if d := m.duplicates; d != nil {
		v.Duplicates = d.stats()
	}
	return v
}

func (m *Manager) transportObserver() diam.Observer {
	if m.cfg.Observer == nil {
		return nil
	}
	return observe.Sink[diam.Event](m.enqueueObservation)
}
func (m *Manager) enqueueObservation(e diam.Event) {
	m.observer.Emit(m.cfg.Observer, e, func(n uint64) diam.Event {
		return diam.Event{Kind: diam.EventObserverDropped, Layer: diam.LayerObservation, Outcome: diam.OutcomeDropped, Reason: diam.ReasonQueueFull, Current: int64(n)}
	})
}
func (m *Manager) emit(e diam.Event) {
	if m.cfg.Observer != nil {
		m.enqueueObservation(e)
	}
	if m.cfg.LogMode != 0 {
		m.events.Log(m.cfg.Logger, m.cfg.LogMode, e)
	}
}

func peerReason(err error) diam.Reason {
	switch {
	case errors.Is(err, ErrInvalidRequest):
		return diam.ReasonProtocolRejected
	case errors.Is(err, ErrPendingFull):
		return diam.ReasonCapacity
	case errors.Is(err, ErrDraining):
		return diam.ReasonLocalShutdown
	case errors.Is(err, ErrLeaseExpired), errors.Is(err, ErrRequestTimeout):
		return diam.ReasonTimeout
	case errors.Is(err, ErrDiscoveryAdmission):
		return diam.ReasonProtocolRejected
	}
	return diam.ClassifyReason(err)
}

func (a *actor) transitions(prev, p PeerSnapshot, err error) {
	if a.m.cfg.Observer == nil && a.m.cfg.LogMode == 0 {
		return
	}
	e := diam.Event{Layer: diam.LayerPeer, Generation: p.Generation, Transport: p.Transport, Security: p.SecuritySummary, ConnectionID: p.ConnectionID, Reason: peerReason(err)}
	if prev.State != p.State {
		e.Kind = diam.EventPeerStateChanged
		a.m.emit(e)
	}
	diagnostic := a.predicate != nil && a.predicate.gen == p.Generation && a.predicate.diagnostic
	policyChanged := p.Authenticated && (diagnostic ||
		!prev.Authenticated && (p.PolicyExcluded || p.PolicyReason != PolicyReasonNone) ||
		prev.Authenticated && (prev.PolicyExcluded != p.PolicyExcluded ||
			prev.PolicyReason != p.PolicyReason ||
			!slices.Equal(prev.EffectiveApplications, p.EffectiveApplications) ||
			prev.RemoteRelay != p.RemoteRelay))
	if policyChanged {
		change := e
		change.Kind = diam.EventPeerPolicyChanged
		if p.PolicyExcluded {
			change.Outcome, change.Reason = diam.OutcomeRejected, diam.ReasonProtocolRejected
		}
		if diagnostic {
			change.Outcome = diam.OutcomeFailure
			a.predicate.diagnostic = false
		}
		a.m.emit(change)
	}
	if prev.Eligible != p.Eligible {
		e.Kind = diam.EventPeerIneligible
		if p.Eligible {
			e.Kind = diam.EventPeerEligible
			e.Outcome = diam.OutcomeSuccess
			e.Reason = diam.ReasonNone
		}
		a.m.emit(e)
	}
	if prev.Watchdog != p.Watchdog {
		e.Layer = diam.LayerWatchdog
		switch {
		case p.Watchdog == WatchdogSuspect:
			e.Kind = diam.EventWatchdogSuspect
			e.Outcome = diam.OutcomeFailure
			e.Reason = diam.ReasonTimeout
		case p.Watchdog == WatchdogOkay && (prev.Watchdog == WatchdogSuspect || prev.Watchdog == WatchdogReopen):
			e.Kind = diam.EventWatchdogRecovered
			e.Outcome = diam.OutcomeSuccess
			e.Reason = diam.ReasonNone
		default:
			return
		}
		a.m.emit(e)
	}
}

func (s *session) observe(k diam.EventKind, l diam.Layer, o diam.Outcome, r diam.Reason) {
	if s.m.cfg.Observer == nil && s.m.cfg.LogMode == 0 {
		return
	}
	dir := diam.DirectionOutbound
	if s.inbound {
		dir = diam.DirectionInbound
	}
	e := diam.Event{Kind: k, Layer: l, Outcome: o, Reason: r, ConnectionID: diam.ConnectionID(s.c), Direction: dir, Security: s.security.Summary()}
	if c, ok := diam.ConnAs[diam.TransportConn](s.c); ok {
		e.Transport = c.Transport()
	}
	_, e.Generation = s.binding()
	s.m.emit(e)
}
func (s *session) observation(n protocol.Notification) {
	if s.m.cfg.Observer == nil && s.m.cfg.LogMode == 0 {
		return
	}
	if k, r := s.exchange.Result(n); k != diam.EventUnknown {
		outcome := diam.OutcomeSuccess
		if k == diam.EventCapabilitiesFailed {
			outcome = diam.OutcomeFailure
		}
		s.observe(k, diam.LayerProtocol, outcome, r)
	}
	switch {
	case n.Protocol == diam.ProtocolWatchdogTimeout:
		s.observe(diam.EventWatchdogTimedOut, diam.LayerWatchdog, diam.OutcomeFailure, diam.ReasonTimeout)
	case n.Kind == protocol.WatchdogNotice && n.Diagnostic == "answer":
		s.observe(diam.EventWatchdogAnswerReceived, diam.LayerWatchdog, diam.OutcomeSuccess, diam.ReasonNone)
	}
}

func (a *actor) diagnostics(p *PeerSnapshot) {
	p.ReconnectAttempts = a.reconnectAttempts.Load()
	if t := a.nextReconnect.Load(); t != 0 {
		p.NextReconnectAt = time.Unix(0, t)
	}
	s := a.activeSession.Load()
	if s == nil {
		return
	}
	_, gen := s.binding()
	if gen != p.Generation {
		return
	}
	v := diam.Snapshot(s.c)
	p.LocalAddrs, p.RemoteAddrs, p.Streams = v.Local, v.Remote, v.Streams
	p.WriteQueueDepth, p.IngressQueueDepth = len(s.writes), len(s.ingress)
	s.m.pendingMu.Lock()
	p.PendingRequests = len(s.m.pending[s])
	s.m.pendingMu.Unlock()
	s.execMu.Lock()
	e := s.appExec
	s.execMu.Unlock()
	if e != nil {
		p.ActiveHandlers, p.QueuedHandlers = e.Stats()
	}
}

// unlockAndEmit publishes only the evictions made by this critical section.
// A count avoids allocating an event slice for a large reclamation.
func (d *duplicateSuppressor) unlockAndEmit(before uint64, kinds ...diam.EventKind) {
	evicted := d.evictions() - before
	d.mu.Unlock()
	if d.owner == nil || (d.owner.cfg.Observer == nil && d.owner.cfg.LogMode == 0) {
		return
	}
	for range evicted {
		d.owner.emit(diam.Event{Kind: diam.EventDuplicateEvicted, Layer: diam.LayerDuplicate})
	}
	for _, k := range kinds {
		d.emit(k)
	}
}

func (d *duplicateSuppressor) evictions() uint64 {
	return d.totals.Expirations + d.totals.AnswerEvictions
}

func (d *duplicateSuppressor) emit(k diam.EventKind) {
	e := diam.Event{Kind: k, Layer: diam.LayerDuplicate}
	switch k {
	case diam.EventDuplicateAdmissionRejected, diam.EventDuplicateWaiterRejected:
		e.Outcome, e.Reason = diam.OutcomeRejected, diam.ReasonCapacity
	case diam.EventDuplicateReplayFailed:
		e.Outcome, e.Reason = diam.OutcomeFailure, diam.ReasonProtocolRejected
	}
	if d.owner != nil {
		d.owner.emit(e)
	}
}

func (s *session) observeQueue(result *error) {
	if errors.Is(*result, ErrQueueFull) {
		s.observe(diam.EventQueueFull, diam.LayerAdmission, diam.OutcomeRejected, diam.ReasonQueueFull)
	}
}
