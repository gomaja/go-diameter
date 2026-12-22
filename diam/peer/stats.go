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
	// ActivePeers counts peers in any state other than Closed.
	ActivePeers                                                                      int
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

// PeerMetricBucket groups peers without exposing identities or addresses.
type PeerMetricBucket struct {
	State        PeerState
	Transport    diam.Transport
	SecurityKind diam.SecurityKind
	Dynamic      bool
}

// MetricsSnapshot combines manager counters with counts by peer attributes.
type MetricsSnapshot struct {
	Stats      ManagerStats
	PeerCounts map[PeerMetricBucket]int
}

// MetricsSnapshot samples published state without querying transport addresses
// or copying and sorting individual peer diagnostics.
func (m *Manager) MetricsSnapshot() MetricsSnapshot {
	counts := make(map[PeerMetricBucket]int)
	return MetricsSnapshot{Stats: m.stats(counts), PeerCounts: counts}
}

// Stats samples each accounting domain separately. A request retransmitted
// on multiple sessions counts once.
func (m *Manager) Stats() ManagerStats {
	return m.stats(nil)
}

func (m *Manager) stats(counts map[PeerMetricBucket]int) ManagerStats {
	v := ManagerStats{Failovers: m.failovers.Load(), ReconnectsScheduled: m.reconnects.Load(), ObserverDrops: m.observer.Drops.Load(), ObserverFailures: m.observer.Failures.Load()}
	actors, sessions := m.snapshotActors()
	v.TotalPeers = len(actors)
	for _, s := range sessions {
		if !s.isRetired() && !s.c.Closed() {
			v.ActiveSessions++
		}
	}
	for _, a := range actors {
		p := a.publishedSnapshot()
		if counts != nil {
			counts[PeerMetricBucket{State: p.State, Transport: p.Transport, SecurityKind: p.SecuritySummary.Kind, Dynamic: p.Dynamic}]++
		}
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
	v.ActivePeers = v.TotalPeers - v.ClosedPeers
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
	return observe.Sink[diam.Event]{Enqueue: m.enqueueObservation, Identity: m.observerKey}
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
	s.emit(diam.Event{Kind: k, Layer: l, Outcome: o, Reason: r})
}

func (s *session) emit(e diam.Event) {
	if s.m.cfg.Observer == nil && s.m.cfg.LogMode == 0 {
		return
	}
	switch e.Kind {
	case diam.EventCapabilitiesStarted:
		// initProtocol runs before publishing the session to any worker.
		s.capabilitiesStart = s.m.now()
	case diam.EventCapabilitiesCompleted, diam.EventCapabilitiesFailed:
		if !s.capabilitiesStart.IsZero() {
			e.Duration = max(s.m.now().Sub(s.capabilitiesStart), 0)
		}
	}
	e.Direction = diam.DirectionOutbound
	if s.inbound {
		e.Direction = diam.DirectionInbound
	}
	e.ConnectionID = diam.ConnectionID(s.c)
	e.Security = s.security.Summary()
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

// queueRejection captures occupancy under the admission lock. A consumer
// can free capacity before the observer is called.
type queueRejection struct {
	err            error
	resource       diam.ResourceKind
	limit, current int64
}

func fullQueue(capacity int) *queueRejection {
	return &queueRejection{ErrQueueFull, diam.ResourceQueuedHandlers, int64(capacity), int64(capacity)}
}

func runtimeRejection(err error) *queueRejection {
	r := &queueRejection{err: errors.Join(ErrQueueFull, err)}
	if limit, ok := errors.AsType[*diam.LimitError](err); ok {
		r.limit, r.current = limit.Limit, limit.Current
		switch limit.Resource {
		case diam.ResourceQueuedBytes.String():
			r.resource = diam.ResourceQueuedBytes
		case diam.ResourceQueuedHandlers.String():
			r.resource = diam.ResourceQueuedHandlers
		case diam.ResourceHandlers.String():
			r.resource = diam.ResourceHandlers
		}
	}
	return r
}

func (r *queueRejection) event() diam.Event {
	e := diam.Event{Kind: diam.EventQueueFull, Layer: diam.LayerAdmission, Outcome: diam.OutcomeRejected,
		Reason: diam.ReasonQueueFull, Resource: r.resource, Limit: r.limit, Current: r.current}
	if r.resource == diam.ResourceHandlers {
		e.Kind, e.Reason = diam.EventLimitReached, diam.ReasonCapacity
	}
	return e
}

func (s *session) observeQueue(r *queueRejection) {
	// Runtime shutdown and cancellation can also stop admission.
	if r != nil && r.resource != diam.ResourceNone {
		s.emit(r.event())
	}
}

func (s *session) observeExecutorFull(r *queueRejection, exec interface{ Limits() (int, int) }) {
	if r == nil {
		_, capacity := exec.Limits()
		r = fullQueue(capacity)
	}
	s.observeQueue(r)
}
