package oteldiam

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/gomaja/go-diameter/diam"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Lifecycle metric names. Durations are in seconds and sizes are in bytes.
const (
	ConnectionsActiveMetric      = "diameter.transport.connections.active"
	ConnectionsOpenedMetric      = "diameter.transport.connections.opened"
	ConnectionsClosedMetric      = "diameter.transport.connections.closed"
	ConnectionsRejectedMetric    = "diameter.transport.connections.rejected"
	DialDurationMetric           = "diameter.transport.dial.duration"
	HandshakesActiveMetric       = "diameter.transport.handshakes.active"
	HandshakesMetric             = "diameter.transport.handshakes"
	HandshakeDurationMetric      = "diameter.transport.handshake.duration"
	MessageSizeMetric            = "diameter.transport.message.size"
	MessagesRejectedMetric       = "diameter.transport.messages.rejected"
	SecurityNegotiatedMetric     = "diameter.security.negotiated"
	AuthenticationFailuresMetric = "diameter.security.authentication.failures"
	GenerationsRetiredMetric     = "diameter.security.generations.retired"
	AssociationRestartsMetric    = "diameter.sctp.association.restarts"
	AssociationAbortsMetric      = "diameter.sctp.association.aborts"
	StreamsNegotiatedMetric      = "diameter.sctp.streams.negotiated"
	DTLSAuthFailuresMetric       = "diameter.dtls.auth.failures"
	DTLSRecordLimitReachedMetric = "diameter.dtls.record.limit.reached"
	DTLSRecordsBufferedMetric    = "diameter.dtls.records.buffered"
	DTLSBufferedBytesMetric      = "diameter.dtls.buffered.bytes"
	HandlersActiveMetric         = "diameter.runtime.handlers.active"
	QueueDepthMetric             = "diameter.runtime.queue.depth"
	QueueBytesMetric             = "diameter.runtime.queue.bytes"
	LimitRejectionsMetric        = "diameter.runtime.limit.rejections"
	BufferedBytesMetric          = "diameter.runtime.buffered.bytes"
	PeerCountMetric              = "diameter.peer.count"
	PeerSessionsMetric           = "diameter.peer.sessions.active"
	PeerPendingRequestsMetric    = "diameter.peer.pending.requests"
	PeerPolicyExcludedMetric     = "diameter.peer.policy.excluded"
	PeerRecoveringMetric         = "diameter.peer.recovering"
	PeerPendingAttemptsMetric    = "diameter.peer.pending.attempts"
	PeerRetryRejectionsMetric    = "diameter.peer.retry.rejections"
	PeerCallbackDropsMetric      = "diameter.peer.callback.drops"
	PeerReconnectsMetric         = "diameter.peer.reconnects"
	PeerFailoversMetric          = "diameter.peer.failovers"
	WatchdogTransitionsMetric    = "diameter.peer.watchdog.transitions"
	DuplicateEntriesMetric       = "diameter.peer.duplicate.entries"
	DuplicateBytesMetric         = "diameter.peer.duplicate.bytes"
	DuplicateWaitersMetric       = "diameter.peer.duplicate.waiters"
	DuplicateOperationsMetric    = "diameter.peer.duplicate.operations"
	ObserverDroppedMetric        = "diameter.observer.dropped"
	ObserverFailuresMetric       = "diameter.observer.failures"
	LifecycleEventsMetric        = "diameter.lifecycle.events"
)

type lifecycleMetrics struct {
	dial, handshake        metric.Float64Histogram
	messageSize, streams   metric.Int64Histogram
	dtlsRecords, dtlsBytes metric.Int64Histogram
	counters               map[string]metric.Int64Counter
	observable             map[string]metric.Int64Observable

	mu           sync.Mutex
	totals, live samples
	counts       map[bucket]progress
	tainted      bool
}

func newLifecycleMetrics(meter metric.Meter) (*lifecycleMetrics, []metric.Observable, error) {
	m := &lifecycleMetrics{
		counters:   make(map[string]metric.Int64Counter),
		observable: make(map[string]metric.Int64Observable),
		totals:     make(samples), live: make(samples),
		counts: make(map[bucket]progress),
	}
	var instruments []metric.Observable
	var errs []error
	check := func(name string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	var err error
	m.dial, err = meter.Float64Histogram(DialDurationMetric, metric.WithUnit("s"))
	check(DialDurationMetric, err)
	m.handshake, err = meter.Float64Histogram(HandshakeDurationMetric, metric.WithUnit("s"))
	check(HandshakeDurationMetric, err)
	m.messageSize, err = meter.Int64Histogram(MessageSizeMetric, metric.WithUnit("By"))
	check(MessageSizeMetric, err)
	m.streams, err = meter.Int64Histogram(StreamsNegotiatedMetric, metric.WithUnit("{stream}"))
	check(StreamsNegotiatedMetric, err)
	m.dtlsRecords, err = meter.Int64Histogram(DTLSRecordsBufferedMetric, metric.WithUnit("{record}"))
	check(DTLSRecordsBufferedMetric, err)
	m.dtlsBytes, err = meter.Int64Histogram(DTLSBufferedBytesMetric, metric.WithUnit("By"))
	check(DTLSBufferedBytesMetric, err)
	for _, name := range []string{
		ConnectionsClosedMetric, SecurityNegotiatedMetric, AuthenticationFailuresMetric,
		GenerationsRetiredMetric, AssociationAbortsMetric, DTLSAuthFailuresMetric,
		WatchdogTransitionsMetric, LifecycleEventsMetric, DTLSRecordLimitReachedMetric,
	} {
		m.counters[name], err = meter.Int64Counter(name, metric.WithUnit("1"))
		check(name, err)
	}
	for _, name := range []string{
		ConnectionsOpenedMetric, ConnectionsRejectedMetric, HandshakesMetric,
		MessagesRejectedMetric, AssociationRestartsMetric, LimitRejectionsMetric,
		PeerReconnectsMetric, PeerFailoversMetric, DuplicateOperationsMetric,
		ObserverDroppedMetric, ObserverFailuresMetric, PeerRetryRejectionsMetric, PeerCallbackDropsMetric,
	} {
		m.observable[name], err = meter.Int64ObservableCounter(name, metric.WithUnit("1"))
		check(name, err)
		instruments = append(instruments, m.observable[name])
	}
	for _, name := range []string{
		ConnectionsActiveMetric, HandshakesActiveMetric, HandlersActiveMetric, QueueDepthMetric, QueueBytesMetric,
		BufferedBytesMetric, PeerCountMetric, PeerSessionsMetric, PeerPendingRequestsMetric,
		PeerPolicyExcludedMetric, PeerRecoveringMetric, PeerPendingAttemptsMetric,
		DuplicateEntriesMetric, DuplicateBytesMetric, DuplicateWaitersMetric,
	} {
		unit := "1"
		if strings.HasSuffix(name, ".bytes") {
			unit = "By"
		}
		m.observable[name], err = meter.Int64ObservableGauge(name, metric.WithUnit(unit))
		check(name, err)
		instruments = append(instruments, m.observable[name])
	}
	return m, instruments, errors.Join(errs...)
}

var messageSets = func() [diam.DTLSOverSCTP + 1][diam.DirectionOutbound + 1]attribute.Set {
	var sets [diam.DTLSOverSCTP + 1][diam.DirectionOutbound + 1]attribute.Set
	for k := range sets {
		for d := range sets[k] {
			sets[k][d] = attribute.NewSet(TransportKey.String(transportName(diam.Transport(k))), DirectionKey.String(diam.Direction(d).String()))
		}
	}
	return sets
}()

func messageLabels(k diam.Transport, d diam.Direction) attribute.Set {
	if k > diam.DTLSOverSCTP {
		k = diam.TransportInvalid
	}
	if d > diam.DirectionOutbound {
		d = diam.DirectionUnknown
	}
	return messageSets[k][d]
}

func (m *lifecycleMetrics) observe(ctx context.Context, e diam.Event) {
	transport := TransportKey.String(transportName(e.Transport))
	security := SecurityKindKey.String(securityName(e.Transport, e.Security.Kind))
	direction := DirectionKey.String(e.Direction.String())
	outcome := OutcomeKey.String(eventOutcome(e).String())
	reason := ReasonKey.String(e.Reason.String())
	add := func(name string, a ...attribute.KeyValue) {
		m.counters[name].Add(ctx, 1, metric.WithAttributeSet(attribute.NewSet(a...)))
	}
	switch e.Kind {
	case diam.EventDialCompleted, diam.EventDialFailed:
		m.dial.Record(ctx, max(e.Duration.Seconds(), 0), metric.WithAttributeSet(attribute.NewSet(transport, outcome)))
		if eventOutcome(e) == diam.OutcomeSuccess {
			m.activity(ConnectionsActiveMetric, 1, transport, DirectionKey.String("outbound"), security)
			m.event(ConnectionsOpenedMetric, "dial", 1, transport, DirectionKey.String("outbound"), security)
		}
	case diam.EventAccepted:
		m.activity(ConnectionsActiveMetric, 1, transport, DirectionKey.String("inbound"), security)
		m.event(ConnectionsOpenedMetric, "accept", 1, transport, DirectionKey.String("inbound"), security)
	case diam.EventRejected:
		m.event(ConnectionsRejectedMetric, "", 1, transport, reason)
	case diam.EventClosed:
		m.activity(ConnectionsActiveMetric, -1, transport, direction, security)
		add(ConnectionsClosedMetric, transport, reason)
	case diam.EventHandshakeStarted:
		m.activity(HandshakesActiveMetric, 1, transport, security)
	case diam.EventHandshakeCompleted, diam.EventHandshakeFailed:
		m.activity(HandshakesActiveMetric, -1, transport, security)
		m.handshake.Record(ctx, max(e.Duration.Seconds(), 0), metric.WithAttributeSet(attribute.NewSet(security, outcome)))
		class := "failure"
		if eventOutcome(e) == diam.OutcomeSuccess {
			class = "success"
			add(SecurityNegotiatedMetric, negotiatedAttrs(e.Transport, e.Security)...)
		}
		m.event(HandshakesMetric, class, 1, security, outcome, reason)
	case diam.EventAuthenticationRejected, diam.EventAuthNegotiationFailed:
		add(AuthenticationFailuresMetric, security, reason)
		if e.Layer == diam.LayerDTLS || e.Security.Kind == diam.SecurityDTLS || e.Transport == diam.DTLSOverSCTP {
			add(DTLSAuthFailuresMetric, reason)
		}
	case diam.EventSecurityGenerationRetired:
		add(GenerationsRetiredMetric, security, reason)
	case diam.EventAssociationRestarted:
		m.event(AssociationRestartsMetric, "", 1, direction, security)
	case diam.EventAssociationAborted:
		add(AssociationAbortsMetric, reason)
	case diam.EventAssociationEstablished, diam.EventStreamCountChanged:
		// An asynchronous observer may run after the old generation has retired.
		if n := e.Streams.Inbound; n > 0 {
			m.streams.Record(ctx, int64(n), metric.WithAttributeSet(attribute.NewSet(DirectionKey.String("inbound"), security)))
		}
		if n := e.Streams.Outbound; n > 0 {
			m.streams.Record(ctx, int64(n), metric.WithAttributeSet(attribute.NewSet(DirectionKey.String("outbound"), security)))
		}
		if e.Streams == (diam.StreamInfo{}) && e.Current > 0 {
			// Preserve single-direction events from custom sources.
			m.streams.Record(ctx, e.Current, metric.WithAttributeSet(attribute.NewSet(direction, security)))
		}
	case diam.EventRecordLimitReached:
		phase := PhaseKey.String("record")
		add(DTLSRecordLimitReachedMetric, phase)
		opts := metric.WithAttributes(phase)
		m.dtlsRecords.Record(ctx, max(e.Current, 0), opts)
		m.dtlsBytes.Record(ctx, max(e.Bytes, 0), opts)
	case diam.EventMessageRejected, diam.EventInvalidFrame, diam.EventInvalidPPID, diam.EventInvalidStream:
		if e.Bytes > 0 {
			m.messageSize.Record(ctx, e.Bytes, metric.WithAttributeSet(messageLabels(e.Transport, e.Direction)))
		}
		m.event(MessagesRejectedMetric, e.Reason.String(), 1, transport, direction, reason)
	case diam.EventLimitReached, diam.EventQueueFull, diam.EventAdmissionRejected:
		// A full runtime queue emits both LimitReached and QueueFull for the same rejection.
		if e.Kind == diam.EventQueueFull && (e.Resource == diam.ResourceQueuedHandlers || e.Resource == diam.ResourceQueuedBytes) {
			break
		}
		m.event(LimitRejectionsMetric, e.Resource.String(), 1, ResourceKey.String(e.Resource.String()), reason)
	case diam.EventPeerReconnectScheduled:
		m.event(PeerReconnectsMetric, "", 1, outcome, reason)
	case diam.EventPeerFailover:
		m.event(PeerFailoversMetric, "", 1, outcome, reason)
	case diam.EventWatchdogRequestSent, diam.EventWatchdogAnswerReceived, diam.EventWatchdogSuspect, diam.EventWatchdogRecovered, diam.EventWatchdogTimedOut:
		add(WatchdogTransitionsMetric, StateKey.String(strings.TrimPrefix(e.Kind.String(), "watchdog_")))
	case diam.EventDuplicateHit, diam.EventDuplicateMiss, diam.EventDuplicateWaiterRejected, diam.EventDuplicateAdmissionRejected, diam.EventDuplicateReplayFailed:
		op := strings.TrimPrefix(e.Kind.String(), "duplicate_")
		m.event(DuplicateOperationsMetric, op, 1, OutcomeKey.String(op))
	case diam.EventObserverDropped:
		n := max(e.Current, 1)
		m.mu.Lock()
		m.tainted = true
		m.mu.Unlock()
		m.event(ObserverDroppedMetric, e.Layer.String(), n, LayerKey.String(e.Layer.String()))
	case diam.EventObserverFailed:
		m.event(ObserverFailuresMetric, e.Layer.String(), max(e.Current, 1), LayerKey.String(e.Layer.String()))
	default:
		// EventDuplicateEvicted cannot distinguish expiration from answer
		// eviction. Only the manager snapshot counts those operations.
		// Start, eligibility, retirement and shutdown notifications have no
		// dedicated completion measurement. Never retain a span until shutdown.
		add(LifecycleEventsMetric, LayerKey.String(e.Layer.String()), attribute.String("diameter.event", e.Kind.String()), outcome)
	}
}
