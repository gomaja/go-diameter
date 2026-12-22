package oteldiam

import (
	"context"
	"maps"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/peer"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// A bucket is the finest breakdown available in cumulative Stats. Event
// labels can be more specific, e.g. a failed handshake includes its reason.
type bucket struct{ name, class string }
type progress struct {
	published int64
	pending   int64
	details   samples
}
type series struct {
	name   string
	labels attribute.Distinct
}
type sample struct {
	value int64
	attrs attribute.Set
}
type samples map[series]sample

func (s samples) add(name string, n int64, attrs attribute.Set) {
	key := series{name, attrs.Equivalent()}
	s[key] = sample{s[key].value + n, attrs}
}

func (m *lifecycleMetrics) event(name, class string, n int64, a ...attribute.KeyValue) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b := bucket{name, class}
	p := m.counts[b]
	if p.details == nil {
		p.details = make(samples)
	}
	p.details.add(name, n, attribute.NewSet(a...))
	p.pending += n
	m.counts[b] = p
}

type snapshot struct {
	points                  samples
	hasActive               bool
	connections, handshakes int64
	totals                  map[bucket]sample
}

func (s *snapshot) gauge(name string, n int64, a ...attribute.KeyValue) {
	s.points.add(name, n, attribute.NewSet(a...))
}

func (s *snapshot) total(name, class string, n uint64, a ...attribute.KeyValue) {
	b := bucket{name, class}
	s.totals[b] = sample{s.totals[b].value + int64(n), attribute.NewSet(a...)}
}

func newSnapshot() snapshot {
	return snapshot{points: make(samples), totals: make(map[bucket]sample)}
}

func (s *snapshot) source(src any, shared bool) {
	switch v := src.(type) {
	case *diam.Runtime:
		s.runtime(v.Stats())
	case *diam.Server:
		s.server(v, shared)
	case *peer.Manager:
		s.manager(v)
	}
}

// Serialize sampling with detach so a collection sees each source exactly
// once, either in the live set or in the cumulative baseline.
func (i *Instrumentation) snapshot(ctx context.Context) (snapshot, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.sources == nil {
		return snapshot{}, nil
	}
	s := newSnapshot()
	maps.DeleteFunc(i.detached, func(_ any, d detachedSource) bool { return !d.alive() })
	maps.Copy(s.totals, i.baseline)
	for src, rt := range i.sources {
		if err := ctx.Err(); err != nil {
			return snapshot{}, err
		}
		// Runtime connections and buffers include attached servers.
		_, shared := i.sources[rt]
		s.source(src, shared)
	}
	// Once the last transport source detaches, delayed notifications cannot
	// resurrect its live gauges.
	s.hasActive = s.hasActive || i.detachedTransport
	i.metrics.merge(&s)
	return s, nil
}

func (i *Instrumentation) collect(ctx context.Context, o metric.Observer) error {
	s, err := i.snapshot(ctx)
	if err != nil {
		return err
	}
	for k, v := range s.points {
		o.ObserveInt64(i.metrics.observable[k.name], v.value, metric.WithAttributeSet(v.attrs))
	}
	return nil
}

// Events describe only the current collection interval. For a snapshot-backed
// bucket use their breakdown only when it accounts for exactly the increase.
// Otherwise publish that increase under the snapshot labels and discard the
// ambiguous details. Late notifications cannot raise the cumulative total.
func (m *lifecycleMetrics) merge(s *snapshot) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for b, v := range s.totals {
		p := m.counts[b]
		delta := v.value - p.published
		if b.name == ObserverDroppedMetric && delta > 0 {
			m.tainted = true
		}
		switch {
		case delta > 0 && delta == p.pending:
			m.publish(p.details)
		case delta > 0 || p.published == 0:
			m.totals.add(b.name, max(delta, 0), v.attrs)
		}
		p.published = max(p.published, v.value)
		p.pending = 0
		clear(p.details)
		m.counts[b] = p
	}
	for b, p := range m.counts {
		if p.pending == 0 {
			continue
		}
		// Dispatcher reports have no owner. The per-owner snapshots already
		// include these drops and failures, even if delivery was delayed.
		if len(s.totals) == 0 || b.name != ObserverDroppedMetric && b.name != ObserverFailuresMetric {
			m.publish(p.details)
			p.published += p.pending
		}
		p.pending = 0
		clear(p.details)
		m.counts[b] = p
	}
	maps.Copy(s.points, m.totals)
	m.active(s, ConnectionsActiveMetric, s.connections)
	m.active(s, HandshakesActiveMetric, s.handshakes)
	if s.hasActive && s.connections == 0 && s.handshakes == 0 {
		m.tainted = false
	}
}

func (m *lifecycleMetrics) publish(details samples) {
	for key, v := range details {
		m.totals.add(key.name, v.value, v.attrs)
	}
}

func (s *snapshot) observer(layer string, drops, failures uint64) {
	s.total(ObserverDroppedMetric, layer, drops, LayerKey.String(layer))
	s.total(ObserverFailuresMetric, layer, failures, LayerKey.String(layer))
}

func (s *snapshot) work(layer string, active, queued, queuedBytes, pending, waiters int64) {
	l := LayerKey.String(layer)
	s.gauge(HandlersActiveMetric, active, l, WorkClassKey.String("handler"))
	s.gauge(QueueDepthMetric, queued, l, QueueKey.String("handlers"))
	s.gauge(QueueBytesMetric, queuedBytes, l, QueueKey.String("handlers"))
	s.gauge(QueueDepthMetric, pending, l, QueueKey.String("pending_requests"))
	s.gauge(QueueDepthMetric, waiters, l, QueueKey.String("write_waiters"))
}

func (s *snapshot) active(conns, handshakes, buffered int64) {
	s.hasActive = true
	s.connections += conns
	s.handshakes += handshakes
	s.gauge(BufferedBytesMetric, buffered, ResourceKey.String("buffered_bytes"))
}

func (s *snapshot) runtime(v diam.RuntimeStats) {
	s.active(v.ActiveConnections, v.ActiveHandshakes, v.BufferedBytes)
	s.work("runtime", v.ActiveHandlers, v.QueuedHandlers, v.QueuedBytes, v.PendingRequests, v.WriteWaiters)
	for r := diam.ResourceConnections; r <= diam.ResourceQueuedBytes; r++ {
		key := r.String()
		s.total(LimitRejectionsMetric, key, v.Rejections[key], ResourceKey.String(key), ReasonKey.String("capacity"))
	}
	s.observer("runtime", v.ObserverDrops, v.ObserverFailures)
}

func (s *snapshot) server(server *diam.Server, shared bool) {
	v := server.Stats()
	if !shared {
		s.active(v.Connections, v.Handshakes, v.BufferedBytes)
	}
	s.work("server", v.ActiveHandlers, v.QueuedHandlers, v.QueuedBytes, v.PendingRequests, v.WriteWaiters)
	t, d, k, r := TransportKey.String("unknown"), DirectionKey.String("unknown"), SecurityKindKey.String("unknown"), ReasonKey.String("unknown")
	s.total(ConnectionsOpenedMetric, "accept", v.AcceptedTotal, t, DirectionKey.String("inbound"), k)
	s.total(ConnectionsRejectedMetric, "", v.RejectedTotal, t, r)
	s.total(HandshakesMetric, "failure", v.HandshakeFailures, k, OutcomeKey.String("failure"), r)
	s.total(AssociationRestartsMetric, "", v.AssociationRestarts, d, k)
	s.total(MessagesRejectedMetric, "message_too_large", v.OversizeRejections, t, d, ReasonKey.String("message_too_large"))
	s.observer("server", v.ObserverDrops, v.ObserverFailures)
}

func (s *snapshot) manager(m *peer.Manager) {
	s.peerMetrics(m.MetricsSnapshot())
}

func (s *snapshot) peerMetrics(snap peer.MetricsSnapshot) {
	v := snap.Stats
	for p, n := range snap.PeerCounts {
		state := "connecting"
		switch p.State {
		case peer.IOpen, peer.ROpen:
			state = "open"
		case peer.Closing:
			state = "closing"
		case peer.Closed:
			state = "closed"
		}
		s.gauge(PeerCountMetric, int64(n), StateKey.String(state), TransportKey.String(transportName(p.Transport)),
			SecurityKindKey.String(securityName(p.Transport, p.SecurityKind)), DynamicKey.Bool(p.Dynamic))
	}
	s.gauge(PeerPolicyExcludedMetric, int64(v.PolicyExcludedPeers))
	s.gauge(PeerRecoveringMetric, int64(v.RecoveringPeers))
	s.gauge(PeerPendingAttemptsMetric, int64(v.PendingAttempts))
	s.gauge(QueueDepthMetric, int64(v.RetryQueueDepth), LayerKey.String("peer"), QueueKey.String("retry"))
	s.total(PeerRetryRejectionsMetric, "", v.RetryQueueRejections)
	s.total(PeerCallbackDropsMetric, "", v.CallbackDrops)
	s.gauge(PeerSessionsMetric, int64(v.ActiveSessions))
	s.gauge(PeerPendingRequestsMetric, int64(v.PendingRequests))
	o, r := OutcomeKey.String("unknown"), ReasonKey.String("unknown")
	s.total(PeerReconnectsMetric, "", v.ReconnectsScheduled, o, r)
	s.total(PeerFailoversMetric, "", v.Failovers, o, r)
	d := v.Duplicates
	s.gauge(DuplicateEntriesMetric, int64(d.InFlight), StateKey.String("in_flight"))
	s.gauge(DuplicateEntriesMetric, int64(d.Replayable), StateKey.String("replayable"))
	s.gauge(DuplicateEntriesMetric, int64(d.Tombstones), StateKey.String("tombstone"))
	s.gauge(DuplicateBytesMetric, int64(d.RetainedBytes))
	s.gauge(DuplicateWaitersMetric, int64(d.Waiters))
	for op, n := range map[string]uint64{
		"hit": d.Hits, "miss": d.Misses, "admission_rejected": d.AdmissionRejections,
		"expired": d.Expirations, "answer_evicted": d.AnswerEvictions,
		"waiter_rejected": d.WaiterRejections, "replay": d.Replays, "replay_failed": d.ReplayFailures,
	} {
		s.total(DuplicateOperationsMetric, op, n, OutcomeKey.String(op))
	}
	s.observer("peer", v.ObserverDrops, v.ObserverFailures)
}

func (m *lifecycleMetrics) activity(name string, delta int64, a ...attribute.KeyValue) {
	attrs := attribute.NewSet(a...)
	k := series{name, attrs.Equivalent()}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.live[k] = sample{max(0, m.live[k].value+delta), attrs}
}

// Preserve the event breakdown only when no events were lost and it agrees
// with the authoritative gauge. A dropped open or close must never leave a
// stale breakdown.
func (m *lifecycleMetrics) active(s *snapshot, name string, total int64) {
	var observed int64
	for key, v := range m.live {
		if key.name == name {
			observed += v.value
		}
	}
	if s.hasActive && (m.tainted || observed != total || total == 0) {
		a := []attribute.KeyValue{TransportKey.String("unknown"), SecurityKindKey.String("unknown")}
		if name == ConnectionsActiveMetric {
			a = append(a, DirectionKey.String("unknown"))
		}
		s.gauge(name, total, a...)
		if total == 0 {
			for key := range m.live {
				if key.name == name {
					delete(m.live, key)
				}
			}
		}
		if m.tainted || observed != total {
			return
		}
	}
	for key, v := range m.live {
		if key.name == name {
			s.points[key] = v
		}
	}
}
