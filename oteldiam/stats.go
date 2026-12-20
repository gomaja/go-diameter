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
type progress struct{ delivered, published int64 }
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
	p.delivered += n
	// A scrape may have already counted a delayed notification.
	if p.delivered > p.published {
		m.totals.add(name, p.delivered-p.published, attribute.NewSet(a...))
		p.published = p.delivered
	}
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

func (i *Instrumentation) collect(ctx context.Context, o metric.Observer) error {
	i.mu.Lock()
	sources := maps.Clone(i.sources)
	i.mu.Unlock()
	s := snapshot{points: make(samples), totals: make(map[bucket]sample)}
	for src, rt := range sources {
		if err := ctx.Err(); err != nil {
			return err
		}
		switch v := src.(type) {
		case *diam.Runtime:
			s.runtime(v.Stats())
		case *diam.Server:
			// Runtime connections and buffers include attached servers.
			shared := false
			if rt != nil {
				_, shared = sources[rt]
			}
			s.server(v, shared)
		case *peer.Manager:
			s.manager(v)
		}
	}
	m := i.metrics
	m.merge(&s)
	for k, v := range s.points {
		o.ObserveInt64(m.observable[k.name], v.value, metric.WithAttributeSet(v.attrs))
	}
	return nil
}

// Reconcile once per bucket after summing all registered sources. Stats
// may run ahead of the FIFO or survive a drop. Only the gap is attributed
// to fallback labels. Published counter series never move backwards.
func (m *lifecycleMetrics) merge(s *snapshot) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// First account for any newly observed permanent dispatcher drops so their
	// credit can restore detailed event attribution for reconciled buckets.
	for b, v := range s.totals {
		if b.name != ObserverDroppedMetric {
			continue
		}
		p := m.counts[b]
		if v.value > p.published {
			gap := v.value - p.published
			m.tainted = true
			m.dropCredits += gap
			m.totals.add(b.name, gap, v.attrs)
			p.published = v.value
			p.delivered = max(p.delivered, v.value)
			m.counts[b] = p
		} else if p.published == 0 {
			m.totals.add(b.name, 0, v.attrs)
		}
	}
	for b, v := range s.totals {
		if b.name == ObserverDroppedMetric {
			continue
		}
		p := m.counts[b]
		if v.value > p.published {
			gap := v.value - p.published
			m.totals.add(b.name, gap, v.attrs)
			p.published = v.value
			// Permanently dropped notifications will never arrive on the FIFO;
			// advance delivered up to the drop credit so subsequent events
			// keep their transport, security, and reason labels.
			if m.dropCredits > 0 && p.delivered < p.published {
				credit := min(p.published-p.delivered, m.dropCredits)
				p.delivered += credit
				m.dropCredits -= credit
			}
			m.counts[b] = p
		} else if p.published == 0 {
			m.totals.add(b.name, 0, v.attrs)
		}
	}
	// Dispatchers report their combined loss as LayerObservation without
	// identifying the owner. Prefer the per-owner counters when available.
	for key, value := range m.totals {
		if key.name == ObserverDroppedMetric || key.name == ObserverFailuresMetric {
			if layer, _ := value.attrs.Value(LayerKey); layer.AsString() == "observation" && s.hasObserverTotal(key.name) {
				continue
			}
		}
		s.points[key] = value
	}
	m.active(s, ConnectionsActiveMetric, s.connections)
	m.active(s, HandshakesActiveMetric, s.handshakes)
	if s.hasActive && s.connections == 0 && s.handshakes == 0 {
		m.tainted = false
	}
	if m.hasDTLS {
		phase := PhaseKey.String("record")
		s.gauge(DTLSRecordsBufferedMetric, m.dtlsRecords, phase)
		s.gauge(DTLSBufferedBytesMetric, m.dtlsBytes, phase)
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
	v := m.Stats()
	for _, p := range m.Peers() {
		state := "connecting"
		switch p.State {
		case peer.IOpen, peer.ROpen:
			state = "open"
		case peer.Closing:
			state = "closing"
		case peer.Closed:
			state = "closed"
		}
		s.gauge(PeerCountMetric, 1, StateKey.String(state), SecurityKindKey.String(securityName(p.Transport, p.SecuritySummary.Kind)), DynamicKey.Bool(p.Dynamic))
	}
	s.gauge(PeerSessionsMetric, int64(v.ActiveSessions))
	s.gauge(PeerPendingRequestsMetric, int64(v.PendingRequests))
	o, r := OutcomeKey.String("unknown"), ReasonKey.String("unknown")
	s.total(PeerReconnectsMetric, "", v.ReconnectsScheduled, o, r)
	s.total(PeerFailoversMetric, "", v.Failovers, o, r)
	d := v.Duplicates
	s.gauge(DuplicateEntriesMetric, int64(d.InFlight), StateKey.String("in_flight"))
	s.gauge(DuplicateEntriesMetric, int64(d.Entries-d.InFlight), StateKey.String("completed"))
	s.gauge(DuplicateBytesMetric, int64(d.RetainedBytes))
	s.gauge(DuplicateWaitersMetric, int64(d.Waiters))
	for op, n := range map[string]uint64{
		"hit": d.Hits, "miss": d.Misses, "evicted": d.Evictions,
		"waiter_rejected": d.WaiterRejections, "replay": d.Replays, "replay_failed": d.ReplayFailures,
	} {
		s.total(DuplicateOperationsMetric, op, n, OutcomeKey.String(op))
	}
	s.observer("peer", v.ObserverDrops, v.ObserverFailures)
}

func (s *snapshot) hasObserverTotal(name string) bool {
	for _, layer := range []string{"server", "runtime", "peer"} {
		if s.totals[bucket{name, layer}].value > 0 {
			return true
		}
	}
	return false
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
