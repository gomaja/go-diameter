package oteldiam

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/peer"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
)

// Instrumentation shares one telemetry scope across a runtime and its owners.
// Install Observer once on each event path. A runtime also receives the
// transport events of its servers. Register the sources for lossless totals
// and live gauges, then call Close before shutting down the meter provider.
type Instrumentation struct {
	tracer       *Tracer
	metrics      *lifecycleMetrics
	mu           sync.Mutex
	sources      map[any]*diam.Runtime
	registration metric.Registration
	closeOnce    sync.Once
	closeErr     error
}

// NewInstrumentation initializes all instruments before installing the
// collection callback. Without WithMeterProvider it only traces and logs.
func NewInstrumentation(opts ...Option) (*Instrumentation, error) {
	t, mp, err := newTracer(nil, opts...)
	i := &Instrumentation{tracer: t, sources: make(map[any]*diam.Runtime)}
	if mp == nil {
		return i, err
	}
	meter := scopeMeter(mp)
	m, instruments, metricsErr := newLifecycleMetrics(meter)
	if err = errors.Join(err, metricsErr); err != nil {
		return nil, err
	}
	i.metrics = m
	t.metrics.messageSize = m.messageSize
	// One callback aggregates sources sharing a label set. Separate callbacks
	// could report the same observable series twice in one collection.
	i.registration, err = meter.RegisterCallback(i.collect, instruments...)
	if err != nil {
		if i.registration != nil {
			err = errors.Join(err, i.registration.Unregister())
		}
		return nil, err
	}
	return i, nil
}

// WrapHandler instruments an application handler using the shared tracer.
func (i *Instrumentation) WrapHandler(h diam.Handler) diam.Handler { return i.tracer.WrapHandler(h) }

// WrapHandlerFunc instruments an application handler function.
func (i *Instrumentation) WrapHandlerFunc(fn diam.HandlerFunc) diam.HandlerFunc {
	return i.tracer.WrapHandlerFunc(fn)
}

// Send traces one logical request, including any retries inside sender.
func (i *Instrumentation) Send(ctx context.Context, sender Sender, req *diam.Message) (*diam.Message, error) {
	return i.tracer.Send(ctx, sender, req)
}

// ProtocolErrorObserver records protocol errors and delegates to next.
func (i *Instrumentation) ProtocolErrorObserver(next func(diam.ProtocolErrorEvent)) func(diam.ProtocolErrorEvent) {
	return i.tracer.ProtocolErrorObserver(next)
}

// RegisterServer adds s to this scope's statistics collection. Callers must
// attach s.Runtime (for example via peer.Manager.BindServer) before registering.
func (i *Instrumentation) RegisterServer(s *diam.Server) error {
	if s == nil {
		return errors.New("oteldiam: nil server")
	}
	return i.register(s, s.Runtime)
}

// RegisterRuntime adds r to this scope's statistics collection.
func (i *Instrumentation) RegisterRuntime(r *diam.Runtime) error {
	if r == nil || r.ResourceController() == nil {
		return errors.New("oteldiam: nil or uninitialized runtime")
	}
	select {
	case <-r.ResourceController().Done():
		return diam.ErrRuntimeClosed
	default:
	}
	return i.register(r, nil)
}

// RegisterManager adds m to this scope's statistics collection.
func (i *Instrumentation) RegisterManager(m *peer.Manager) error {
	if m == nil {
		return errors.New("oteldiam: nil manager")
	}
	return i.register(m, nil)
}

func (i *Instrumentation) register(source any, rt *diam.Runtime) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.sources == nil {
		return errors.New("oteldiam: instrumentation closed")
	}
	if _, ok := i.sources[source]; ok {
		return fmt.Errorf("oteldiam: %T already registered", source)
	}
	i.sources[source] = rt
	return nil
}

// Close releases every source and unregisters the collection callback.
// It never closes the sources or their telemetry providers.
func (i *Instrumentation) Close() error {
	i.closeOnce.Do(func() {
		i.mu.Lock()
		i.sources = nil
		i.mu.Unlock()
		// Unregister may wait for a collection in progress.
		if i.registration != nil {
			i.closeErr = i.registration.Unregister()
		}
	})
	return i.closeErr
}

// Observer returns a concurrency-safe adapter for Diameter event dispatchers.
func (i *Instrumentation) Observer() diam.Observer { return diam.ObserverFunc(i.observe) }

func (i *Instrumentation) observe(e diam.Event) {
	ctx := context.Background()
	if i.metrics != nil {
		if (e.Kind == diam.EventStreamCountChanged || e.Kind == diam.EventAssociationEstablished) && e.Current == 0 && e.ConnectionID != 0 {
			i.observeStreams(ctx, e)
		} else {
			i.metrics.observe(ctx, e)
		}
	}
	var name string
	switch e.Kind {
	case diam.EventDialCompleted, diam.EventDialFailed:
		name = "diameter.transport.dial"
	case diam.EventHandshakeCompleted, diam.EventHandshakeFailed:
		name = "diameter.transport.handshake"
	case diam.EventCapabilitiesCompleted, diam.EventCapabilitiesFailed:
		name = "diameter.capabilities.exchange"
	default:
		return
	}
	now := time.Now()
	a := append(transportAttrs(e.Transport, e.Security), DirectionKey.String(e.Direction.String()), OutcomeKey.String(eventOutcome(e).String()), ReasonKey.String(e.Reason.String()))
	if e.Generation > 0 {
		a = append(a, ConnectionGenerationKey.Int64(int64(e.Generation)))
	}
	kind := trace.SpanKindInternal
	if e.Direction == diam.DirectionInbound {
		kind = trace.SpanKindServer
	} else if e.Direction == diam.DirectionOutbound || e.Kind == diam.EventDialCompleted || e.Kind == diam.EventDialFailed {
		kind = trace.SpanKindClient
	}
	_, span := i.tracer.tracer.Start(ctx, name, trace.WithTimestamp(now.Add(-max(e.Duration, 0))), trace.WithSpanKind(kind), trace.WithAttributes(a...))
	if eventOutcome(e) != diam.OutcomeSuccess {
		reason := e.Reason.String()
		if e.Reason == diam.ReasonNone {
			reason = eventOutcome(e).String()
		}
		span.SetAttributes(semconv.ErrorTypeKey.String(reason))
		span.SetStatus(codes.Error, reason)
	}
	span.End(trace.WithTimestamp(now))
}

func eventOutcome(e diam.Event) diam.Outcome {
	switch e.Kind {
	case diam.EventDialFailed, diam.EventHandshakeFailed, diam.EventCapabilitiesFailed:
		if e.Outcome != diam.OutcomeRejected {
			return diam.OutcomeFailure
		}
	case diam.EventDialCompleted, diam.EventHandshakeCompleted, diam.EventCapabilitiesCompleted:
		if e.Outcome == diam.OutcomeUnknown {
			return diam.OutcomeSuccess
		}
	}
	return e.Outcome
}

// The native SCTP events identify the association but omit its negotiated
// counts. Resolve these infrequent events from registered live generations.
// The ID is used only for the lookup and is never retained or exported.
func (i *Instrumentation) observeStreams(ctx context.Context, e diam.Event) {
	i.mu.Lock()
	sources := maps.Clone(i.sources)
	i.mu.Unlock()
	for source := range sources {
		server, ok := source.(*diam.Server)
		if !ok {
			continue
		}
		for _, c := range server.Connections() {
			if c.ID != e.ConnectionID || c.Retired || (e.Generation != 0 && e.Generation != c.Generation) {
				continue
			}
			e.Direction, e.Current = diam.DirectionInbound, int64(c.Streams.Inbound)
			i.metrics.observe(ctx, e)
			e.Direction, e.Current = diam.DirectionOutbound, int64(c.Streams.Outbound)
			i.metrics.observe(ctx, e)
			return
		}
	}
}
