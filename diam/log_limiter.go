package diam

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// LogMode selects allowlisted lifecycle logging. With an Observer, zero selects
// SafeStructuredLog. Without either option, legacy logger contracts apply,
// including their sensitive error and address fields.
type LogMode uint8

const (
	SafeStructuredLog LogMode = iota + 1
	DiagnosticLog
)

type logKey struct {
	kind   EventKind
	reason Reason
}

// EventLogger rate-limits failures independently for each bounded pair.
type EventLogger struct {
	mu   sync.Mutex
	next map[logKey]time.Time
}

func (l *EventLogger) Log(logger *slog.Logger, mode LogMode, e Event) {
	if mode == 0 {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	level := slog.LevelDebug
	switch {
	case e.Kind == EventObserverFailed || e.Reason == ReasonInternalError && e.Outcome == OutcomeFailure:
		level = slog.LevelError
	case e.Outcome >= OutcomeFailure || e.Kind == EventPeerReconnectScheduled:
		level = slog.LevelWarn
	case e.Kind == EventPeerEligible || e.Kind == EventPeerIneligible || e.Kind == EventShutdownCompleted || e.Kind == EventHandshakeCompleted || e.Kind == EventDialCompleted:
		level = slog.LevelInfo
	}
	ctx := context.Background()
	if !logger.Enabled(ctx, level) {
		return
	}
	if level >= slog.LevelWarn {
		key := logKey{e.Kind, e.Reason}
		now := time.Now()
		l.mu.Lock()
		if now.Before(l.next[key]) {
			l.mu.Unlock()
			return
		}
		if l.next == nil {
			l.next = make(map[logKey]time.Time)
		}
		l.next[key] = now.Add(time.Second)
		l.mu.Unlock()
	}
	attrs := []slog.Attr{slog.String("layer", e.Layer.String()), slog.String("transport", e.Transport.String()), slog.String("security", e.Security.Kind.String()), slog.String("outcome", e.Outcome.String()), slog.String("reason", e.Reason.String()), slog.String("resource", e.Resource.String()), slog.Duration("duration", e.Duration)}
	if mode == DiagnosticLog {
		attrs = append(attrs, slog.Uint64("connection_id", e.ConnectionID), slog.Uint64("generation", e.Generation), slog.Int("stream", int(e.Stream)), slog.Int64("current", e.Current), slog.Int64("limit", e.Limit))
	}
	logger.LogAttrs(ctx, level, "diameter."+e.Kind.String(), attrs...)
}

func (s *Server) logMode() LogMode {
	if s.LogMode == 0 && (s.Observer != nil || s.Runtime != nil && s.Runtime.Observer != nil) {
		return SafeStructuredLog
	}
	return s.LogMode
}

// Logger adapts existing protocol logging sites. Neither the message nor
// arbitrary attributes, groups, context values or panic data pass through.
func (l *EventLogger) Logger(dst *slog.Logger, mode LogMode) *slog.Logger {
	return slog.New(boundedHandler{l, dst, mode})
}

type boundedHandler struct {
	events *EventLogger
	dst    *slog.Logger
	mode   LogMode
}

func (h boundedHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelWarn
}
func (h boundedHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h boundedHandler) WithGroup(string) slog.Handler      { return h }
func (h boundedHandler) Handle(_ context.Context, r slog.Record) error {
	e := Event{Layer: LayerProtocol, Kind: EventMessageRejected, Outcome: OutcomeFailure, Reason: ReasonProtocolRejected}
	if r.Level >= slog.LevelError {
		e.Reason = ReasonInternalError
	}
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "error" {
			if err, ok := a.Value.Any().(error); ok {
				e.Reason = ClassifyReason(err)
			}
		}
		return true
	})
	h.events.Log(h.dst, h.mode, e)
	return nil
}
