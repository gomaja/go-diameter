package sm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/internal/base"
	"github.com/gomaja/go-diameter/diam/internal/executor"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
	"github.com/gomaja/go-diameter/diam/internal/resource"
	"github.com/gomaja/go-diameter/diam/internal/transport"
)

var errControlReplyQueueFull = errors.New("sm: control reply writer queue full")

type appWorkItem struct {
	work     *resource.Work
	h        diam.Handler
	m        *diam.Message
	done     func()
	request  bool
	effect   protocol.Effect
	source   protocol.Input
	observer *acceptedObservation
}

type boundedExecutor = executor.Executor[appWorkItem]

func (s *acceptedHandshake) applicationExecutor(workers, queue int) *boundedExecutor {
	if queue <= 0 {
		queue = max(workers*4, 64)
	}
	hooks := executor.Hooks[appWorkItem]{
		Panic: func(item appWorkItem, v any) {
			logMessage(s.conn, item.m, slog.LevelError, "sm: application handler panicked", fmt.Errorf("%v", v))
		},
		Release: func(item appWorkItem) {
			item.work.Release()
			if item.done != nil {
				item.done()
			}
		},
	}
	if c := s.controller(); c != nil {
		hooks.Admit = func(item appWorkItem, queued bool) (appWorkItem, bool) {
			work, err := c.Admit(context.Background(), s.aborted, int64(item.m.Len()), queued, true)
			item.work = work
			return item, err == nil
		}
	}
	return executor.New(workers, queue, s.runQueuedApplication, hooks)
}

func connectionDispatchLimits(c diam.Conn) (maxConcurrent, maxQueued int, ok bool) {
	for cur := c; cur != nil; {
		if maxC, maxQ, found := transport.ConnectionDispatchLimits(cur); found {
			return maxC, maxQ, true
		}
		u, hasUnwrap := cur.(interface{ Unwrap() diam.Conn })
		if !hasUnwrap {
			return 0, 0, false
		}
		cur = u.Unwrap()
	}
	return 0, 0, false
}

func trackConnectionWork(c diam.Conn) (func(), bool) {
	for cur := c; cur != nil; {
		if done, ok := transport.TrackWork(cur); ok {
			return done, true
		}
		u, hasUnwrap := cur.(interface{ Unwrap() diam.Conn })
		if !hasUnwrap {
			return nil, false
		}
		cur = u.Unwrap()
	}
	return nil, false
}

func (s *acceptedHandshake) ensureDispatchLimitsLocked() (int, int, bool) {
	if !s.limitsChecked {
		s.maxConcurrent, s.maxQueued, s.hasDispatchLimits = connectionDispatchLimits(s.conn)
		s.limitsChecked = true
	}
	return s.maxConcurrent, s.maxQueued, s.hasDispatchLimits
}

func (s *acceptedHandshake) executorForLocked(m *diam.Message) *boundedExecutor {
	if s.sm == nil {
		return nil
	}
	maxC, maxQ, ok := s.ensureDispatchLimitsLocked()
	if !ok || maxC <= 0 {
		return nil
	}
	// Admit also covers registered base answers. Keep those on the answer
	// executor, matching diam.isBaseControlMessage (RFC 6733 §§5.3–5.5).
	_, inline := transport.ProtocolDispatch(s.sm)
	if inline && (m.Header.ApplicationID != 0 || !base.IsCommand(m)) {
		return nil
	}
	if m.Header.CommandFlags&diam.RequestFlag != 0 {
		if s.reqExec == nil {
			s.reqExec = s.applicationExecutor(maxC, maxQ)
		}
		return s.reqExec
	}
	if s.ansExec == nil {
		s.ansExec = s.applicationExecutor(maxC, maxQ)
	}
	return s.ansExec
}

func (s *acceptedHandshake) overloadExecutor() *boundedExecutor {
	s.mu.Lock()
	defer s.mu.Unlock()
	maxC, maxQ, ok := s.ensureDispatchLimitsLocked()
	if !ok || maxC <= 0 {
		return nil
	}
	if s.overloadExec == nil {
		overloadCap := max(maxQ*2, 64)
		s.overloadExec = executor.New(1, overloadCap, s.runOverloadRejection, executor.Hooks[appWorkItem]{})
	}
	return s.overloadExec
}

func (s *acceptedHandshake) controlReplyExecutor() *boundedExecutor {
	s.mu.Lock()
	defer s.mu.Unlock()
	maxC, maxQ, ok := s.ensureDispatchLimitsLocked()
	if !ok || maxC <= 0 {
		return nil
	}
	if s.controlReplyExec == nil {
		replyCap := max(maxQ*2, 64)
		s.controlReplyExec = executor.New(1, replyCap, s.runControlReply, executor.Hooks[appWorkItem]{})
	}
	return s.controlReplyExec
}

func (s *acceptedHandshake) enqueueControlReply(e protocol.Effect, source protocol.Input, observer *acceptedObservation) bool {
	exec := s.controlReplyExecutor()
	if exec == nil {
		return false
	}
	done, ok := trackConnectionWork(s.conn)
	if !ok {
		observer.finish()
		s.apply(protocol.Input{Kind: protocol.WriteResult, Token: e.Token, Stage: protocol.SkippedStage, Message: source.Message, Err: diam.ErrConnectionRetired, ReplyCode: protocolAnswerCode(e.Message), Error: source.Error})
		return true
	}
	if exec.Submit(appWorkItem{done: done, effect: e, source: source, observer: observer}) != executor.Admitted {
		done()
		observer.finish()
		logMessage(s.conn, e.Message, slog.LevelWarn, "sm: control reply writer saturated; dropping reply", errControlReplyQueueFull)
		s.apply(protocol.Input{Kind: protocol.WriteResult, Token: e.Token, Stage: protocol.SkippedStage, Message: source.Message, Err: errControlReplyQueueFull, ReplyCode: protocolAnswerCode(e.Message), Error: source.Error})
	}
	return true
}

func (s *acceptedHandshake) runControlReply(item appWorkItem) {
	if item.done != nil {
		defer item.done()
	}
	s.send(item.effect, item.source, item.observer)
}

func (s *acceptedHandshake) runQueuedApplication(item appWorkItem) {
	if item.work.Start(s.aborted) != nil {
		if item.request {
			s.runningHandlers.Add(-1)
		}
		return
	}
	s.serveApplicationInline(item.h, item.m)
}

func (s *acceptedHandshake) enqueueOverloadRejection(m *diam.Message) {
	if s.conn == nil || s.conn.Closed() || s.phase() >= protocol.Closed {
		return
	}
	exec := s.overloadExecutor()
	if exec == nil {
		s.rejectOverloadedRequest(m)
		return
	}
	done, ok := trackConnectionWork(s.conn)
	if !ok {
		return
	}
	if exec.Submit(appWorkItem{m: m, done: done}) != executor.Admitted {
		done()
		logMessage(s.conn, m, slog.LevelWarn, "sm: overload error writer saturated; dropping overload response", nil)
	}
}

func (s *acceptedHandshake) runOverloadRejection(item appWorkItem) {
	if item.done != nil {
		defer item.done()
	}
	if s.conn == nil || s.conn.Closed() || s.phase() >= protocol.Closed {
		return
	}
	s.rejectOverloadedRequest(item.m)
}

// findTopLevelAVP inspects top-level AVPs of m only (never descending into
// Grouped AVPs), matching RFC 6733 §§6.5 and 7.1.3 routing/session semantics.
func findTopLevelAVP(m *diam.Message, code uint32) *diam.AVP {
	if m == nil {
		return nil
	}
	for _, a := range m.AVP {
		if a != nil && a.Code == code && a.VendorID == 0 && a.Flags&avp.Vbit == 0 {
			return a
		}
	}
	return nil
}

func (s *acceptedHandshake) rejectOverloadedRequest(m *diam.Message) {
	// RFC 6733 §7.1.3: DIAMETER_TOO_BUSY (3004) MUST only be used when a
	// specific server was requested (top-level Destination-Host present);
	// otherwise return DIAMETER_UNABLE_TO_COMPLY (5012, RFC 6733 §7.1.5).
	code := uint32(diam.UnableToComply)
	protocolError := false
	if findTopLevelAVP(m, avp.DestinationHost) != nil {
		code = diam.TooBusy
		protocolError = true
	}
	cfg := s.sm.snapshotBaseSettings()
	answer, err := base.BuildErrorAnswer(m, cfg, code, nil, protocolError)
	if err != nil && !protocolError {
		// Custom application commands registered via HandleIdx may lack a
		// dictionary definition altogether. Only fall back when the command is
		// absent from the dictionary; never bypass validation for a declared
		// command whose answer grammar BuildErrorAnswer could not satisfy
		// (RFC 6733 §7.1.5).
		if _, findErr := m.DictionarySnapshot().FindCommand(m.Header.ApplicationID, m.Header.CommandCode); findErr != nil {
			answer = base.BuildMinimalPermanentErrorAnswer(m, cfg, code)
			err = nil
		}
	}
	if err != nil {
		logMessage(s.conn, m, slog.LevelWarn, "sm: overloaded request error answer failed", err)
		return
	}
	answer = base.FitErrorAnswer(s.conn, answer)
	if _, err := answer.WriteTo(s.conn); err != nil {
		logMessage(s.conn, m, slog.LevelDebug, "sm: overloaded request error answer write failed", err)
	}
}
