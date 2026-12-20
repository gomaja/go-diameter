package sm

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"unicode/utf8"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/internal/base"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
	"github.com/gomaja/go-diameter/diam/internal/transport"
)

var errControlReplyQueueFull = errors.New("sm: control reply writer queue full")

type appWorkItem struct {
	h        diam.Handler
	m        *diam.Message
	done     func()
	request  bool
	effect   protocol.Effect
	source   protocol.Input
	observer *acceptedObservation
}

// boundedExecutor bounds concurrent worker goroutines and queued work items
// using an O(1) ring buffer. It supports both one-step submission and two-step
// reserve/commit so callers can check capacity before consuming external state
// (such as PendingRequests answer ownership). If a worker terminates abnormally
// (for example via runtime.Goexit inside a user callback), a replacement worker
// is spawned for any remaining queued work so capacity and work-tracker tokens
// are never leaked.
type boundedExecutor struct {
	mu         sync.Mutex
	maxWorkers int
	maxQueue   int
	running    int
	reserved   int
	ring       []appWorkItem
	head       int
	count      int
	runItem    func(appWorkItem)
}

func newBoundedExecutor(maxWorkers, maxQueue int, runItem func(appWorkItem)) *boundedExecutor {
	if maxQueue <= 0 {
		maxQueue = max(maxWorkers*4, 64)
	}
	return &boundedExecutor{
		maxWorkers: maxWorkers,
		maxQueue:   maxQueue,
		runItem:    runItem,
	}
}

func (e *boundedExecutor) pushLocked(item appWorkItem) {
	if e.count == len(e.ring) {
		newCap := min(max(len(e.ring)*2, 8), e.maxQueue)
		next := make([]appWorkItem, newCap)
		if e.count > 0 {
			n := copy(next, e.ring[e.head:])
			copy(next[n:], e.ring[:e.head])
		}
		e.ring = next
		e.head = 0
	}
	tail := (e.head + e.count) % len(e.ring)
	e.ring[tail] = item
	e.count++
}

func (e *boundedExecutor) popLocked() (appWorkItem, bool) {
	if e.count == 0 {
		return appWorkItem{}, false
	}
	item := e.ring[e.head]
	e.ring[e.head] = appWorkItem{}
	e.head++
	if e.head == len(e.ring) {
		e.head = 0
	}
	e.count--
	if e.count == 0 {
		e.head = 0
	}
	return item, true
}

func (e *boundedExecutor) submit(item appWorkItem) bool {
	e.mu.Lock()
	if e.running+e.count+e.reserved >= e.maxWorkers+e.maxQueue {
		e.mu.Unlock()
		return false
	}
	if e.running < e.maxWorkers {
		e.running++
		e.mu.Unlock()
		go e.worker(item)
		return true
	}
	e.pushLocked(item)
	e.mu.Unlock()
	return true
}

func (e *boundedExecutor) reserve() bool {
	e.mu.Lock()
	if e.running+e.count+e.reserved >= e.maxWorkers+e.maxQueue {
		e.mu.Unlock()
		return false
	}
	e.reserved++
	e.mu.Unlock()
	return true
}

func (e *boundedExecutor) cancelReservation() {
	e.mu.Lock()
	if e.reserved > 0 {
		e.reserved--
	}
	e.mu.Unlock()
}

func (e *boundedExecutor) commit(item appWorkItem) {
	e.mu.Lock()
	if e.reserved > 0 {
		e.reserved--
	}
	if e.running < e.maxWorkers {
		e.running++
		e.mu.Unlock()
		go e.worker(item)
		return
	}
	e.pushLocked(item)
	e.mu.Unlock()
}

func (e *boundedExecutor) worker(first appWorkItem) {
	item := first
	normalReturn := false
	defer func() {
		if normalReturn {
			return
		}
		// Abnormal worker exit (e.g. runtime.Goexit inside a user callback):
		// transfer queued work to a replacement worker so capacity and
		// tracked work tokens cannot leak.
		e.mu.Lock()
		next, ok := e.popLocked()
		if !ok {
			e.running--
			e.mu.Unlock()
			return
		}
		e.mu.Unlock()
		go e.worker(next)
	}()
	for {
		e.runItem(item)
		e.mu.Lock()
		next, ok := e.popLocked()
		if !ok {
			e.running--
			normalReturn = true
			e.mu.Unlock()
			return
		}
		item = next
		e.mu.Unlock()
	}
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
			s.reqExec = newBoundedExecutor(maxC, maxQ, s.runQueuedApplication)
		}
		return s.reqExec
	}
	if s.ansExec == nil {
		s.ansExec = newBoundedExecutor(maxC, maxQ, s.runQueuedApplication)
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
		s.overloadExec = newBoundedExecutor(1, overloadCap, s.runOverloadRejection)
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
		s.controlReplyExec = newBoundedExecutor(1, replyCap, s.runControlReply)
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
	if !exec.submit(appWorkItem{done: done, effect: e, source: source, observer: observer}) {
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
	if item.done != nil {
		defer item.done()
	}
	defer func() {
		if v := recover(); v != nil {
			logMessage(s.conn, item.m, slog.LevelError, "sm: application handler panicked", fmt.Errorf("%v", v))
		}
	}()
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
	if !exec.submit(appWorkItem{m: m, done: done}) {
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
			answer = buildMinimalPermanentErrorAnswer(m, cfg, code)
			err = nil
		}
	}
	if err != nil {
		logMessage(s.conn, m, slog.LevelWarn, "sm: overloaded request error answer failed", err)
		return
	}
	if _, err := answer.WriteTo(s.conn); err != nil {
		logMessage(s.conn, m, slog.LevelDebug, "sm: overloaded request error answer write failed", err)
	}
}

// buildMinimalPermanentErrorAnswer constructs an E-clear RFC 6733 §7.1.5
// permanent-failure answer for a command absent from the dictionary, placing a
// valid request Session-Id first when it fits within MaxMessageLength.
func buildMinimalPermanentErrorAnswer(m *diam.Message, cfg base.Settings, code uint32) *diam.Message {
	answer := m.Answer(code)
	answer.Header.CommandFlags = m.Header.CommandFlags & diam.ProxiableFlag
	answer.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, cfg.OriginHost))
	answer.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, cfg.OriginRealm))
	if cfg.OriginStateID != 0 {
		answer.AddAVP(diam.NewAVP(avp.OriginStateID, avp.Mbit, 0, cfg.OriginStateID))
	}
	if sid := findTopLevelAVP(m, avp.SessionID); sid != nil {
		if s, ok := sid.Data.(datatype.UTF8String); ok && utf8.ValidString(string(s)) {
			copied := diam.NewAVP(avp.SessionID, avp.Mbit, 0, s)
			if answer.Len()+copied.Len() <= diam.MaxMessageLength {
				answer.InsertAVP(copied)
			}
		}
	}
	return answer
}
