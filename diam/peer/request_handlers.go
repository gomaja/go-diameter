package peer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"runtime"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/internal/base"
	"github.com/gomaja/go-diameter/diam/internal/executor"
	"github.com/gomaja/go-diameter/diam/internal/resource"
	"github.com/gomaja/go-diameter/diam/internal/transport"
)

// HandleIdx registers handler for the requests a remote peer initiates with this
// application and command (RFC 6733 §1). diam.ALL_CMD_INDEX catches requests no
// other index matches, in any advertised application. A request with no route
// keeps its 3001 or 3007 answer (RFC 6733 §7.1.3).
//
// HandleIdx panics for a nil handler, a duplicate index, an answer index, code
// CER, DWR or DPR in any application, and an application this Manager does not
// advertise: such a route could never run. Registration is safe at any time and
// applies to later messages, so register before Start or Server.Serve.
//
// Handlers run on Manager's goroutines, concurrently up to
// Limits.HandlersPerConnection, whatever Server.MaxConcurrentHandlers is. A
// request reaches a handler only after protocol validation: one with an error
// gets its error answer, and one received while Closing or in the watchdog's
// REOPEN state is dropped. On a discovered peer, a request outside its live
// lease has no route. Without explicit peer policy, local application support
// suffices. AllowedRealms, AllowedApplications or Admission also require the
// request to pass peer policy and match the effective applications, including
// on duplicate replay. Correlated answers and base messages are unaffected.
// Manager does not check Destination-Host or Destination-Realm
// or forward requests. By default the handler sees every retry, including its
// T bit. With Config.DuplicateSuppression it must answer synchronously through
// c and may write only one matching answer. Unwrapped writes bypass capture.
//
// smpeer.FromContext(c.Context()) identifies the peer. The handler answers by
// writing to c: Message.Answer supplies the identifiers, stream, Proxy-Info and
// Result-Code, and the handler adds Session-Id and the local Origin-Host and
// Origin-Realm (RFC 6733 §6.2, Verified Erratum 4887). c behaves like the native
// Conn, whose optional interfaces diam.ConnAs finds, except that:
//   - writing a request fails with ErrInvalidRequest and writes nothing; use Send;
//   - writing after a discovered peer's lease expires fails with ErrLeaseExpired;
//   - a failed write closes the connection, unless it is already closed,
//     retired, or a message-local unsent rejection (such as SCTP EMSGSIZE,
//     ErrInvalidStream, or caller cancellation with zero bytes delivered);
//   - Close ends the session at once and fails its pending requests over.
//
// An answer from a replaced connection generation fails with
// diam.ErrConnectionRetired.
//
// A panic is logged at Error with its stack. The request gets no answer and the
// connection stays open. Manager.Close waits for running handlers, so a handler
// must not call it synchronously.
func (m *Manager) HandleIdx(cmd diam.CommandIndex, handler diam.Handler) {
	if cmd != diam.ALL_CMD_INDEX {
		if !cmd.Request {
			panic(fmt.Sprintf("peer: cannot register answer handler %v", cmd))
		}
		switch cmd.Code {
		case diam.CapabilitiesExchange, diam.DeviceWatchdog, diam.DisconnectPeer:
			panic(fmt.Sprintf("peer: cannot overwrite reserved command %v", cmd))
		}
		if !m.supportsApplication(cmd.AppID) {
			panic(fmt.Sprintf("peer: application %d is not advertised", cmd.AppID))
		}
	}
	m.handlerMux.HandleIdx(cmd, handler)
	m.hasHandlers.Store(true)
}

func (s *session) hasRequestHandler(msg *diam.Message) bool {
	if msg == nil || msg.Header == nil || msg.Header.CommandFlags&diam.RequestFlag == 0 || !s.m.supportsApplication(msg.Header.ApplicationID) {
		return false
	}
	if !s.allowsRequest(msg) {
		return false
	}
	_, found := s.m.handlerMux.Handler(msg)
	return found
}

func (s *session) allowsRequest(msg *diam.Message) bool {
	a, _ := s.binding()
	return a == nil || a.leaseLive() && a.inboundAllowed(s, msg.Header.ApplicationID)
}

type peerAppItem struct {
	rejection *queueRejection
	work      *resource.Work
	msg       *diam.Message
	workDone  func()
}

type peerAppExecutor = executor.Executor[peerAppItem]
type overloadItem struct {
	rejection *queueRejection
	msg       *diam.Message
	workDone  func()
	queued    queueCharge
}

type peerOverloadExecutor = executor.Executor[overloadItem]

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

func (s *session) appExecutor() *peerAppExecutor {
	s.execMu.Lock()
	defer s.execMu.Unlock()
	if s.appExec == nil {
		n, q := s.m.handlersPerConnection(), s.m.applicationQueueCap()
		if s.m.cfg.Runtime != nil {
			if c, ok := diam.ConnAs[interface{ Runtime() *diam.Runtime }](s.c); ok {
				if nc, nq, found := transport.ConnectionDispatchLimits(c); found && nc > 0 {
					n = min(n, nc)
					q = min(q, nq)
				}
			}
		}
		if q <= 0 {
			q = max(n*4, 64)
		}
		hooks := executor.Hooks[peerAppItem]{
			Panic: s.logRequestPanic,
			Release: func(item peerAppItem) {
				item.work.Release()
				s.finishRequest(item.workDone)
			},
		}
		if c := s.m.cfg.Runtime.ResourceController(); c != nil {
			hooks.Admit = func(item peerAppItem, queued bool) (peerAppItem, bool) {
				work, err := c.Admit(context.Background(), nil, int64(item.msg.Len()), queued, true)
				if err != nil {
					item.rejection = runtimeRejection(err)
				}
				item.work = work
				return item, err == nil
			}
		}
		s.appExec = executor.New(n, q, s.runRequestHandler, hooks)
		if s.execClosed {
			s.appExec.Stop()
		}
	}
	return s.appExec
}

func (s *session) overloadExecutor() *peerOverloadExecutor {
	s.execMu.Lock()
	defer s.execMu.Unlock()
	if s.overloadExec == nil {
		capSize := max(s.m.applicationQueueCap()*2, 64)
		s.overloadExec = executor.New(1, capSize, s.runOverloadRejection, executor.Hooks[overloadItem]{
			Admit: func(item overloadItem, _ bool) (overloadItem, bool) {
				item.queued, item.rejection = s.chargeQueue(item.queued.size)
				return item, item.rejection == nil
			},
			Release: func(item overloadItem) {
				defer s.m.wg.Done()
				s.releaseQueue(item.queued)
				if item.workDone != nil {
					item.workDone()
				}
			},
		})
		if s.execClosed {
			s.overloadExec.Stop()
		}
	}
	return s.overloadExec
}

func (s *session) closeExecutors() []peerAppItem {
	s.execMu.Lock()
	s.execClosed = true
	appExec := s.appExec
	overloadExec := s.overloadExec
	s.execMu.Unlock()
	var droppedApp []peerAppItem
	if appExec != nil {
		droppedApp = appExec.Stop()
	}
	if overloadExec != nil {
		overloadExec.Stop()
	}
	return droppedApp
}

// dispatchRequest runs off the actor after Server admission has been released.
// It never blocks the connection reader: admitted requests beyond
// HandlersPerConnection queue up to Limits.ApplicationQueue, and requests
// beyond that capacity receive an RFC 6733 §§6.5, 7.1.3/7.1.5 overload reply.
func (s *session) dispatchRequest(msg *diam.Message) {
	s.dispatchRequestWithWork(msg, nil)
}

func (s *session) dispatchRequestWithWork(msg *diam.Message, workDone func()) {
	drop := func(done func()) {
		s.m.logFailure(s, msg, "", slog.LevelWarn, "peer: request handler dropped; connection closed", net.ErrClosed)
		s.finishRequest(done)
	}
	select {
	case <-s.closed:
		drop(workDone)
		return
	default:
	}
	if workDone == nil {
		workDone, _ = trackConnectionWork(s.c)
	}
	exec := s.appExecutor()
	item, status := exec.SubmitWithResult(peerAppItem{msg: msg, workDone: workDone})
	switch status {
	case executor.Admitted:
		return
	case executor.Closed:
		drop(workDone)
		return
	case executor.Full:
		s.observeExecutorFull(item.rejection, exec)
		s.m.logFailure(s, msg, "", slog.LevelWarn, "peer: request handler queue full; rejecting request", ErrQueueFull)
		// Transfer workDone seamlessly to the overload writer before releasing
		// the request handler reservation so transport shutdown waits for the
		// overload reply without a zero-count gap.
		s.enqueueOverloadRejectionWithWork(msg, workDone)
		s.finishRequest(nil)
	}
}

func (s *session) finishRequest(workDone func()) {
	if workDone != nil {
		workDone()
	}
	s.handlersInFlight.Add(-1)
	if a, _ := s.binding(); a != nil && a.handlersInFlight.Add(-1) == 0 {
		a.signalRemoval()
	}
	s.m.finishAppWork(&s.m.activeHandlers)
	s.m.wg.Done()
}

func (s *session) logRequestPanic(item peerAppItem, value any) {
	stack := make([]byte, panicStackSize)
	stack = stack[:runtime.Stack(stack, false)]
	host := ""
	if a, _ := s.binding(); a != nil {
		host = string(a.cfg.Host)
	}
	s.m.logger().LogAttrs(item.msg.Context(), slog.LevelError, "peer: panic in request handler",
		slog.String("peer_host", host), slog.Any("panic", value),
		slog.String("stack", string(stack)), slog.Any("message", item.msg))
}

func (s *session) runRequestHandler(item peerAppItem) {
	if item.work.Start(s.closed) != nil {
		return
	}
	// A lease refresh can narrow authorization while the handler is queued.
	if !s.allowsRequest(item.msg) {
		s.rejectDuplicate(item.msg, diam.UnableToDeliver, nil)
		return
	}
	if handler, found := s.m.handlerMux.Handler(item.msg); found {
		if d := s.m.duplicates; d != nil {
			d.serve(s, handler, item.msg)
			return
		}
		handler.ServeDIAM(s.handlerConn, item.msg)
	}
}

func (s *session) enqueueOverloadRejection(msg *diam.Message) {
	s.enqueueOverloadRejectionWithWork(msg, nil)
}

func (s *session) enqueueOverloadRejectionWithWork(msg *diam.Message, workDone func()) {
	releaseWork := func() {
		if workDone != nil {
			workDone()
		}
	}
	if msg == nil || msg.Header == nil || s.c == nil || s.c.Closed() || s.isRetired() || s.closing.Load() {
		releaseWork()
		return
	}
	select {
	case <-s.closed:
		releaseWork()
		return
	default:
	}
	if s.beforeOverloadAddWork != nil {
		s.beforeOverloadAddWork()
	}
	// Acquire the Manager WaitGroup reservation behind Manager.mu/closing so
	// overload submission can never race WaitGroup.Wait during Manager.Close.
	if !s.m.tryAddWork() {
		releaseWork()
		return
	}
	if workDone == nil {
		workDone, _ = trackConnectionWork(s.c)
	}
	exec := s.overloadExecutor()
	item, status := exec.SubmitWithResult(overloadItem{msg: msg, workDone: workDone, queued: queueCharge{size: retainedSize(msg)}})
	switch status {
	case executor.Admitted:
		return
	case executor.Closed:
		releaseWork()
		s.m.wg.Done()
	case executor.Full:
		s.observeExecutorFull(item.rejection, exec)
		releaseWork()
		s.m.wg.Done()
		s.m.logFailure(s, msg, "", slog.LevelWarn, "peer: overload error writer saturated; dropping overload response", ErrQueueFull)
	}
}

func (s *session) runOverloadRejection(item overloadItem) {
	if s.c == nil || s.c.Closed() || s.isRetired() || s.closing.Load() {
		return
	}
	select {
	case <-s.closed:
		return
	default:
	}
	s.rejectOverloadedRequest(item.msg)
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

func (s *session) rejectOverloadedRequest(m *diam.Message) {
	// RFC 6733 §7.1.3: DIAMETER_TOO_BUSY (3004) MUST only be used when a
	// specific server was requested (top-level Destination-Host present);
	// otherwise return DIAMETER_UNABLE_TO_COMPLY (5012, RFC 6733 §7.1.5).
	code := uint32(diam.UnableToComply)
	protocolError := false
	if findTopLevelAVP(m, avp.DestinationHost) != nil {
		code = diam.TooBusy
		protocolError = true
	}
	// RFC 6733 §6.2, Verified Erratum 4887. Include both local origin AVPs.
	answer, err := s.requestErrorAnswer(m, code, nil, protocolError)
	if err != nil {
		s.m.logFailure(s, m, "", slog.LevelWarn, "peer: overloaded request error answer failed", err)
		return
	}
	writeCloseGuard := deferWriteClose(s.c)
	defer writeCloseGuard.Release()
	if _, err := answer.WriteTo(s.c); err != nil {
		s.m.logFailure(s, m, "", slog.LevelDebug, "peer: overloaded request error answer write failed", err)
	}
}

func (s *session) requestErrorAnswer(m *diam.Message, code uint32, failed []*diam.AVP, protocolError bool) (*diam.Message, error) {
	cfg := s.m.baseSettings(s.c)
	answer, err := base.BuildErrorAnswer(m, cfg, code, failed, protocolError)
	if err != nil && !protocolError {
		// Custom application commands registered via HandleIdx may lack a
		// dictionary definition altogether. Only fall back when the command is
		// absent from the dictionary; never silently bypass validation for a
		// declared command whose answer grammar BuildErrorAnswer could not
		// satisfy (RFC 6733 §7.1.5).
		if _, findErr := m.DictionarySnapshot().FindCommand(m.Header.ApplicationID, m.Header.CommandCode); findErr != nil {
			answer = base.BuildMinimalPermanentErrorAnswer(m, cfg, code)
			if len(failed) != 0 {
				answer.AddAVP(diam.NewAVP(avp.FailedAVP, avp.Mbit, 0, &diam.GroupedAVP{AVP: failed}))
			}
			err = nil
		}
	}
	if err == nil {
		answer = base.FitErrorAnswer(s.c, answer)
	}
	return answer, err
}

// requestHandlerConn leaves serialization, streams, the physical write gate and
// the generation fence with the native connection. Close closes its session,
// sealing admission and waking slot waiters. Its lifetime is one session.
type requestHandlerConn struct {
	diam.Conn
	s *session
}

func (c *requestHandlerConn) Unwrap() diam.Conn { return c.Conn }

// Close seals the session, so a request waiting for a slot wakes without waiting
// for the reader that DispatchDone would join. A native Close on a retired
// generation leaves the renewed transport alone.
func (c *requestHandlerConn) Close() { c.s.close() }

func (c *requestHandlerConn) checkWrite(b []byte) error {
	if len(b) > 4 && b[4]&diam.RequestFlag != 0 {
		return fmt.Errorf("%w: request handlers must send requests through Manager.Send", ErrInvalidRequest)
	}
	if a, _ := c.s.binding(); !c.s.securityLive() || a != nil && !a.leaseLive() {
		return ErrLeaseExpired
	}
	return nil
}

func (c *requestHandlerConn) writeResult(n, length int, err error) (int, error) {
	if err == nil && n != length {
		err = io.ErrShortWrite
	}
	if err != nil && !errors.Is(err, diam.ErrConnectionRetired) && !errors.Is(err, net.ErrClosed) && !c.Closed() && !c.s.isRetired() && !isMessageLocalWriteError(err, c.Conn) {
		c.s.m.reportLocal(c.s, nil, "peer: write failed; closing connection", err)
		c.s.close()
	}
	return n, err
}

func (c *requestHandlerConn) Write(b []byte) (int, error) {
	if err := c.checkWrite(b); err != nil {
		return 0, err
	}
	writeCloseGuard := deferWriteClose(c.Conn)
	defer writeCloseGuard.Release()
	n, err := c.Conn.Write(b)
	return c.writeResult(n, len(b), err)
}

func (c *requestHandlerConn) WriteStream(b []byte, stream uint) (int, error) {
	if err := c.checkWrite(b); err != nil {
		return 0, err
	}
	writeCloseGuard := deferWriteClose(c.Conn)
	defer writeCloseGuard.Release()
	n, err := c.Conn.WriteStream(b, stream)
	return c.writeResult(n, len(b), err)
}

func (c *requestHandlerConn) WriteContext(ctx context.Context, b []byte) (int, error) {
	if err := c.checkWrite(b); err != nil {
		return 0, err
	}
	writeCloseGuard := deferWriteClose(c.Conn)
	defer writeCloseGuard.Release()
	n, err := c.Conn.WriteContext(ctx, b)
	return c.writeResult(n, len(b), err)
}

func (c *requestHandlerConn) WriteStreamContext(ctx context.Context, b []byte, stream uint) (int, error) {
	if err := c.checkWrite(b); err != nil {
		return 0, err
	}
	writeCloseGuard := deferWriteClose(c.Conn)
	defer writeCloseGuard.Release()
	n, err := c.Conn.WriteStreamContext(ctx, b, stream)
	return c.writeResult(n, len(b), err)
}
