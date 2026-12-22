package diam

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gomaja/go-diameter/diam/internal/resource"
	"github.com/gomaja/go-diameter/diam/internal/transport"
	"github.com/gomaja/go-sctp"
)

const defaultRetirementTimeout = time.Second

// byteCountWriter tracks bytes accepted by the underlying transport during one
// byte-stream write frame so failed writes report known progress accurately.
type byteCountWriter struct {
	w io.Writer
	n int
}

func (b *byteCountWriter) Write(p []byte) (int, error) {
	n, err := b.w.Write(p)
	b.n += n
	return n, err
}

// physicalConn owns transport operations across handler-visible generations.
// Its single reader retains TCP read-ahead during an opt-in CER renewal.
type physicalConn struct {
	connID                             uint64
	establishedAt, lastRead, lastWrite atomic.Int64

	admission          *admission
	kind               Transport
	pendingTLS         *tlsSetup
	pendingDTLS        *dtlsSetup
	security           atomic.Pointer[SecurityState]
	server             *Server
	rwc, original      net.Conn
	reader             *bufio.Reader
	sr                 *liveSwitchReader
	writeGate          writeGate
	writeFailed        atomic.Bool
	tlsRestart         atomic.Bool
	aborted            atomic.Bool
	mu                 sync.Mutex
	current, retired   *conn
	closed, draining   bool
	readGone           bool
	monitorOnce        sync.Once
	dtlsRestartOnce    sync.Once
	done, shutdownDone chan struct{}
	closeStarted       atomic.Bool
	closeDone          chan struct{}
	closeErr           error // published by closeDone
	shutdownOnce       sync.Once
	shutdownErr        error
}

func (srv *Server) handler() Handler {
	if srv.Handler != nil {
		return srv.Handler
	}
	return DefaultServeMux
}

func (srv *Server) retirementTimeout() time.Duration {
	if srv != nil && srv.runtime != nil {
		if limit := srv.runtime.timeouts.Retirement; limit > 0 && (srv.RetirementTimeout <= 0 || srv.RetirementTimeout > limit) {
			return limit
		}
	}
	if srv != nil && srv.RetirementTimeout > 0 {
		return srv.RetirementTimeout
	}
	return defaultRetirementTimeout
}

func (p *physicalConn) newGeneration(old *conn) *conn {
	c := &conn{
		owner:       p,
		server:      p.server,
		rwc:         p.rwc,
		generation:  1,
		idle:        make(chan struct{}, 1),
		done:        make(chan struct{}),
		drainCh:     make(chan struct{}),
		writeClosed: make(chan struct{}),
		localClosed: make(chan struct{}),
		initDone:    make(chan struct{}),
		clientGone:  p.readGone,
	}
	if old != nil {
		c.generation = old.generation + 1
		c.accepted = old.accepted
		if st := old.tlsState.Load(); st != nil {
			c.tlsState.Store(st)
		}
	}
	c.writer = &response{
		conn:             c,
		Signal:           transport.Signal(c.readDone),
		OrderedEOFSignal: transport.OrderedEOFSignal(c.orderedEOF),
		LocalCloseSignal: transport.LocalCloseSignal(c.localClosedCh),
		WorkTracker:      transport.WorkTracker(c.trackAsyncWork),
		DispatchLimits:   transport.DispatchLimits(c.dispatchLimits),
		WriteCloseDefer:  transport.NewWriteCloseDefer(c.enterDeferWriteClose, c.exitDeferWriteClose),
		Aborter:          transport.Aborter(c.abort),
	}
	if !isMessageTransport(p.rwc) {
		if p.reader == nil {
			p.sr = &c.sr
			p.sr.r = p.rwc
			p.sr.accepted = &c.accepted
			p.reader = bufio.NewReader(p.sr)
		}
		c.writeCounter = byteCountWriter{w: p.rwc}
		c.buf = bufio.NewReadWriter(p.reader, bufio.NewWriter(&c.writeCounter))
	}
	if n, _ := p.server.handlerLimits(); n > 0 {
		c.sem = make(chan struct{}, n)
		c.drainSem = make(chan struct{}, n)
		c.ctrlSem = make(chan struct{}, max(n, controlWorkerMin))
		c.admSem = make(chan struct{}, max(n, controlWorkerMin))
	} else if n < 0 {
		c.drainSem = make(chan struct{}, shutdownWorkerLimit)
	}
	return c
}

func (c *conn) fenceWrites() {
	c.writeFenced.Store(true)
	c.writeCloseOnce.Do(func() {
		close(c.writeClosed)
		if c.writer != nil {
			if p := c.writer.requests.Load(); p != nil {
				p.releaseBudgets()
			}
		}
	})
}

func (c *conn) markLocalClosed() {
	c.localCloseOnce.Do(func() { close(c.localClosed) })
}

func (c *conn) finishInit(ok bool) {
	c.initOnce.Do(func() {
		if ok {
			c.initOK.Store(true)
		}
		close(c.initDone)
	})
}

func (p *physicalConn) close() error {
	return p.closePhysical(context.Background(), true)
}

func (c *conn) enterDeferWriteClose() {
	p := c.owner
	p.mu.Lock()
	c.deferWriteClose++
	p.mu.Unlock()
}

func (c *conn) exitDeferWriteClose() {
	p := c.owner
	p.mu.Lock()
	c.deferWriteClose--
	closeNow := c.deferWriteClose == 0 && c.writeClosePending
	abortNow := closeNow && c.writeAbortPending
	if closeNow {
		c.writeClosePending = false
		c.writeAbortPending = false
	}
	if !closeNow || p.current != c || c.retirement.Load() != 0 {
		p.mu.Unlock()
		return
	}
	// Claim the terminal physical close decision atomically under p.mu so a
	// concurrent Close() cannot slip in and start graceful SCTP shutdown
	// before the deferred abort executes.
	c.closed.Store(true)
	c.fenceWrites()
	c.markLocalClosed()
	alreadyClosed := p.closed
	p.closed = true
	p.mu.Unlock()
	c.notifyClientGone()
	if abortNow {
		if !p.aborted.CompareAndSwap(false, true) {
			return
		}
		if err := p.abortTransport(); err != nil && !errors.Is(err, net.ErrClosed) {
			c.log(slog.LevelDebug, "diam: abort connection", slog.Any(logKeyError, err))
		}
		return
	}
	if alreadyClosed {
		return
	}
	if err := p.closeTransport(context.Background()); err != nil && !errors.Is(err, net.ErrClosed) {
		c.log(slog.LevelDebug, "diam: close connection", slog.Any(logKeyError, err))
	}
}

// recordTerminalWriteFailure fences subsequent writers on this generation
// immediately (while the caller still holds writeGate) and reports whether the
// transport should be closed now or deferred until active write-close scopes end.
func (c *conn) recordTerminalWriteFailure(byteStream bool) (closeNow bool) {
	p := c.owner
	if byteStream {
		p.writeFailed.Store(true)
	}
	c.fenceWrites()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.current != c || c.retirement.Load() != 0 || p.closed {
		return false
	}
	if c.deferWriteClose > 0 {
		c.writeClosePending = true
		if !byteStream {
			c.writeAbortPending = true
		}
		return false
	}
	return true
}

// Transport loss does not publish Closed before callbacks for
// already decoded messages finish. Their reader publishes it on exit.
func (p *physicalConn) closeAfterReadError() error {
	return p.closePhysical(context.Background(), false)
}

func (p *physicalConn) closePhysical(ctx context.Context, closeGeneration bool) error {
	p.mu.Lock()
	c := p.current
	if closeGeneration {
		c.closed.Store(true)
		c.markLocalClosed()
	}
	c.fenceWrites()
	abort := c.writeAbortPending
	c.writeClosePending = false
	c.writeAbortPending = false
	if p.closed {
		p.mu.Unlock()
		return net.ErrClosed
	}
	p.closed = true
	p.mu.Unlock()
	c.notifyClientGone()
	if abort {
		if !p.aborted.CompareAndSwap(false, true) {
			return net.ErrClosed
		}
		return p.abortTransport()
	}
	return p.closeTransport(ctx)
}

// abort tears down the physical transport only while c is still the active
// unretired generation, preventing an old generation from aborting a renewed
// replacement.
func (c *conn) abort() error {
	p := c.owner
	p.mu.Lock()
	if p.current != c || c.retirement.Load() != 0 {
		p.mu.Unlock()
		return nil
	}
	c.closed.Store(true)
	c.fenceWrites()
	c.markLocalClosed()
	p.closed = true
	p.mu.Unlock()
	c.notifyClientGone()
	if !c.serving.Load() {
		c.dispatchOrder.markReadEnded()
	}
	if !p.aborted.CompareAndSwap(false, true) {
		return net.ErrClosed
	}
	return p.abortTransport()
}

// abort immediately tears down the transport, overtaking any graceful SCTP
// shutdown wait or blocking TLS close_notify write when Shutdown expires.
func (p *physicalConn) abort() error {
	p.mu.Lock()
	c := p.current
	c.closed.Store(true)
	c.fenceWrites()
	c.markLocalClosed()
	p.closed = true
	p.mu.Unlock()
	c.notifyClientGone()
	if !c.serving.Load() {
		c.dispatchOrder.markReadEnded()
	}
	if !p.aborted.CompareAndSwap(false, true) {
		return net.ErrClosed
	}
	return p.abortTransport()
}

func (p *physicalConn) closeTransport(ctx context.Context) error {
	return p.finishTransport(ctx, false)
}

func (p *physicalConn) abortTransport() error {
	return p.finishTransport(context.Background(), true)
}

// An abort must be able to overtake a blocked graceful close. Only the first
// transport operation publishes its outcome, regardless of which finishes first.
func (p *physicalConn) finishTransport(ctx context.Context, abort bool) (err error) {
	if p.closeStarted.CompareAndSwap(false, true) {
		defer func() {
			p.closeErr = err
			close(p.closeDone)
		}()
	}
	defer p.releaseAdmission()
	if abort {
		if secure, ok := p.rwc.(*tls.Conn); ok {
			return abortUnderlying(secure.NetConn())
		}
		return abortUnderlying(p.rwc)
	}
	if d, ok := p.rwc.(*dtlsSCTPConn); ok {
		return d.CloseContext(ctx)
	}
	if secure, ok := p.rwc.(*tls.Conn); ok && p.tlsRestart.Load() {
		// Abort the failed TLS session (RFC 9846 §6.2); the restarted
		// peer cannot consume its old close_notify record.
		return abortUnderlying(secure.NetConn())
	}
	return p.rwc.Close()
}

func abortUnderlying(c net.Conn) error {
	if c == nil {
		return nil
	}
	if aborter, ok := c.(interface{ Abort() error }); ok {
		return aborter.Abort()
	}
	_ = c.SetDeadline(time.Now())
	return c.Close()
}

func (c *conn) accept() {
	if c.accepted {
		if h, ok := HandlerAs[AcceptHandler](c.server.handler()); ok {
			c.onClose = h.HandleAccept(c.writer)
		}
	}
}

func (c *conn) cleanup() error {
	c.cleanupOnce.Do(func() {
		defer func() {
			if v := recover(); v != nil {
				c.logPanic(v)
				c.cleanupErr = fmt.Errorf("accept cleanup panicked: %v", v)
			}
		}()
		if c.onClose != nil {
			c.onClose()
		}
	})
	return c.cleanupErr
}
func (c *conn) finishGeneration() {
	c.doneOnce.Do(func() {
		if c.retirement.Load() != 0 {
			c.emit(Event{Kind: EventGenerationRetired, Layer: LayerLifecycle})
		}
		close(c.done)
	})
}

func (w *response) Generation() uint64 { return w.conn.generation }
func (w *response) RetirementReason() RetirementReason {
	return RetirementReason(w.conn.retirement.Load())
}

// fenceError performs a lock-free check used inside writeGate to avoid any
// lock-order coupling between writeGate.mu and physicalConn.mu.
func (w *response) fenceError() error {
	c := w.conn
	if c.retirement.Load() != 0 {
		return errors.Join(net.ErrClosed, ErrConnectionRetired)
	}
	if c.closed.Load() || c.writeFenced.Load() {
		return net.ErrClosed
	}
	return nil
}

func (w *response) writeError() error {
	c, p := w.conn, w.conn.owner
	p.mu.Lock()
	defer p.mu.Unlock()
	if c.retirement.Load() != 0 || p.current != c {
		return errors.Join(net.ErrClosed, ErrConnectionRetired)
	}
	if p.closed || c.closed.Load() || c.writeFenced.Load() {
		return net.ErrClosed
	}
	return nil
}

func (w *response) lockWrite() error {
	_, err := w.lockWriteRequestContext(context.Background(), time.Time{}, false, nil)
	return err
}

func (w *response) lockWriteRequestContext(ctx context.Context, deadline time.Time, fromTimeout bool, b []byte) (*pendingTicket, error) {
	// Check ownership before acquiring the common gate.
	if err := w.writeError(); err != nil {
		return nil, err
	}
	var req *RequestWrite
	if len(b) > 0 {
		req = w.requestPublication(b)
	}
	ticket, err := w.conn.owner.writeGate.lockContext(ctx, deadline, fromTimeout, w.conn.writeClosed, req, w.fenceError)
	if err != nil {
		return nil, err
	}
	// Check ownership again after acquiring the gate: a writer queued before
	// retirement cannot publish into a new generation.
	if err := w.writeError(); err != nil {
		if ticket != nil {
			ticket.finish(NotSent)
		}
		w.unlockWrite()
		return nil, err
	}
	return ticket, nil
}

func (w *response) unlockWrite() { w.conn.owner.writeGate.unlock() }

func (c *conn) waitAdmission(until time.Time) bool {
	for {
		c.dispatchOrder.mu.Lock()
		head := c.dispatchOrder.head
		if head == nil {
			c.dispatchOrder.mu.Unlock()
			return true
		}
		done := head.done
		c.dispatchOrder.mu.Unlock()
		wait := time.Until(until)
		if wait <= 0 {
			return false
		}
		timer := time.NewTimer(wait)
		select {
		case <-done:
			timer.Stop()
		case <-timer.C:
			return false
		}
	}
}

// RFC 6733 §3: receivers ignore reserved command-flag bits.
func isAcceptedCER(m *Message) bool {
	return m != nil && m.Header != nil && m.DecodeErr == nil && m.Header.ApplicationID == 0 &&
		m.Header.CommandCode == CapabilitiesExchange && m.Header.CommandFlags&RequestFlag != 0 &&
		m.Header.CommandFlags&(ProxiableFlag|ErrorFlag) == 0
}

func (c *conn) renew(reason RetirementReason, restart *TransportRestartError) *conn {
	p := c.owner
	if reason == SCTPAssociationRestart && c.tlsState.Load() != nil {
		// Record this before fallback paths: the old TLS session cannot
		// send close_notify even when the handler cannot retire.
		p.tlsRestart.Store(true)
	}
	root := c.server.handler()
	retireCtxHandler, hasCtxRetire := HandlerAs[RetireContextHandler](root)
	retireHandler, hasRetire := HandlerAs[RetireHandler](root)
	if !hasCtxRetire && !hasRetire {
		c.log(slog.LevelWarn, "diam: transport restart without retirement handler; closing connection", slog.Any("reason", reason), slog.Any("restart", restart))
		_ = p.close()
		return nil
	}
	until := time.Now().Add(c.server.retirementTimeout())
	p.mu.Lock()
	if p.closed || p.draining || c.closed.Load() || p.current != c {
		p.mu.Unlock()
		_ = p.close()
		return nil
	}
	if p.retired != nil {
		select {
		case <-p.retired.done:
			p.retired = nil
		default:
			p.mu.Unlock()
			c.log(slog.LevelWarn, "diam: previous generation still dispatching; closing connection")
			_ = p.close()
			return nil
		}
	}
	// RFC 9260 §5.2.4 restarts the association. Map it to transport loss of
	// this Diameter generation and fresh admission (RFC 6733 §§5.6–5.6.1).
	c.retirement.Store(uint32(reason))
	c.closed.Store(true)
	c.fenceWrites()
	c.markLocalClosed()
	p.mu.Unlock()
	c.emit(Event{Kind: EventGenerationRetiring, Layer: LayerLifecycle})
	c.notifyClientGone()
	fail := func(err error) *conn {
		c.log(slog.LevelWarn, "diam: connection retirement failed; closing connection", slog.Any("reason", reason), slog.Any("error", err))
		_ = p.close()
		return nil
	}
	// Quiesce previously started writes. Deadlines are internal transport
	// operations; no optional ConnWriteDeadline API is needed by this owner.
	if acquired, _, _ := p.writeGate.tryAcquire(nil, nil); !acquired {
		if err := p.rwc.SetWriteDeadline(time.Now()); err != nil {
			return fail(err)
		}
		if !p.writeGate.lockUntil(until) {
			return fail(fmt.Errorf("write quiescence timeout"))
		}
	}
	locked := true
	defer func() {
		if locked {
			p.writeGate.unlock()
		}
	}()
	if !isMessageTransport(p.rwc) && p.writeFailed.Load() {
		return fail(fmt.Errorf("interrupted write may contain a partial frame"))
	}
	if err := p.rwc.SetWriteDeadline(time.Time{}); err != nil {
		return fail(err)
	}
	if !c.waitAdmission(until) {
		return fail(fmt.Errorf("protocol admission timeout"))
	}
	c.dispatchOrder.markReadEnded()
	retireCtx, cancelRetire := context.WithDeadline(context.Background(), until)
	defer cancelRetire()
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	if c.server != nil {
		serverStop := c.server.stopSignal()
		go func() {
			select {
			case <-serverStop:
				cancelRetire()
			case <-stopWatch:
			}
		}()
	}
	retired := make(chan error, 1)
	go func() {
		defer func() {
			if v := recover(); v != nil {
				c.logPanic(v)
				retired <- fmt.Errorf("retirement handler panicked: %v", v)
			}
		}()
		var err error
		if hasCtxRetire {
			err = retireCtxHandler.HandleRetireContext(retireCtx, c.writer, reason)
		} else {
			err = retireHandler.HandleRetire(c.writer, reason)
		}
		if err == nil {
			err = c.cleanup()
		}
		retired <- err
	}()
	select {
	case err := <-retired:
		if err != nil {
			return fail(err)
		}
	case <-retireCtx.Done():
		return fail(fmt.Errorf("protocol retirement timeout"))
	}
	if reason == SCTPAssociationRestart && c.tlsState.Load() != nil {
		// Go 1.27.4 crypto/tls/conn.go, readRecordOrCCS, latches a
		// non-temporary transport error. This TLS reader cannot resume.
		return fail(fmt.Errorf("TLS reader cannot resume after SCTP restart"))
	}
	if reason == SCTPAssociationRestart {
		if reset, ok := p.rwc.(interface{ ResetForRestart() }); ok {
			reset.ResetForRestart()
		}
		if p.reader != nil {
			p.reader.Reset(p.sr)
		}
	}
	p.mu.Lock()
	if p.closed || p.draining {
		p.mu.Unlock()
		_ = p.close()
		return nil
	}
	next := p.newGeneration(c)
	if c.serving.Load() {
		next.serving.Store(true)
	}
	if a := p.admission; a != nil {
		a.mu.Lock()
		// A pending generation can transfer its permit. Any completed
		// decision has returned it and requires a fresh reservation.
		if a.phase != admissionPending {
			u, err := a.r.controller.Acquire(context.Background(), nil, resource.Unauthenticated, 1, resource.Reject)
			if err != nil {
				a.mu.Unlock()
				p.mu.Unlock()
				return fail(err)
			}
			a.unauth = u
			a.phase = admissionPending
			a.stats.awaiting.Add(1)
		}
		if a.timer != nil {
			a.timer.Stop()
			a.timer = nil
		}
		a.current = next
		a.mu.Unlock()
	}
	p.current = next
	p.retired = c
	p.mu.Unlock()
	c.endDispatch()
	// Release the writer before hooks: HandleAccept/OnConnectionRestart may
	// perform immediate connection operations, including Close.
	p.writeGate.unlock()
	locked = false
	next.startCapabilities()
	next.accept()
	next.finishInit(true)
	if hook := c.server.OnConnectionRestart; hook != nil {
		hook(c.writer, next.writer, reason)
	}
	attrs := []slog.Attr{slog.Any("reason", reason), slog.String("physical_connection", fmt.Sprintf("%p", p)), slog.Uint64("old_generation", c.generation), slog.Uint64("new_generation", next.generation)}
	if restart != nil {
		attrs = append(attrs, slog.Uint64("association_id", uint64(restart.AssociationID)), slog.Uint64("inbound_streams", uint64(restart.InboundStreams)), slog.Uint64("outbound_streams", uint64(restart.OutboundStreams)))
	}
	next.log(slog.LevelInfo, "diam: accepted connection renewed", attrs...)
	return next
}

// Read loss ends supervision without completing callbacks for
// already decoded messages or publishing the generation's Closed state.
func (p *physicalConn) notifyReadGone() {
	p.notifyReadGoneOrdered(false)
}

func (p *physicalConn) notifyReadGoneOrdered(emptyPumpEOF bool) {
	p.mu.Lock()
	p.readGone = true
	current := p.current
	p.mu.Unlock()
	current.notifyClientGone()
	// When CloseNotify's read-ahead pump observes an empty terminal read, record
	// it on the dispatch queue so OrderedEOF can close immediately once a
	// sequential callback with no unread buffered bytes has passed BeginDispatch,
	// while still waiting for any message currently decoding or ahead of
	// BeginDispatch (such as a final DPA).
	if emptyPumpEOF && current.server.MaxConcurrentHandlers == 0 {
		current.dispatchOrder.markPumpEmptyEOF()
	}
}

// monitor is installed once per transport. The reader bridge forwards restart
// as an ordered event, since io.Pipe.CloseWithError cannot represent a renewal.
func (p *physicalConn) monitor(c *conn) {
	p.monitorOnce.Do(func() {
		if multi, ok := p.rwc.(MultistreamConn); ok {
			multi.SetErrorHandler(func(_ MultistreamConn, err error) {
				var restart *TransportRestartError
				if errors.As(err, &restart) {
					return
				}
				var closeErr error
				if errors.Is(err, sctp.ErrMessageInterrupted) {
					// RFC 6733 §2.1 / RFC 6458 §6.1.7: unrecoverable SCTP
					// partial-delivery abort terminates the association abortively.
					closeErr = p.abort()
				} else {
					closeErr = p.closeAfterReadError()
				}
				if closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
					p.mu.Lock()
					current := p.current
					p.mu.Unlock()
					current.log(slog.LevelDebug, "diam: close connection after read error", slog.Any(logKeyError, closeErr), slog.Any(logKeyReadError, err))
				}
			})
			return
		}
		if _, ok := p.rwc.(messageConn); ok {
			return
		}
		p.sr.Lock()
		source := p.sr.r
		bridge := &orderedReader{events: make(chan restartReadEvent), closed: p.done}
		p.sr.pr = bridge
		p.sr.pipeCopyF = func() {
			if c.handshakeDone != nil {
				select {
				case <-c.handshakeDone:
				case <-p.done:
					return
				}
			}
			bridge.copyOrdered(source, p.notifyReadGoneOrdered)
		}
		// Latch terminal read loss for both accepted and dialed byte streams
		// even if the read finishes before read-ahead starts.
		p.sr.onReadGone = p.notifyReadGone
		readGone := p.sr.readGone
		// Dialed byte streams start read-ahead when the direct reader is
		// available. Accepted byte streams switch on their next reader call.
		if !c.accepted {
			p.sr.switchPending.Store(true)
			if !p.sr.reading.Load() {
				p.sr.startPending()
			}
		}
		p.sr.Unlock()
		if readGone {
			p.notifyReadGone()
		}
	})
}

type restartReadEvent struct {
	data   []byte
	err    error
	buffer *[32 << 10]byte
}

var restartReadBuffers = sync.Pool{New: func() any { return new([32 << 10]byte) }}

func (r *orderedReader) releaseReadBuffer(buffer *[32 << 10]byte) {
	if r.testHookBufferReleased != nil {
		r.testHookBufferReleased(buffer)
	}
	restartReadBuffers.Put(buffer)
}

type orderedReader struct {
	events                 chan restartReadEvent
	closed                 <-chan struct{}
	pending                restartReadEvent
	terminalErr            error
	testHookBufferReleased func(*[32 << 10]byte)
}

func (r *orderedReader) Read(b []byte) (int, error) {
	if len(r.pending.data) == 0 && r.pending.err == nil {
		if r.terminalErr != nil {
			return 0, r.terminalErr
		}
		select {
		case r.pending = <-r.events:
			if r.pending.err != nil {
				var restart *TransportRestartError
				if !errors.As(r.pending.err, &restart) {
					r.terminalErr = r.pending.err
				}
			}
		case <-r.closed:
			return 0, net.ErrClosed
		}
	}
	n := copy(b, r.pending.data)
	r.pending.data = r.pending.data[n:]
	if len(r.pending.data) > 0 {
		return n, nil
	}
	err := r.pending.err
	// The consumer owns a handed-off buffer until all its bytes are consumed.
	if r.pending.buffer != nil {
		r.releaseReadBuffer(r.pending.buffer)
	}
	r.pending = restartReadEvent{}
	return n, err
}

func (r *orderedReader) copy(source io.Reader, gone func()) {
	r.copyOrdered(source, func(bool) { gone() })
}

func (r *orderedReader) copyOrdered(source io.Reader, gone func(empty bool)) {
	for {
		buffer := restartReadBuffers.Get().(*[32 << 10]byte)
		b := buffer[:]
		n, err := source.Read(b)
		terminal := false
		if err != nil {
			var restart *TransportRestartError
			terminal = !errors.As(err, &restart)
		}
		if terminal {
			gone(n == 0)
		}
		if n > 0 || err != nil {
			select {
			case r.events <- restartReadEvent{data: b[:n], err: err, buffer: buffer}:
			case <-r.closed:
				r.releaseReadBuffer(buffer)
				return
			}
		} else {
			r.releaseReadBuffer(buffer)
		}
		if terminal {
			return
		}
	}
}

// notifyDTLSRetirement runs after the synchronous abort. A stalled handler
// cannot keep the association alive or prevent the write fence taking effect.
func (c *conn) notifyDTLSRetirement() {
	root := c.server.handler()
	h, ok := HandlerAs[RetireContextHandler](root)
	legacy, hasLegacy := HandlerAs[RetireHandler](root)
	if !ok && !hasLegacy {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.server.retirementTimeout())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if v := recover(); v != nil {
				c.logPanic(v)
			}
		}()
		if ok {
			_ = h.HandleRetireContext(ctx, c.writer, DTLSAssociationRestart)
		} else {
			_ = legacy.HandleRetire(c.writer, DTLSAssociationRestart)
		}
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}
