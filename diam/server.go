// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Diameter server, based on net/http.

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

	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/internal/observe"
	"github.com/gomaja/go-diameter/diam/internal/resource"
	"github.com/gomaja/go-diameter/diam/internal/transport"
	"github.com/gomaja/go-sctp"
)

// The Handler interface allow arbitrary objects to be
// registered to serve particular messages like CER, DWR.
//
// Concurrent plain handlers are independent: returning releases their callback
// without waiting for older handlers. Protocol handlers may use BeginDispatch
// to order admission, and must release admission before waiting for later traffic.
// Wrappers around an ordered handler must forward ServeDIAM synchronously, before
// returning. A wrapper should expose Unwrap() Handler so HandlerAs can discover optional
// AcceptHandler, RetireHandler, AcceptedCERHandler, MessageErrorHandler and
// ProtocolErrorObserver methods. These calls bypass an Unwrap-only
// wrapper. A wrapper intercepting MessageErrorHandler must delegate synchronously
// or take responsibility itself; consuming a callback leaves no dispatch gap.
// Successive Unwrap calls must terminate.
type Handler interface {
	// ServeDIAM should write messages to the Conn and then return.
	// Returning signals that the request is finished.
	//
	// If Server.MaxConcurrentHandlers != 0, ServeDIAM may be invoked
	// concurrently on the same connection from multiple goroutines;
	// handlers that maintain per-connection state must synchronize
	// access themselves. By default (MaxConcurrentHandlers == 0) the
	// server dispatches messages on a connection sequentially.
	ServeDIAM(Conn, *Message)
}

// Conn interface is used by a handler to send diameter messages.
//
// A wrapper should expose Unwrap() Conn so ConnAs can discover optional
// interfaces such as ConnLifecycle, CloseNotifier and DispatchDone() <-chan struct{}.
// These calls bypass an Unwrap-only wrapper. A wrapper implementing an optional
// interface intercepts it and can delegate with ConnAs on its wrapped connection.
// A wrapper without Unwrap hides its wrapped connection's optional interfaces.
// Successive Unwrap calls must terminate.
type Conn interface {
	// Logger returns the owning Server or Client logger, with network,
	// local_addr and remote_addr attributes. A nil configured logger resolves
	// slog.Default on every call, including after a later slog.SetDefault.
	Logger() *slog.Logger
	Write(b []byte) (int, error)                                                // Writes a msg to the connection
	WriteStream(b []byte, stream uint) (int, error)                             // Writes a msg to the connection's stream
	WriteContext(ctx context.Context, b []byte) (int, error)                    // Writes a msg honoring ctx across gate and transport
	WriteStreamContext(ctx context.Context, b []byte, stream uint) (int, error) // Writes a msg to stream honoring ctx across gate and transport
	Close()                                                                     // Close the connection
	// Closed reports whether Close has been called, or the server has finished
	// with the connection. It is safe to call concurrently and requires no read.
	// On read-loop exit the server waits for pending handlers before setting it.
	// Close publishes it before closing the transport, without waiting for handlers;
	// use DispatchDone to wait for them. Retirement publishes Closed immediately
	// while old callbacks finish. Closing Connection() directly bypasses it.
	Closed() bool
	LocalAddr() net.Addr            // Returns the local IP
	RemoteAddr() net.Addr           // Returns the remote IP
	TLS() *tls.ConnectionState      // TLS or nil when not using TLS
	Dictionary() *dict.Parser       // Dictionary parser of the connection
	Context() context.Context       // Returns the internal context
	SetContext(ctx context.Context) // Stores a new context
	// Connection returns the originally supplied transport. Renewal users must
	// use Conn for writes/Close and keep one Server reader: raw operations can
	// bypass generation fences and affect a replacement.
	Connection() net.Conn
}

// The CloseNotifier interface is implemented by Conns which
// allow detecting when the underlying connection has gone away.
//
// This mechanism can be used to detect if a peer has disconnected.
type CloseNotifier interface {
	// CloseNotify returns a channel that is closed
	// when the client connection has gone away.
	//
	// On TCP and TLS, the first call makes the connection read the socket
	// one chunk ahead of message dispatch, so that peer loss is seen while a
	// callback runs unless data received before it still awaits dispatch;
	// this adds a goroutine handoff to every socket read. A dialed connection
	// starts reading ahead once any socket read in progress returns, also
	// when the call comes from a callback; TLS waits for the handshake to
	// finish. An accepted connection starts at its next read. A
	// MultistreamConn reports loss through its transport instead.
	CloseNotify() <-chan struct{}
}

// AcceptHandler observes connections accepted by Server.Serve before any
// Diameter message is read (RFC 6733 §5.6.1). HandleAccept runs after the
// transport handshake, once per accepted generation on its reader goroutine, and must
// not block. Its returned function runs once on closure or retirement.
// The hook runs after TLS because Server.TLSHandshakeTimeout separately bounds
// the TLS handshake. Server uses HandlerAs on Server.Handler, so Unwrap wrappers need not forward
// this method. An intercepting wrapper must delegate to retain inner admission.
type AcceptHandler interface {
	HandleAccept(c Conn) (onClose func())
}

// A liveSwitchReader is a switchReader that's safe for concurrent
// reads and switches, if its mutex is held.
type liveSwitchReader struct {
	sync.Mutex
	r             io.Reader
	accepted      *bool // The initial generation's role is fixed before serving.
	pr            io.Reader
	pipeCopyF     func()
	onReadGone    func()
	readGone      bool
	reading       atomic.Bool
	switchPending atomic.Bool
}

func (sr *liveSwitchReader) Read(p []byte) (n int, err error) {
	sr.Lock()
	sr.startPending()
	accepted := sr.accepted != nil && *sr.accepted
	if !accepted {
		sr.reading.Store(true)
	}
	r := sr.r
	sr.Unlock()
	n, err = r.Read(p)
	if !accepted {
		sr.reading.Store(false)
		if sr.switchPending.Load() {
			sr.Lock()
			sr.startPending()
			sr.Unlock()
		}
	}
	if err != nil {
		var restart *TransportRestartError
		if !errors.As(err, &restart) {
			// Registration can occur while the socket read is in progress for
			// both accepted and dialed byte streams. Latch terminal read loss
			// so CloseNotify fires before handler drainage even if no subsequent
			// Read will ever occur.
			sr.Lock()
			sr.readGone = true
			gone := sr.onReadGone
			sr.Unlock()
			if gone != nil {
				gone()
			}
		}
	}
	return n, err
}

// startPending transfers reader ownership only after the direct read returns.
// The caller holds the mutex and no socket read is in progress.
func (sr *liveSwitchReader) startPending() {
	if sr.pr != nil && sr.pipeCopyF != nil {
		go sr.pipeCopyF()
		sr.r = sr.pr
		sr.pr = nil
		sr.pipeCopyF = nil
		sr.switchPending.Store(false)
	}
}

// conn represents the server side of a diameter connection.
type conn struct {
	running, queued, buffered atomic.Int64
	capabilitiesStart         atomic.Pointer[time.Time]

	owner        *physicalConn
	generation   uint64
	retirement   atomic.Uint32
	onClose      func()
	cleanupOnce  sync.Once
	cleanupErr   error
	doneOnce     sync.Once
	server       *Server                             // the Server on which the connection arrived
	rwc          net.Conn                            // i/o connection
	sr           liveSwitchReader                    // reads from rwc
	writeCounter byteCountWriter                     // counts raw bytes accepted on byte streams
	buf          *bufio.ReadWriter                   // buffered(sr, writeCounter)
	tlsState     atomic.Pointer[tls.ConnectionState] // published before handshakeDone closes
	writer       *response                           // the diam.Conn exposed to handlers

	// handshakeDone tracks secure transport establishment during shutdown.
	// It is set before trackConn and nil for plaintext connections.
	handshakeDone chan struct{}
	// initDone closes once connection initialization (TLS handshake,
	// HandleAccept, OnNewConnection) completes or fails, preventing
	// OnShutdownConnection from overlapping setup.
	initDone chan struct{}
	initOnce sync.Once
	initOK   atomic.Bool
	// writeClosed is an internal side-effect-free signal closed when this
	// generation is retired, closed, or fenced after a terminal write error.
	writeClosed    chan struct{}
	writeCloseOnce sync.Once
	localClosed    chan struct{}
	localCloseOnce sync.Once
	writeFenced    atomic.Bool
	// accepted marks a connection taken from a listener by Serve. Dialed
	// connections share serve but run the client side of the handshake.
	accepted bool
	serving  atomic.Bool
	closed   atomic.Bool

	hwg           sync.WaitGroup // tracks in-flight handler goroutines
	sem           chan struct{}  // bounds concurrent handlers; nil = unbounded/sequential
	ctrlSem       chan struct{}  // bounds concurrent base protocol controls (CER/CEA/DWR/DWA/DPR/DPA)
	admSem        chan struct{}  // bounds concurrent protocol admission for non-control messages
	drainSem      chan struct{}  // bounds concurrent drain answers/controls; nil = unbounded/sequential
	dispatchOrder dispatchQueue  // pending reader callbacks

	drainMu       sync.Mutex
	draining      bool
	drainCh       chan struct{}
	drainOnce     sync.Once
	active        int
	dispatchEnded bool
	idle          chan struct{}
	done          chan struct{}

	mu           sync.Mutex // guards the following
	closeNotifyc chan struct{}
	clientGone   bool

	// Guarded by owner.mu; scoped to this generation so a retired scope
	// cannot defer or swallow write-failure closure on a renewed generation.
	deferWriteClose   int
	writeClosePending bool
	writeAbortPending bool

	// Single-goroutine reader cache for handler-pinned immutable dictionary snapshots.
	pinnedSnapshotChecked bool
	pinnedSnapshot        *dict.Snapshot
}

func (c *conn) closeNotify() <-chan struct{} {
	return c.closeSignal(true)
}

// readDone observes terminal transport reads without reading ahead of dispatch.
// MultistreamConn retains its transport-owned asynchronous error observer.
func (c *conn) readDone() <-chan struct{} {
	return c.closeSignal(false)
}

// orderedEOF closes once the read loop exits AND every message decoded before
// EOF has released its BeginDispatch admission barrier.
func (c *conn) orderedEOF() <-chan struct{} {
	return c.dispatchOrder.orderedEOF()
}

func (c *conn) localClosedCh() <-chan struct{} {
	return c.localClosed
}

// trackAsyncWork registers an asynchronously queued application callback on
// this generation's WaitGroup and active handler counter so DispatchDone,
// Shutdown, and Closed wait for it to finish.
func (c *conn) trackAsyncWork() (func(), bool) {
	c.drainMu.Lock()
	if c.dispatchEnded {
		c.drainMu.Unlock()
		return nil, false
	}
	c.active++
	c.hwg.Add(1)
	c.drainMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			c.finishDispatch()
			c.hwg.Done()
		})
	}, true
}

func (c *conn) dispatchLimits() (int, int) {
	if c.server == nil {
		return 0, 0
	}
	return c.server.handlerLimits()
}

func (c *conn) closeSignal(monitor bool) <-chan struct{} {
	c.mu.Lock()
	if c.closeNotifyc == nil {
		c.closeNotifyc = make(chan struct{})
		if c.clientGone {
			close(c.closeNotifyc)
		}
	}
	result := c.closeNotifyc
	gone := c.clientGone
	c.mu.Unlock()
	if !gone {
		multi := isMessageTransport(c.rwc)
		if monitor || multi {
			c.owner.monitor(c)
		} else {
			c.owner.sr.Lock()
			c.owner.sr.onReadGone = c.owner.notifyReadGone
			readGone := c.owner.sr.readGone
			c.owner.sr.Unlock()
			if readGone {
				c.owner.notifyReadGone()
			}
		}
	}
	return result
}

func (c *conn) notifyClientGone() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closeNotifyc != nil && !c.clientGone {
		close(c.closeNotifyc) // unblock readers
	}
	// Latch the gone state even when nothing has registered yet, so a
	// CloseNotify call that races the read loop's exit still observes it.
	c.clientGone = true
}

// newConn wraps rwc in a connection served by srv.
func (srv *Server) newConn(rwc net.Conn) *conn {
	_ = srv.initRuntime()
	p := &physicalConn{connID: nextConnectionID.Add(1), server: srv, rwc: rwc, original: rwc, done: make(chan struct{}), closeDone: make(chan struct{}), shutdownDone: make(chan struct{})}
	p.writeGate.stats = &srv.counters
	p.kind = kindOf(rwc)
	c := p.newGeneration(nil)
	p.current = c
	if d, ok := rwc.(*dtlsSCTPConn); ok {
		d.owner = p
	}
	if tlsConn, ok := rwc.(*tls.Conn); ok {
		c.handshakeDone = make(chan struct{})
		if st := tlsConn.ConnectionState(); st.HandshakeComplete {
			c.tlsState.Store(&st)
			close(c.handshakeDone)
		}
	}
	return c
}

// Read next message from connection.
func (c *conn) readMessage() (m *Message, err error) {
	rt := c.server.ReadTimeout
	if r := c.server.runtime; r != nil && (rt <= 0 || rt > r.timeouts.Read) {
		rt = r.timeouts.Read
	}
	var deadline time.Time
	if rt > 0 {
		deadline = time.Now().Add(rt)
		if err := c.rwc.SetReadDeadline(deadline); err != nil {
			return nil, err
		}
	}
	snap := c.decodeSnapshot()
	if isMessageTransport(c.rwc) {
		m, err = readFrame(c.rwc, c.dictionary(), snap, c.server.DecodeLimits, c, deadline)
	} else {
		m, err = readFrame(c.buf.Reader, c.dictionary(), snap, c.server.DecodeLimits, c, deadline)
	}
	if err == nil {
		c.owner.lastRead.Store(time.Now().UnixNano())
	} else {
		var info MessageInfo
		var size int
		if m != nil {
			info = m.transport
			if m.Header != nil {
				size = int(m.Header.MessageLength)
			}
		}
		c.frameFailure(err, DirectionInbound, info, size)
	}
	return m, err
}

func (c *conn) decodeSnapshot() *dict.Snapshot {
	if !c.pinnedSnapshotChecked {
		c.pinnedSnapshotChecked = true
		if c.server != nil {
			if c.server.pinnedDictSnapshot != nil {
				c.pinnedSnapshot = c.server.pinnedDictSnapshot
			} else if c.server.Handler != nil {
				c.pinnedSnapshot = transport.PinnedDictionarySnapshot(c.server.Handler)
			}
		}
	}
	return c.pinnedSnapshot
}

// Serve a new connection.
func (c *conn) serve() { c.serveContext(context.Background()) }

func (c *conn) serveContext(ctx context.Context) {
	c.serving.Store(true)
	p := c.owner
	defer func() {
		c.finishInit(false)
		if v := recover(); v != nil {
			c.logPanic(v)
			_ = p.close()
			p.mu.Lock()
			c = p.current
			p.mu.Unlock()
		}
		// Mark read-loop end before waiting on concurrent handlers so waiting
		// protocol consumers (e.g. Disconnect) see EOF right after all pre-EOF
		// BeginDispatch barriers commit, without waiting on unrelated callbacks.
		c.dispatchOrder.markReadEnded()
		if c.writer.RetirementReason() == DTLSAssociationRestart {
			c.notifyDTLSRetirement()
		}
		// Finish already received messages before normal EOF closure.
		c.hwg.Wait()
		if err := p.close(); err != nil && !errors.Is(err, net.ErrClosed) {
			c.log(slog.LevelDebug, "diam: close connection", slog.Any(logKeyError, err))
		}
		if err := c.cleanup(); err != nil {
			_ = p.close()
		}
		c.notifyClientGone()
		c.finishGeneration()
		p.mu.Lock()
		retired := p.retired
		p.mu.Unlock()
		if retired != nil {
			<-retired.done
		}
		if p.aborted.Load() && c.Transport().IsSCTP() {
			c.emit(Event{Kind: EventAssociationAborted, Layer: LayerSCTP, Outcome: OutcomeFailure})
		}
		c.emit(Event{Kind: EventClosed, Layer: LayerTransport})
		c.server.untrackConn(c)
		close(p.done)
	}()
	if stage, err := c.establish(ctx); err != nil {
		c.server.limit(err)
		message := "diam: TLS handshake failed; closing connection"
		if p.kind == DTLSOverSCTP {
			message = "diam: DTLS handshake failed; closing connection"
			_ = p.abort()
		}
		c.log(slog.LevelDebug, message, slog.String("stage", stage), slog.Any(logKeyError, err))
		return
	}
	c.owner.establishedAt.CompareAndSwap(0, time.Now().UnixNano())
	c.startCapabilities()
	c.accept()
	if cb := c.server.OnNewConnection; cb != nil {
		cb(c.writer)
	}
	c.finishInit(true)
	var streams StreamInfo
	if c.Transport().IsSCTP() && c.server.observing() {
		streams = c.Streams()
	}
	for {
		m, err := c.readMessage()
		if p.kind == DTLSOverSCTP && isDTLSRestart(err) {
			p.restartDTLS()
			return
		}
		if p.kind == DTLSOverSCTP && c.writer.RetirementReason() == DTLSAssociationRestart {
			return
		}
		if err != nil {
			var restart *TransportRestartError
			if errors.As(err, &restart) {
				if p.kind == DTLSOverSCTP {
					p.restartDTLS()
					return
				}
				c.server.counters.restarts.Add(1)
				c.emit(Event{Kind: EventAssociationRestarted, Layer: LayerSCTP, Reason: ReasonAssociationRestart})
				if next := (StreamInfo{Inbound: restart.InboundStreams, Outbound: restart.OutboundStreams}); next != streams && next != (StreamInfo{}) {
					c.emit(Event{Kind: EventStreamCountChanged, Layer: LayerSCTP, Reason: ReasonAssociationRestart, Streams: next})
					streams = next
				}
				if c.accepted {
					next := c.renew(SCTPAssociationRestart, restart)
					if next == nil {
						break
					}
					c = next
					continue
				}
				// RFC 9260 §5.2.4 / RFC 6458 §6.1.1: invalidate the stale
				// dialed Diameter generation immediately so no stale writes
				// leak onto the restarted association without fresh CER/CEA.
				// Do not set c.retirement (which identifies accepted renewal)
				// so dialed connection owners run normal transport-loss failover
				// and reconnection.
				if c.tlsState.Load() != nil {
					p.tlsRestart.Store(true)
				}
				c.fenceWrites()
				c.closed.Store(true)
				if reset, ok := p.rwc.(interface{ ResetForRestart() }); ok {
					reset.ResetForRestart()
				}
				c.log(slog.LevelWarn, "diam: dialed SCTP association restarted; closing connection",
					slog.Uint64("association_id", uint64(restart.AssociationID)),
					slog.Uint64("inbound_streams", uint64(restart.InboundStreams)),
					slog.Uint64("outbound_streams", uint64(restart.OutboundStreams)))
				c.notifyClientGone()
				_ = p.abort()
				break
			}
			if errors.Is(err, sctp.ErrMessageInterrupted) {
				// RFC 6733 §2.1 / RFC 6458 §6.1.7: partial-delivery abort
				// leaves framing unrecoverable; abort the association immediately.
				c.log(slog.LevelWarn, "diam: SCTP partial delivery aborted; aborting connection", slog.Any(logKeyError, err))
				_ = p.abort()
				break
			}
			if c.handleReadError(m, err) {
				continue
			}
			break
		}
		if c.accepted && c.server.RenewAcceptedCER && isAcceptedCER(m) {
			rh, cerh := resolveAcceptedRenewal(c.server.handler())
			if rh != nil {
				if !c.waitAdmission(time.Now().Add(c.server.retirementTimeout())) {
					c.log(slog.LevelWarn, "diam: CER renewal admission timeout; closing connection")
					_ = p.close()
					break
				}
				if release, claimed := rh.BeginAcceptedCERRenewal(c.writer); claimed {
					next := c.renew(AcceptedCERRenewal, nil)
					if release != nil {
						release(next != nil)
					}
					if next == nil {
						break
					}
					c = next
					c.serving.Store(true)
				}
			} else if cerh != nil {
				if !c.waitAdmission(time.Now().Add(c.server.retirementTimeout())) {
					c.log(slog.LevelWarn, "diam: CER renewal admission timeout; closing connection")
					_ = p.close()
					break
				}
				if cerh.CanRenewAcceptedCER(c.writer) {
					next := c.renew(AcceptedCERRenewal, nil)
					if next == nil {
						break
					}
					c = next
					c.serving.Store(true)
				}
			}
		}
		if p.admission != nil && m.Header.ApplicationID == 0 && m.Header.CommandCode == CapabilitiesExchange {
			if controls, _ := protocolDispatch(c.dispatchHandler()); !controls {
				if err := CommitCapabilities(c.writer); err != nil {
					break
				}
			}
		}
		c.dispatch(m)
	}
}

// handshakeTLS includes runtime admission in the transport deadline. RFC 6733
// §2.1 and §13 require TLS before Diameter messages, so the normal message
// read deadline starts later.
func (c *conn) handshakeTLS(ctx context.Context, tlsConn *tls.Conn) (string, error) {
	var limit time.Duration
	if c.accepted {
		limit = c.server.tlsHandshakeTimeout()
	}
	var deadline time.Time
	if r := c.server.runtime; r != nil {
		limit = r.timeouts.Handshake
		for _, d := range []time.Duration{c.server.TLSHandshakeTimeout, c.server.ReadTimeout, c.server.WriteTimeout} {
			if d > 0 && d < limit {
				limit = d
			}
		}
		var cancel context.CancelFunc
		until := time.Now().Add(limit)
		if a := c.owner.admission; a != nil && !a.handshakeDeadline.IsZero() && a.handshakeDeadline.Before(until) {
			until = a.handshakeDeadline
		}
		ctx, cancel = context.WithDeadline(ctx, until)
		defer cancel()
		permit, err := r.controller.Acquire(ctx, c.writeClosed, resource.Handshakes, 1, resource.Policy)
		if err != nil {
			return "admission", err
		}
		defer permit.Release()
		deadline, _ = ctx.Deadline()
	} else if limit > 0 {
		deadline = time.Now().Add(limit)
	}
	if limit > 0 {
		if err := tlsConn.SetDeadline(deadline); err != nil {
			return "set_deadline", err
		}
	}
	if !c.accepted && c.server.runtime == nil {
		// Preserve the original outbound cancellation and error precedence.
		err, canceled := handshakeTLSContext(ctx, tlsConn)
		if err != nil && (canceled || isTimeoutError(err)) {
			err = dialContextError(ctx, err)
		}
		return "handshake", err
	}
	err := tlsConn.HandshakeContext(ctx)
	if err != nil {
		if limit > 0 {
			_ = tlsConn.SetDeadline(time.Time{})
		}
		return "handshake", err
	}
	if limit > 0 {
		if clearErr := tlsConn.SetDeadline(time.Time{}); clearErr != nil {
			return "clear_deadline", clearErr
		}
	}
	return "", nil
}

// tlsHandshakeTimeout follows net/http.Server.tlsHandshakeTimeout's minimum
// positive ReadTimeout/WriteTimeout rule (Go net/http/server.go). A negative
// explicit handshake timeout disables the handshake deadline.
func (srv *Server) tlsHandshakeTimeout() time.Duration {
	if srv.TLSHandshakeTimeout < 0 {
		return 0
	}
	limit := srv.TLSHandshakeTimeout
	if limit == 0 {
		limit = 10 * time.Second
	}
	for _, d := range [...]time.Duration{srv.ReadTimeout, srv.WriteTimeout} {
		if d > 0 && d < limit {
			limit = d
		}
	}
	return limit
}

// handleReadError reports err and gives handlers with Diameter message-error
// support an opportunity to answer malformed messages. It returns true only
// when the message boundary is still reliable and the handler succeeded.
func (c *conn) handleReadError(m *Message, err error) bool {
	var me *MessageError
	// RFC 6733 §§5.3.2, 5.4.2, 5.5.2 and 7: let an owning base
	// adapter discard a payload-invalid answer without consuming its pending
	// exchange. Plain readers and handlers retain their decoding-error policy.
	if m != nil && m.Header != nil && m.Header.CommandFlags&RequestFlag == 0 &&
		(m.Header.CommandCode == CapabilitiesExchange || m.Header.CommandCode == DeviceWatchdog || m.Header.CommandCode == DisconnectPeer) {
		var decodeErr *avpDecodeError
		if !errors.As(err, &me) && errors.As(err, &decodeErr) {
			if _, ownsErrors := HandlerAs[MessageErrorHandler](c.dispatchHandler()); ownsErrors {
				err = &MessageError{ResultCode: decodeErr.resultCode, FailedAVP: decodeErr.failedAVP, Err: err}
			}
		}
	}
	if !errors.As(err, &me) {
		var decodeErr *avpDecodeError
		isDecodeFailure := errors.As(err, &decodeErr)
		// Local closes include net.OpError wrappers. MessageError takes
		// precedence above: a decoder can wrap either close sentinel. Only
		// bare EOF is quiet; wrapped EOF can identify a truncated body.
		if err == io.EOF || errors.Is(err, net.ErrClosed) {
			if isDecodeFailure {
				if observer := c.readProtocolObserver(m); observer != nil {
					c.notifyReadProtocolError(observer, protocolMessageMetadata(m), decodeErr.resultCode, ProtocolReplyNone)
				}
			}
			return false
		}
		level := slog.LevelWarn
		var ne net.Error
		if errors.As(err, &ne) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) {
			level = slog.LevelDebug
		}
		c.log(level, "diam: read failed; closing connection", slog.Any("error", err), slog.Any("message", m))
		// RFC 6733 §§4 and 7: a known AVP payload decoder failure is a
		// protocol condition; transport and local dictionary failures are not.
		if isDecodeFailure {
			if observer := c.readProtocolObserver(m); observer != nil {
				c.notifyReadProtocolError(observer, protocolMessageMetadata(m), decodeErr.resultCode, ProtocolReplyNone)
			}
		}
		return false
	}
	// RFC 6733 §7: record the decoding failure before the handler can answer
	// or close. A handler may take responsibility asynchronously.
	attrs := []slog.Attr{slog.Any("error", err), slog.Any("message", m), slog.Uint64("result_code", uint64(me.ResultCode)), slog.Bool("fatal", me.Fatal)}
	c.log(slog.LevelWarn, "diam: malformed message", attrs...)
	h := c.dispatchHandler()
	c.prepareDispatch(m)
	defer m.releaseDispatch()
	observer := c.readProtocolObserver(m)
	var metadata ProtocolMessageMetadata
	if observer != nil {
		metadata = protocolMessageMetadata(m)
	}
	resultCode := me.ResultCode
	handleErr := fmt.Errorf("no handler supports Diameter message errors: %w", errors.ErrUnsupported)
	if mh, ok := HandlerAs[MessageErrorHandler](h); ok {
		handleErr = mh.HandleMessageError(c.writer, m, me)
	}
	if handleErr == nil && !me.Fatal {
		return true
	}
	level := slog.LevelWarn
	msg := "diam: malformed message; closing connection"
	if handleErr != nil {
		attrs[0] = slog.Any("error", errors.Join(err, handleErr))
		if !errors.Is(handleErr, errors.ErrUnsupported) {
			level = slog.LevelError
			msg = "diam: malformed message handler failed; closing connection"
		}
	}
	c.log(level, msg, attrs...)
	if handleErr != nil {
		reply := ProtocolReplyNone
		if !errors.Is(handleErr, errors.ErrUnsupported) {
			reply = ProtocolReplyUnknown
		}
		c.notifyReadProtocolError(observer, metadata, resultCode, reply)
	}
	return false
}

func (c *conn) beginDrain() {
	c.drainMu.Lock()
	c.draining = true
	c.drainOnce.Do(func() {
		if c.drainCh != nil {
			close(c.drainCh)
		}
	})
	c.drainMu.Unlock()
}

// admitWhileDrainingLocked evaluates whether m is needed to complete active
// exchanges or graceful disconnect during Shutdown drainage. Caller holds c.drainMu.
// Concurrency during drainage is bounded by c.drainSem (preserving strict reader
// arrival order for Message.BeginDispatch without dropping valid retries after
// rejected answers such as T=1 per RFC 6733 §3).
func (c *conn) admitWhileDrainingLocked(m *Message, active int) bool {
	if m == nil || m.Header == nil {
		return false
	}
	h := m.Header
	isRequest := h.CommandFlags&RequestFlag != 0
	if h.ApplicationID == 0 {
		switch h.CommandCode {
		case DisconnectPeer:
			// Admit both DPA and crossed DPR during Shutdown drainage (RFC 6733 §5.4).
			return true
		case DeviceWatchdog:
			if !isRequest {
				return true
			}
		}
	}
	if !isRequest {
		if p := c.writer.requests.Load(); p != nil {
			return p.MatchAnswer(m, false)
		}
		return active > 0
	}
	return false
}

func protocolDispatch(h Handler) (controls, inline bool) {
	for cur := h; cur != nil; {
		if controls, inline := transport.ProtocolDispatch(cur); controls {
			return true, inline
		}
		u, ok := cur.(interface{ Unwrap() Handler })
		if !ok {
			break
		}
		cur = u.Unwrap()
	}
	return false, false
}

// resolveAcceptedRenewal walks the handler chain in outer-to-inner wrapper
// order and returns the first layer implementing AcceptedRenewalHandler or
// AcceptedCERHandler so an outer middleware policy cannot be bypassed by an
// inner protocol handler.
func resolveAcceptedRenewal(h Handler) (AcceptedRenewalHandler, AcceptedCERHandler) {
	for cur := h; cur != nil; {
		if rh, ok := cur.(AcceptedRenewalHandler); ok {
			return rh, nil
		}
		if cerh, ok := cur.(AcceptedCERHandler); ok {
			return nil, cerh
		}
		u, ok := cur.(interface{ Unwrap() Handler })
		if !ok {
			return nil, nil
		}
		cur = u.Unwrap()
	}
	return nil, nil
}

func isBaseControlMessage(m *Message) bool {
	if m == nil || m.Header == nil || m.Header.ApplicationID != 0 {
		return false
	}
	switch m.Header.CommandCode {
	case CapabilitiesExchange, DeviceWatchdog, DisconnectPeer:
		return true
	}
	return false
}

// dispatch invokes the handler for m either in the current goroutine
// (sequential, default) or in a new goroutine (concurrent), depending
// on Server.MaxConcurrentHandlers. A positive value bounds concurrency
// via a per-connection semaphore; a negative value is unbounded (bounded by
// shutdownWorkerLimit during Shutdown drainage).
func (c *conn) dispatch(m *Message) {
	size := int64(m.Header.MessageLength)
	c.bufferDelta(size)
	handedOff := false
	defer func() {
		if !handedOff {
			c.bufferDelta(-size)
		}
	}()
	if c.retirement.Load() != 0 {
		return
	}
	c.drainMu.Lock()
	draining := c.draining
	if draining && !c.admitWhileDrainingLocked(m, c.active) {
		c.drainMu.Unlock()
		return
	}
	n, _ := c.dispatchLimits()
	sequential := n == 0
	if sequential {
		c.prepareDispatchSequential(m, !c.hasUnreadBufferedBytes())
	} else {
		c.prepareDispatch(m)
	}
	c.active++
	c.drainMu.Unlock()
	if sequential {
		// Sequential dispatch preserves the historical Handler contract.
		c.handlerDelta(1)
		defer c.handlerDelta(-1)
		defer c.finishDispatch()
		defer c.dispatchOrder.leaveSequentialDispatch()
		defer m.releaseDispatch()
		serverHandler{c.server}.ServeDIAM(c.writer, m)
		return
	}
	c.queueDelta(1, size)
	defer func() {
		if !handedOff {
			c.queueDelta(-1, size)
		}
	}()
	var work *resource.Work
	defer func() {
		if !handedOff {
			work.Release()
		}
	}()
	if r := c.server.runtime; r != nil && !draining {
		controls, inline := protocolDispatch(c.dispatchHandler())
		if !controls || inline && !isBaseControlMessage(m) {
			var err error
			work, err = r.controller.AdmitUntil(context.Background(), c.writeClosed, c.drainCh, int64(m.Header.MessageLength), len(c.sem) == cap(c.sem), false)
			if err != nil {
				c.server.limit(err)
				select {
				case <-c.drainCh:
					c.drainMu.Lock()
					admit := c.admitWhileDrainingLocked(m, c.active-1)
					c.drainMu.Unlock()
					if !admit {
						m.releaseDispatch()
						c.finishDispatch()
						return
					}
					draining = true
				default:
					m.releaseDispatch()
					c.finishDispatch()
					_ = c.owner.abort()
					return
				}
			}
		}
	}
	var releaseSem chan struct{}
	if !draining && c.sem != nil {
		if controls, inline := protocolDispatch(c.dispatchHandler()); c.ctrlSem != nil && controls {
			target := c.admSem
			switch {
			case isBaseControlMessage(m):
				target = c.ctrlSem
			case inline:
				// Admission has a minimum capacity of 16. Inline callbacks
				// must respect the configured limit even when it is smaller.
				target = c.sem
			}
			select {
			case target <- struct{}{}:
				releaseSem = target
			case <-c.drainCh:
				c.drainMu.Lock()
				admit := c.admitWhileDrainingLocked(m, c.active-1)
				c.drainMu.Unlock()
				if !admit {
					m.releaseDispatch()
					c.finishDispatch()
					return
				}
				work.Release()
				work = nil
				select {
				case c.drainSem <- struct{}{}:
					releaseSem = c.drainSem
				case <-c.writeClosed:
					m.releaseDispatch()
					c.finishDispatch()
					return
				}
			case <-c.writeClosed:
				m.releaseDispatch()
				c.finishDispatch()
				return
			}
		} else {
			select {
			case c.sem <- struct{}{}:
				releaseSem = c.sem
			case <-c.drainCh:
				// Shutdown began while this message waited for a worker slot.
				// Re-evaluate under draining admission so a needed answer does
				// not deadlock behind active handlers waiting for it.
				c.drainMu.Lock()
				admit := c.admitWhileDrainingLocked(m, c.active-1)
				c.drainMu.Unlock()
				if !admit {
					m.releaseDispatch()
					c.finishDispatch()
					return
				}
				work.Release()
				work = nil
				select {
				case c.drainSem <- struct{}{}:
					releaseSem = c.drainSem
				case <-c.writeClosed:
					m.releaseDispatch()
					c.finishDispatch()
					return
				}
			case <-c.writeClosed:
				m.releaseDispatch()
				c.finishDispatch()
				return
			}
		}
	} else if draining && c.drainSem != nil {
		select {
		case c.drainSem <- struct{}{}:
			releaseSem = c.drainSem
		case <-c.writeClosed:
			m.releaseDispatch()
			c.finishDispatch()
			return
		}
	}
	if err := work.StartUntil(c.writeClosed, c.drainCh); err != nil {
		c.server.limit(err)
		if releaseSem != nil {
			<-releaseSem
			releaseSem = nil
		}
		select {
		case <-c.drainCh:
			c.drainMu.Lock()
			admit := c.admitWhileDrainingLocked(m, c.active-1)
			c.drainMu.Unlock()
			if !admit {
				m.releaseDispatch()
				c.finishDispatch()
				return
			}
			work.Release()
			work = nil
			if c.drainSem != nil {
				select {
				case c.drainSem <- struct{}{}:
					releaseSem = c.drainSem
				case <-c.writeClosed:
					m.releaseDispatch()
					c.finishDispatch()
					return
				}
			}
		default:
			m.releaseDispatch()
			c.finishDispatch()
			_ = c.owner.abort()
			return
		}
	}
	c.queueDelta(-1, size)
	c.handlerDelta(1)
	handedOff = true
	c.hwg.Add(1)
	go func() {
		defer c.hwg.Done()
		defer c.bufferDelta(-size)
		defer c.handlerDelta(-1)
		defer work.Release()
		defer c.finishDispatch()
		defer m.releaseDispatch()
		defer func() {
			if releaseSem != nil {
				<-releaseSem
			}
		}()
		defer func() {
			if v := recover(); v != nil {
				c.logPanic(v)
			}
		}()
		serverHandler{c.server}.ServeDIAM(c.writer, m)
	}()
}

// hasUnreadBufferedBytes reports whether the read loop still holds already-read
// wire bytes in bufio.Reader or orderedReader. Must only be called on the
// connection's serve goroutine (the sole reader of c.buf.Reader and or.pending).
func (c *conn) hasUnreadBufferedBytes() bool {
	if c.buf != nil && c.buf.Reader != nil && c.buf.Reader.Buffered() > 0 {
		return true
	}
	if p := c.owner; p != nil && p.sr != nil {
		p.sr.Lock()
		r := p.sr.r
		p.sr.Unlock()
		if or, ok := r.(*orderedReader); ok && len(or.pending.data) > 0 {
			return true
		}
	}
	return false
}

// RFC 6733 §§5.6 and 7: admission observes reader order even when a wrapper
// consumes a callback instead of forwarding it to the protocol handler.
func (c *conn) prepareDispatch(m *Message) {
	c.prepareDispatchSequential(m, false)
}

func (c *conn) prepareDispatchSequential(m *Message, sequentialEmpty bool) {
	if m == nil {
		return
	}
	queue := &c.dispatchOrder
	queue.mu.Lock()
	defer queue.mu.Unlock()
	if queue.handler == nil && c.server != nil {
		queue.handler = c.server.handler()
	}
	queue.sequence++
	barrier := &dispatchBarrier{queue: queue, sequence: queue.sequence, previous: queue.tail, done: make(chan struct{})}
	if queue.tail == nil {
		queue.head = barrier
	} else {
		queue.tail.next = barrier
	}
	queue.tail = barrier
	if sequentialEmpty {
		queue.inSequentialDispatch = true
	}
	m.dispatch = barrier
}

// dispatchHandler captures one root for message handling and observations.
// The queue's handler is immutable after capture, including across callbacks.
func (c *conn) dispatchHandler() Handler {
	queue := &c.dispatchOrder
	queue.mu.Lock()
	defer queue.mu.Unlock()
	if queue.handler == nil {
		queue.handler = c.server.handler()
	}
	return queue.handler
}

func (c *conn) finishDispatch() {
	c.drainMu.Lock()
	c.active--
	finished := c.active == 0 && c.dispatchEnded
	if c.active == 0 && c.draining {
		select {
		case c.idle <- struct{}{}:
		default:
		}
	}
	c.drainMu.Unlock()
	if finished {
		c.finishGeneration()
	}
}

// endDispatch publishes completion from the exact callback count. No more
// callbacks can be admitted once the reader has retired this generation.
func (c *conn) endDispatch() {
	c.drainMu.Lock()
	c.dispatchEnded = true
	finished := c.active == 0
	c.drainMu.Unlock()
	if finished {
		c.finishGeneration()
	}
}

// dictionary returns the dictionary parser associated to the Server instance
// or the shared, initially base-only dict.Default.
func (c *conn) dictionary() *dict.Parser {
	if c.server.Dict == nil {
		return dict.Default
	}
	return c.server.Dict
}

// A response represents the server side of a diameter response.
// It implements the Conn and CloseNotifier interfaces.
type response struct {
	transport.Signal
	transport.OrderedEOFSignal
	transport.LocalCloseSignal
	transport.WorkTracker
	transport.DispatchLimits
	transport.WriteCloseDefer
	transport.Aborter
	conn     *conn           // socket, reader and writer
	xmu      sync.Mutex      // guards ctx
	ctx      context.Context // context for this Conn
	requests atomic.Pointer[PendingRequests]
}

// Write writes the message bytes to the connection, bounding gate acquisition
// and transport I/O by Server.WriteTimeout when configured.
func (w *response) Write(b []byte) (int, error) {
	return w.writeContext(context.Background(), b, 0, false)
}

// WriteStream writes the message bytes to the specified stream, bounding gate
// acquisition and transport I/O by Server.WriteTimeout when configured.
func (w *response) WriteStream(b []byte, stream uint) (int, error) {
	return w.writeContext(context.Background(), b, stream, true)
}

// WriteContext writes the message bytes to the connection while honoring ctx
// and Server.WriteTimeout across gate acquisition and transport I/O.
func (w *response) WriteContext(ctx context.Context, b []byte) (int, error) {
	return w.writeContext(ctx, b, 0, false)
}

// WriteStreamContext writes the message bytes to stream while honoring ctx and
// Server.WriteTimeout across gate acquisition and transport I/O.
func (w *response) WriteStreamContext(ctx context.Context, b []byte, stream uint) (int, error) {
	return w.writeContext(ctx, b, stream, true)
}

// OutboundStreams exposes the underlying SCTP association's negotiated outbound
// stream count, or 0 for byte-stream/synthetic transports.
func (w *response) OutboundStreams() uint16 {
	if s, ok := w.conn.rwc.(interface{ OutboundStreams() uint16 }); ok {
		return s.OutboundStreams()
	}
	return 0
}

func (w *response) writeContext(ctx context.Context, b []byte, stream uint, explicitStream bool) (int, error) {
	return w.writeContextWithTimeoutDeadline(ctx, b, stream, explicitStream, transport.WriteDeadline(ctx))
}

// writeDeadline bounds the entire write, including admission and encoding.
// Keep timeout ownership separate from caller cancellation for SCTP.
func writeDeadline(ctx context.Context, w *response, timeout time.Time) (time.Time, bool) {
	var wt time.Duration
	if w != nil {
		wt = w.conn.server.WriteTimeout
		if r := w.Runtime(); r != nil && (wt <= 0 || wt > r.timeouts.Write) {
			wt = r.timeouts.Write
		}
	}
	if wt > 0 {
		if d := time.Now().Add(wt); timeout.IsZero() || d.Before(timeout) {
			timeout = d
		}
	}
	if caller, ok := ctx.Deadline(); ok && (timeout.IsZero() || !timeout.Before(caller)) {
		return caller, false
	}
	return timeout, !timeout.IsZero()
}

func (w *response) writeContextWithTimeoutDeadline(ctx context.Context, b []byte, stream uint, explicitStream bool, managerDeadline time.Time) (int, error) {
	if err := CheckMessageSize(w, len(b)); err != nil {
		obsStream := stream
		if !explicitStream || obsStream == InvalidStreamID {
			obsStream = 0
		}
		observeWriteRejection(w, err, obsStream, len(b))
		return 0, err
	}
	if ctx == nil {
		return 0, &WriteError{Stage: WriteGate, Delivery: NotSent, Err: errors.New("diam: nil write context")}
	}
	deadline, fromTimeout := writeDeadline(ctx, w, managerDeadline)
	ticket, err := w.lockWriteRequestContext(ctx, deadline, fromTimeout, b)
	if err != nil {
		w.conn.server.limit(err)
		return 0, wrapWriteError(WriteGate, NotSent, err)
	}
	delivery := DeliveryUnknown
	var closeConn bool
	var abortConn bool
	defer func() {
		if ticket != nil {
			ticket.finish(delivery)
		}
		w.unlockWrite()
		if abortConn {
			if err := w.conn.abort(); err != nil && !errors.Is(err, net.ErrClosed) {
				w.conn.log(slog.LevelDebug, "diam: abort connection after write failure", slog.Any(logKeyError, err))
			}
			return
		}
		if closeConn {
			w.Close()
		}
	}()
	n, deliv, shouldClose, shouldAbort, writeErr := w.writeLocked(ctx, deadline, fromTimeout, b, stream, explicitStream, &closeConn, &abortConn)
	if writeErr == nil {
		w.conn.owner.lastWrite.Store(time.Now().UnixNano())
	} else {
		w.conn.frameFailure(writeErr, DirectionOutbound, MessageInfo{Stream: uint16(stream)}, len(b))
	}
	delivery = deliv
	closeConn = closeConn || shouldClose
	abortConn = abortConn || shouldAbort
	return n, writeErr
}

// writeLocked writes a complete frame while owning the physical write gate.
// bufio caches transport failures: no later frame may follow a partial prefix
// on a byte stream (RFC 6733 §3).
func (w *response) writeLocked(
	ctx context.Context,
	deadline time.Time,
	fromTimeout bool,
	b []byte,
	stream uint,
	explicitStream bool,
	panicClose *bool,
	panicAbort *bool,
) (int, DeliveryState, bool, bool, error) {
	if err := ctx.Err(); err != nil {
		return 0, NotSent, false, false, wrapWriteError(WriteGate, NotSent, err)
	}
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return 0, NotSent, false, false, wrapWriteError(WriteGate, NotSent, gateDeadlineError(ctx, fromTimeout))
	}
	// Check retirement/closure before mutating transport deadlines.
	if err := w.writeError(); err != nil {
		return 0, NotSent, false, false, wrapWriteError(WriteGate, NotSent, err)
	}

	if isMessageTransport(w.conn.rwc) {
		msc, _ := w.conn.rwc.(MultistreamConn)
		n, deliv, shouldAbort, err := w.writeMultistreamLocked(ctx, deadline, fromTimeout, msc, b, stream, explicitStream, panicAbort)
		return n, deliv, false, shouldAbort, err
	}
	n, deliv, shouldClose, err := w.writeByteStreamLocked(ctx, deadline, fromTimeout, b, panicClose)
	return n, deliv, shouldClose, false, err
}

func (w *response) writeMultistreamLocked(
	ctx context.Context,
	deadline time.Time,
	fromTimeout bool,
	msc MultistreamConn,
	b []byte,
	stream uint,
	explicitStream bool,
	panicAbort *bool,
) (int, DeliveryState, bool, error) {
	mscCtx, hasNativeCtx := msc.(MultistreamContextWriter)
	mc, native := w.conn.rwc.(messageConn)
	hasNativeCtx = hasNativeCtx || native
	if native && explicitStream && stream != InvalidStreamID {
		if out := outboundStreamsFor(w); stream >= 65535 || out > 0 && stream >= uint(out) {
			return 0, NotSent, false, wrapWriteError(WriteGate, NotSent, ErrInvalidStream)
		}
	}
	setDeadline := false
	// Native SCTP SendMsgContext enforces ctx directly; only install a socket
	// write deadline when Server.WriteTimeout controls the budget (or when the
	// transport does not implement MultistreamContextWriter).
	if !deadline.IsZero() && (!hasNativeCtx || fromTimeout) {
		if err := w.conn.rwc.SetWriteDeadline(deadline); err != nil {
			return 0, NotSent, false, wrapWriteError(WriteTransport, NotSent, err)
		}
		setDeadline = true
		// Deadline setup can race with retirement's interrupt deadline.
		if err := w.writeError(); err != nil {
			return 0, NotSent, false, wrapWriteError(WriteGate, NotSent, err)
		}
	}

	var (
		interrupted atomic.Bool
		cancelStop  func() bool
		cancelDone  chan struct{}
	)
	if !hasNativeCtx && ctx.Done() != nil {
		cancelDone = make(chan struct{})
		cancelStop = context.AfterFunc(ctx, func() {
			interrupted.Store(true)
			if err := w.conn.rwc.SetWriteDeadline(time.Now()); err != nil && w.writeError() == nil {
				// Unable to interrupt blocked I/O via socket write deadline:
				// fence and abort this generation so the writer and gate unblock.
				w.conn.recordTerminalWriteFailure(false)
				_ = w.conn.abort()
			}
			close(cancelDone)
		})
	}
	cleanupCancel := func() bool {
		if cancelStop == nil {
			return false
		}
		stop := cancelStop
		cancelStop = nil
		if !stop() {
			<-cancelDone
			return true
		}
		return false
	}

	returned := false
	defer func() {
		canceledFired := cleanupCancel()
		if !returned {
			// Unlike byte streams, multistream transports have no bufio partial
			// frame buffer; a panic only needs AfterFunc cleanup and restoration
			// of any internally installed socket write deadline.
			if (setDeadline || canceledFired) && w.writeError() == nil {
				if cerr := w.conn.rwc.SetWriteDeadline(time.Time{}); cerr != nil && w.writeError() == nil {
					if w.conn.recordTerminalWriteFailure(false) && panicAbort != nil {
						*panicAbort = true
					}
				}
			}
		}
	}()

	var (
		n   int
		err error
	)
	if native {
		if stream == InvalidStreamID {
			stream = 0
		}
		unordered, _ := ctx.Value(unorderedKey{}).(bool)
		ppid := DiameterSCTPPPID
		if w.Transport() == DTLSOverSCTP {
			ppid = DiameterDTLSSCTPPPID
		}
		n, err = mc.WriteMessage(ctx, b, MessageInfo{Stream: uint16(stream), PPID: ppid, Unordered: unordered})
		if w.Transport() == DTLSOverSCTP && isDTLSRestart(err) {
			w.conn.owner.restartDTLS()
			returned = true
			return n, DeliveryUnknown, false, wrapWriteError(WriteTransport, DeliveryUnknown, err)
		}
	} else if hasNativeCtx {
		if explicitStream {
			n, err = mscCtx.WriteStreamContext(ctx, b, stream)
		} else {
			n, err = mscCtx.WriteContext(ctx, b)
		}
	} else {
		if explicitStream {
			n, err = msc.WriteStream(b, stream)
		} else {
			n, err = msc.Write(b)
		}
	}

	canceledFired := cleanupCancel()
	clearDeadlineIfNeeded := func() (abortNow bool, clearErr error) {
		if (!setDeadline && !canceledFired) || w.writeError() != nil {
			return false, nil
		}
		if cerr := w.conn.rwc.SetWriteDeadline(time.Time{}); cerr != nil && w.writeError() == nil {
			return w.conn.recordTerminalWriteFailure(false), cerr
		}
		return false, nil
	}

	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	if err == nil {
		abortNow, clearErr := clearDeadlineIfNeeded()
		returned = true
		if clearErr != nil {
			return n, Sent, abortNow, wrapWriteError(WriteTransport, Sent, clearErr)
		}
		return n, Sent, false, nil
	}

	delivery := NotSent
	if n > 0 || errors.Is(err, io.ErrShortWrite) {
		delivery = DeliveryUnknown
	}
	// Unexpected partial writes and association-fatal errors (including
	// syscall.ETIMEDOUT, which also implements Timeout() == true) MUST be
	// classified against the original transport error BEFORE caller-deadline
	// normalization can replace it with context.DeadlineExceeded.
	if delivery == DeliveryUnknown || isFatalSCTPWriteError(err) {
		abortNow := w.conn.recordTerminalWriteFailure(false)
		returned = true
		return n, delivery, abortNow, wrapWriteError(WriteTransport, delivery, err)
	}

	callerTimedOut := false
	if isTimeoutError(err) {
		if interrupted.Load() && ctx.Err() != nil &&
			(errors.Is(ctx.Err(), context.Canceled) || !fromTimeout || (!deadline.IsZero() && time.Now().Before(deadline))) {
			err = ctx.Err()
			callerTimedOut = true
		} else if !fromTimeout && !deadline.IsZero() && (ctx.Err() != nil || !time.Now().Before(deadline)) {
			// Fallback socket deadline was owned by caller ctx (not Server.WriteTimeout)
			// and expired before context.AfterFunc ran; preserve caller deadline ownership.
			if ctxErr := ctx.Err(); ctxErr != nil {
				err = ctxErr
			} else {
				err = context.DeadlineExceeded
			}
			callerTimedOut = true
		}
	}

	// Transport write timeout (configured WriteTimeout or synthetic transport
	// timeout while caller ctx is live) is governed by SCTPWriteTimeoutPolicy.
	if isTransportWriteTimeout(err, ctx, fromTimeout, callerTimedOut) {
		if w.conn.server.SCTPWriteTimeoutPolicy == SCTPWriteTimeoutClose {
			abortNow := w.conn.recordTerminalWriteFailure(false)
			returned = true
			return n, delivery, abortNow, wrapWriteError(WriteTransport, delivery, err)
		}
		abortNow, clearErr := clearDeadlineIfNeeded()
		returned = true
		if clearErr != nil {
			return n, delivery, abortNow, wrapWriteError(WriteTransport, delivery, errors.Join(err, clearErr))
		}
		return n, delivery, false, wrapWriteError(WriteTransport, delivery, err)
	}

	// Confirmed zero-byte per-message rejections (EMSGSIZE, ErrInvalidStream,
	// caller cancellation/deadline) leave the SCTP association intact (RFC 6458 §3.1.4)
	// unless clearing the installed socket deadline fails.
	abortNow, clearErr := clearDeadlineIfNeeded()
	returned = true
	if clearErr != nil {
		return n, delivery, abortNow, wrapWriteError(WriteTransport, delivery, errors.Join(err, clearErr))
	}
	return n, delivery, false, wrapWriteError(WriteTransport, delivery, err)
}

func (w *response) writeByteStreamLocked(
	ctx context.Context,
	deadline time.Time,
	fromTimeout bool,
	b []byte,
	panicClose *bool,
) (int, DeliveryState, bool, error) {
	setDeadline := false
	if !deadline.IsZero() {
		if err := w.conn.rwc.SetWriteDeadline(deadline); err != nil {
			return 0, NotSent, false, wrapWriteError(WriteTransport, NotSent, err)
		}
		setDeadline = true
		// Deadline setup can race with retirement's interrupt deadline.
		if err := w.writeError(); err != nil {
			return 0, NotSent, false, wrapWriteError(WriteGate, NotSent, err)
		}
	}

	var (
		interrupted atomic.Bool
		cancelStop  func() bool
		cancelDone  chan struct{}
	)
	if ctx.Done() != nil {
		cancelDone = make(chan struct{})
		cancelStop = context.AfterFunc(ctx, func() {
			interrupted.Store(true)
			if err := w.conn.rwc.SetWriteDeadline(time.Now()); err != nil && w.writeError() == nil {
				w.conn.recordTerminalWriteFailure(true)
				_ = w.conn.abort()
			}
			close(cancelDone)
		})
	}
	cleanupCancel := func() bool {
		if cancelStop == nil {
			return false
		}
		stop := cancelStop
		cancelStop = nil
		if !stop() {
			<-cancelDone
			return true
		}
		return false
	}

	returned := false
	defer func() {
		_ = cleanupCancel()
		if !returned {
			// A panic inside bufio/transport leaves buffered frame state
			// unknown: fence subsequent writers before unlocking so partial
			// buffered bytes can never replay into a later frame.
			if w.conn.recordTerminalWriteFailure(true) && panicClose != nil {
				*panicClose = true
			}
		}
	}()

	w.conn.writeCounter.n = 0
	n, err := w.conn.buf.Write(b)
	if err == nil {
		if n != len(b) {
			err = io.ErrShortWrite
		} else {
			err = w.conn.buf.Flush()
		}
	}

	canceledFired := cleanupCancel()
	if err == nil {
		if (setDeadline || canceledFired) && w.writeError() == nil {
			if clearErr := w.conn.rwc.SetWriteDeadline(time.Time{}); clearErr != nil && w.writeError() == nil {
				closeNow := w.conn.recordTerminalWriteFailure(true)
				returned = true
				return n, Sent, closeNow, wrapWriteError(WriteTransport, Sent, clearErr)
			}
		}
		returned = true
		return n, Sent, false, nil
	}
	if interrupted.Load() && ctx.Err() != nil && isTimeoutError(err) &&
		(errors.Is(ctx.Err(), context.Canceled) || !fromTimeout || (!deadline.IsZero() && time.Now().Before(deadline))) {
		err = ctx.Err()
	} else if !fromTimeout && !deadline.IsZero() && isTimeoutError(err) && (ctx.Err() != nil || !time.Now().Before(deadline)) {
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = ctxErr
		} else {
			err = context.DeadlineExceeded
		}
	}
	written := w.conn.writeCounter.n
	if written < 0 {
		written = 0
	}
	if written > len(b) {
		written = len(b)
	}
	closeNow := w.conn.recordTerminalWriteFailure(true)
	returned = true
	return written, DeliveryUnknown, closeNow, wrapWriteError(WriteTransport, DeliveryUnknown, err)
}

// Close closes the connection. A failure to close a connection that is not
// already closed is logged to Server.Logger at Debug level.
func (w *response) Close() {
	if err := w.conn.close(); err != nil && !errors.Is(err, net.ErrClosed) {
		w.conn.log(slog.LevelDebug, "diam: close connection", slog.Any(logKeyError, err))
	}
}

// close publishes the local close decision before touching the transport.
// If a terminal SCTP write failure already decided to abort this generation
// (for example, while DeferWriteClose was active), close honors that abort
// immediately rather than blocking on graceful SCTP shutdown.
func (c *conn) close() error {
	c.owner.mu.Lock()
	if c.owner.current != c || c.retirement.Load() != 0 {
		c.owner.mu.Unlock()
		return nil
	}
	c.closed.Store(true)
	c.fenceWrites()
	c.markLocalClosed()
	abort := c.writeAbortPending
	c.writeClosePending = false
	c.writeAbortPending = false
	if c.owner.closed {
		c.owner.mu.Unlock()
		return net.ErrClosed
	}
	c.owner.closed = true
	c.owner.mu.Unlock()
	c.notifyClientGone()
	if !c.serving.Load() {
		c.dispatchOrder.markReadEnded()
	}
	if abort {
		if !c.owner.aborted.CompareAndSwap(false, true) {
			return net.ErrClosed
		}
		return c.owner.abortTransport()
	}
	return c.owner.closeTransport(context.Background())
}

// Closed implements Conn.Closed.
func (w *response) Closed() bool { return w.conn.closed.Load() }

// LocalAddr returns the local address of the connection.
func (w *response) LocalAddr() net.Addr {
	return w.conn.rwc.LocalAddr()
}

// RemoteAddr returns the peer address of the connection.
func (w *response) RemoteAddr() net.Addr {
	return w.conn.rwc.RemoteAddr()
}

// TLS returns a snapshot copy of the TLS connection state, or nil.
func (w *response) TLS() *tls.ConnectionState {
	if st := w.conn.tlsState.Load(); st != nil {
		cp := *st
		return &cp
	}
	return nil
}

// Dictionary returns the dictionary parser associated to this connection.
// If none was provided, it returns the shared, initially base-only dict.Default.
func (w *response) Dictionary() *dict.Parser {
	return w.conn.dictionary()
}

// CloseNotify implements the CloseNotifier interface.
func (w *response) CloseNotify() <-chan struct{} {
	return w.conn.closeNotify()
}

// DispatchDone closes after the read loop and all handlers for this
// generation have finished, including after retirement. It excludes goroutines
// the application or a watchdog observer starts. It can order connection teardown
// after messages already read from the transport.
func (w *response) DispatchDone() <-chan struct{} {
	return w.conn.done
}

// Context returns the internal context or a new context.Background.
func (w *response) Context() context.Context {
	w.xmu.Lock()
	defer w.xmu.Unlock()
	if w.ctx == nil {
		w.ctx = context.Background()
	}
	return w.ctx
}

// SetContext replaces the internal context with the given one.
func (w *response) SetContext(ctx context.Context) {
	w.xmu.Lock()
	w.ctx = ctx
	w.xmu.Unlock()
}

func (w *response) Connection() net.Conn {
	return w.conn.owner.original
}

// The HandlerFunc type is an adapter to allow the use of
// ordinary functions as diameter handlers.  If f is a function
// with the appropriate signature, HandlerFunc(f) is a
// Handler object that calls f.
type HandlerFunc func(Conn, *Message)

// ServeDIAM calls f(c, m).
func (f HandlerFunc) ServeDIAM(c Conn, m *Message) {
	f(c, m)
}

// MessageErrorHandler takes responsibility for malformed messages (RFC 6733 §7).
// Server discovers it with HandlerAs and calls it synchronously on the reader,
// never through ServeDIAM. Nil means the handler takes responsibility to answer,
// discard an answer, or close. For a non-fatal error, that work may complete
// asynchronously; the component performing it logs any later failure. After a
// fatal error Server reads no further and closes the connection when this call
// returns, so the handler must finish any answer it wants delivered before
// returning. An error matching errors.ErrUnsupported
// declines responsibility; any other error means taking responsibility failed.
// The callback must not wait for subsequent input on this connection. Ordered
// handlers may call Message.BeginDispatch. An Unwrap-only wrapper is bypassed;
// a wrapper intercepting this method must delegate synchronously or take
// responsibility itself before returning.
type MessageErrorHandler interface {
	HandleMessageError(Conn, *Message, *MessageError) error
}

// ServeMux is a diameter message multiplexer. It matches the
// command from the incoming message against a list of
// registered commands and calls the handler.
type ServeMux struct {
	mu     sync.RWMutex // Guards m.
	m      map[string]muxEntry
	idxMap map[CommandIndex]muxEntry
}

type muxEntry struct {
	h      Handler
	cmd    string
	cmdIdx CommandIndex
}

type CommandIndex struct {
	AppID   uint32
	Code    uint32
	Request bool
}

var ALL_CMD_INDEX = CommandIndex{^uint32(0), ^uint32(0), false}

// NewServeMux allocates and returns a new ServeMux.
func NewServeMux() *ServeMux {
	return &ServeMux{
		m:      make(map[string]muxEntry),
		idxMap: make(map[CommandIndex]muxEntry),
	}
}

// DefaultServeMux is the default ServeMux used by Serve.
var DefaultServeMux = NewServeMux()

// Handler returns the handler for m: its CommandIndex registration, then its
// dictionary short-name registration, then ALL. It returns nil, false if none
// matches. Index routes work even when the dictionary does not know the command.
func (mux *ServeMux) Handler(m *Message) (Handler, bool) {
	var idx CommandIndex
	var cmd *dict.Command
	if m != nil && m.Header != nil {
		h := m.Header
		idx = CommandIndex{h.ApplicationID, h.CommandCode, h.CommandFlags&RequestFlag != 0}
		cmd, _ = m.DictionarySnapshot().Command(h.ApplicationID, h.CommandCode)
	}
	mux.mu.RLock()
	defer mux.mu.RUnlock()
	if m != nil && m.Header != nil {
		if e, ok := mux.idxMap[idx]; ok {
			return e.h, true
		}
		if cmd != nil {
			suffix := "A"
			if idx.Request {
				suffix = "R"
			}
			if e, ok := mux.m[cmd.Short+suffix]; ok {
				return e.h, true
			}
		}
	}
	e, ok := mux.idxMap[ALL_CMD_INDEX]
	return e.h, ok
}

// ServeDIAM calls the handler returned by Handler. If no route matches, it
// drops m and writes a synchronous Warn record using m.Context(). A bare mux
// cannot answer without a local identity; sm.StateMachine answers unsupported
// requests (RFC 6733 §7.1.3).
func (mux *ServeMux) ServeDIAM(c Conn, m *Message) {
	if h, ok := mux.Handler(m); ok {
		h.ServeDIAM(c, m)
		return
	}
	c.Logger().LogAttrs(m.Context(), slog.LevelWarn, "diam: unhandled message", slog.Any("message", m))
	// RFC 6733 §§6.2.1 and 7.1.3: preserve a wrapper's observer for a bare
	// mux discard. Calling this mux again would find no route or ALL.
	if m.dispatch != nil {
		queue := m.dispatch.queue
		queue.mu.Lock()
		handler := queue.handler
		queue.mu.Unlock()
		if observer, _ := protocolObserverFor(c, handler, m); observer != nil {
			event := ProtocolErrorEvent{Conn: c, Message: protocolMessageMetadata(m), Err: NewProtocolError(ProtocolUnexpectedMessage, 0)}
			observe.Call(c.Logger(), func() { observer.HandleProtocolError(event) })
		}
	}
}

// HandleMessageError delegates to the MessageErrorHandler found through
// HandlerAs on the matching route, falling back to ALL if the route has no such
// interface. It returns an error matching errors.ErrUnsupported when neither
// supports malformed messages. It never invokes a route's ServeDIAM.
func (mux *ServeMux) HandleMessageError(c Conn, m *Message, messageErr *MessageError) error {
	if h, ok := mux.Handler(m); ok {
		if mh, ok := HandlerAs[MessageErrorHandler](h); ok {
			return mh.HandleMessageError(c, m, messageErr)
		}
	}
	mux.mu.RLock()
	fallback := mux.idxMap[ALL_CMD_INDEX].h
	mux.mu.RUnlock()
	if mh, ok := HandlerAs[MessageErrorHandler](fallback); ok {
		return mh.HandleMessageError(c, m, messageErr)
	}
	return fmt.Errorf("no registered handler supports Diameter message errors: %w", errors.ErrUnsupported)
}

// HandleProtocolError delegates to the first ProtocolErrorObserver found by
// HandlerAs on the matching route, then ALL. Header metadata is resolved using
// the original connection's dictionary. An unknown header uses ALL only.
// It never invokes a route's ServeDIAM and contains third-party observer panics.
func (mux *ServeMux) HandleProtocolError(event ProtocolErrorEvent) {
	defer func() {
		if value := recover(); value != nil {
			observe.LogPanic(event.Conn.Logger(), value)
		}
	}()
	var message *Message
	if event.Message.HasHeader {
		header := event.Message.Header
		message = &Message{Header: &header, dictionary: event.Conn.Dictionary()}
	}
	if observer, _ := protocolObserverFor(event.Conn, mux, message); observer != nil {
		observe.Call(event.Conn.Logger(), func() { observer.HandleProtocolError(event) })
	}
}

func (mux *ServeMux) protocolObserver(c Conn, message *Message) ProtocolErrorObserver {
	if handler, ok := mux.Handler(message); ok {
		if observer, found := protocolObserverFor(c, handler, message); found {
			return observer
		}
	}
	mux.mu.RLock()
	fallback := mux.idxMap[ALL_CMD_INDEX].h
	mux.mu.RUnlock()
	observer, _ := protocolObserverFor(c, fallback, message)
	return observer
}

// Handle registers a command short name, such as CER, or ALL as a fallback.
// Short names are application-agnostic: PUR matches both S6a and Sh PUR.
// Use HandleIdx with an AppID to bind one application. Handle panics for an
// empty name, a nil handler, or a duplicate registration.
func (mux *ServeMux) Handle(shortCmd string, handler Handler) {
	mux.mu.Lock()
	defer mux.mu.Unlock()
	if handler == nil {
		panic("diam: nil handler")
	}
	if f, ok := handler.(HandlerFunc); ok && f == nil {
		panic("diam: nil handler")
	}
	if shortCmd == "" {
		panic("diam: empty command name")
	}
	if shortCmd == "ALL" {
		if _, ok := mux.idxMap[ALL_CMD_INDEX]; ok {
			panic("diam: duplicate ALL handler")
		}
		mux.idxMap[ALL_CMD_INDEX] = muxEntry{h: handler, cmd: shortCmd}
		return
	}
	if _, ok := mux.m[shortCmd]; ok {
		panic("diam: duplicate handler for " + shortCmd)
	}
	mux.m[shortCmd] = muxEntry{h: handler, cmd: shortCmd}
}

// HandleIdx registers an application-specific command index; ALL_CMD_INDEX
// is the same fallback as Handle("ALL", handler). It panics for nil handlers
// or duplicate indexes.
func (mux *ServeMux) HandleIdx(cmd CommandIndex, handler Handler) {
	mux.mu.Lock()
	defer mux.mu.Unlock()
	if handler == nil {
		panic("diam: nil handler")
	}
	if f, ok := handler.(HandlerFunc); ok && f == nil {
		panic("diam: nil handler")
	}
	if _, ok := mux.idxMap[cmd]; ok {
		panic(fmt.Sprintf("diam: duplicate handler for %v", cmd))
	}
	mux.idxMap[cmd] = muxEntry{h: handler, cmdIdx: cmd}
}

// HandleFunc registers the handler function for the given command.
// Special cmd "ALL" may be used as a catch all.
func (mux *ServeMux) HandleFunc(cmd string, handler func(Conn, *Message)) {
	if handler == nil {
		panic("diam: nil handler")
	}
	mux.Handle(cmd, HandlerFunc(handler))
}

// Handle registers the handler object for the given command
// in the DefaultServeMux.
func Handle(cmd string, handler Handler) {
	DefaultServeMux.Handle(cmd, handler)
}

// HandleFunc registers the handler function for the given command
// in the DefaultServeMux.
func HandleFunc(cmd string, handler func(Conn, *Message)) {
	DefaultServeMux.HandleFunc(cmd, handler)
}

// Serve accepts incoming diameter connections on the listener l,
// creating a new service goroutine for each.  The service goroutines
// read messages and then call handler to reply to them.
// Handler is typically nil, in which case the DefaultServeMux is used.
func Serve(l net.Listener, handler Handler) error {
	srv := &Server{Handler: handler}
	return srv.Serve(l)
}

// A Server defines parameters for running a diameter server.
// Shutdown takes precedence over accepted connection renewal: a renewal in
// progress is abandoned and its physical connection closes.
type Server struct {
	// Observer receives lifecycle events. Configure it before first use.
	Observer        Observer
	LogMode         LogMode
	dispatcher      observerDispatcher
	counters        serverCounters
	events          EventLogger
	diagnostics     map[*physicalConn]struct{}
	shutdownStarted atomic.Bool

	// Runtime and Limits are mutually exclusive. Limits creates a private runtime.
	// A peer.Manager handler must share this exact Runtime. BindServer
	// inherits the manager's runtime when the server has none.
	// Leaving both unset preserves legacy dispatch and admission.
	Runtime     *Runtime
	Limits      ServerLimits
	dialCtx     context.Context
	stopDials   context.CancelFunc
	runtimeOnce sync.Once
	runtimeInit bool // guarded by mu
	runtime     *Runtime
	runtimeErr  error

	Network string // network of the address - empty string defaults to tcp
	Addr    string // address to listen on; blank uses :3868, or :5868 with TLS
	// Handler invokes message handlers; nil uses DefaultServeMux. Set it before
	// serving or dialing starts and do not replace it while Server is in use.
	// Each connection captures one root for dispatch and protocol notification.
	Handler            Handler
	Dict               *dict.Parser // Selected parser; nil uses the shared, initially base-only dict.Default
	pinnedDictSnapshot *dict.Snapshot
	ReadTimeout        time.Duration // maximum duration before timing out read of the request
	// WriteTimeout is the maximum duration for a complete write operation,
	// covering both waiting on the connection's write gate and transport I/O.
	// On byte-stream transports (TCP and TLS), a failed transport write fences
	// subsequent writes and closes the connection because a partial frame may
	// already be on the wire and the buffered writer cannot be reused (RFC 6733 §3).
	// On SCTP (MultistreamConn), per-message unsent rejections (EMSGSIZE,
	// ErrInvalidStream, caller cancellation with zero bytes queued) keep the
	// association open; transport write timeouts follow SCTPWriteTimeoutPolicy
	// (closing by default).
	WriteTimeout time.Duration

	// SCTPWriteTimeoutPolicy controls how confirmed zero-byte transport write
	// timeouts on SCTP (MultistreamConn) connections are handled. Zero defaults
	// to SCTPWriteTimeoutClose, retiring stalled associations fail-fast.
	SCTPWriteTimeoutPolicy SCTPWriteTimeoutPolicy

	// RetirementTimeout bounds accepted generation retirement (write quiescence,
	// protocol admission, and HandleRetire/HandleRetireContext). Zero defaults
	// to one second.
	RetirementTimeout time.Duration
	// TLSHandshakeTimeout limits the TLS handshake of connections accepted by
	// Serve; dialed connections are not affected. Zero defaults to 10 seconds;
	// a negative value disables the handshake deadline. Positive ReadTimeout
	// or WriteTimeout values can shorten this limit.
	TLSHandshakeTimeout time.Duration
	TLSConfig           *tls.Config // optional TLS config, used by ListenAndServeTLS
	LocalAddr           net.Addr    // optional Local Address to bind dailer's (Dail...) socket to

	// SCTPPartialReliability offers PR-SCTP on every SCTP association this Server
	// dials and on listeners opened by ListenAndServe and ListenAndServeTLS.
	// Accepted associations are set up with the listener's value. It is ignored
	// for TCP; Serve uses the supplied listener's settings without changing them.
	// The peer may decline the offer: the association then uses reliable SCTP
	// without an error (RFC 3758 §§3.3.2-3.3.3).
	//
	// Diameter uses reliable transports (RFC 6733 §1). PR-SCTP is therefore off
	// by default, as recommended by RFC 3758 §4.2; RFC 7496 §4.5 leaves the
	// default to the implementation. The value explicitly overrides Linux's
	// net.sctp.prsctp_enable in either direction through SCTP_PR_SUPPORTED.
	// The exception is a peer's restart of an accepted association (RFC 9260
	// §5.2.2): Linux answers it from net.sctp.prsctp_enable, and the two ends
	// can then disagree on PR-SCTP (see sctp.Listener). If the listener's value
	// is off and the peer then abandons a message, Linux rejects its FORWARD TSN
	// as an unrecognized chunk (RFC 9260 §3.2), no later message on that stream
	// is delivered, and the SCTP transport reports no error. Setting the sysctl
	// to the listener's value avoids that.
	// Once negotiated, a peer can abandon messages (RFC 3758 §§3.4-3.6): a
	// whole abandoned message never arrives and nothing reports it; a partly
	// delivered one ends the connection with sctp.ErrMessageInterrupted.
	// go-diameter's own sends always remain reliable and set no PR policy.
	//
	// For built-in SCTP transports, Conn.Connection() returns *SCTPConn; call
	// its embedded Conn.PRSupported(). For a connection accepted from a Listen
	// listener, Connection() returns the original *sctp.Conn directly.
	SCTPPartialReliability bool

	// SCTPConfig optionally overrides default SCTP association parameters
	// (stream counts, socket buffers, NoDelay, DelayedSACK, CloseTimeout,
	// PartialReliability) for listeners and dialed connections opened by this
	// Server. When PartialReliability is nil, SCTPPartialReliability applies.
	SCTPConfig *SCTPConfig

	// DecodeLimits bounds memory and CPU spent decoding incoming messages on
	// this server. Zero fields keep the default protocol/dictionary limits.
	DecodeLimits DecodeLimits

	// MaxConcurrentHandlers controls per-connection handler dispatch.
	//   0 (default) - sequential dispatch: each message is handled to
	//                 completion before the next is read. Preserves the
	//                 historical Handler contract.
	//   >0          - concurrent dispatch bounded per connection. Raw handlers
	//                 block the reader when all slots are occupied. By default,
	//                 sm.StateMachine applies this limit separately to requests
	//                 and answers and queues excess work up to MaxQueuedHandlers.
	//                 With sm.Settings.InlineApplicationDispatch, application
	//                 requests and answers share this exact limit. Base controls
	//                 (CER/CEA, DWR/DWA, DPR/DPA) retain separate workers, but a
	//                 blocked application frame delays reads of later controls.
	//                 Shutdown can dispatch matched answers on separate workers.
	//   <0          - unbounded concurrent dispatch (not recommended for
	//                 untrusted peers).
	//
	// Why enable concurrent dispatch:
	// Sequential dispatch caps per-connection throughput at
	// 1 / handler_latency, regardless of network or CPU headroom. Real
	// handlers typically do I/O (DB lookups, auth, logging, remote calls)
	// in the 1-10ms range, which caps a connection at 100-1000 msg/s.
	// Concurrent dispatch lets independent requests proceed in parallel,
	// hiding handler latency and raising throughput to roughly
	// MaxConcurrentHandlers / handler_latency until CPU saturates.
	// Measured locally with a 1ms handler: ~810 msg/s sequential vs
	// ~39,900 msg/s with MaxConcurrentHandlers=256 (~49x).
	//
	// Concurrent callbacks can finish out of order; Diameter correlates answers
	// by Hop-by-Hop ID. Plain callbacks never wait for older callbacks on return.
	// Stateful protocol handlers may call Message.BeginDispatch to order admission;
	// release before waiting for later messages. BeginDispatch waits for earlier
	// callbacks to return, so a callback that waits for a later message on its
	// connection must not be followed by one that calls BeginDispatch while every
	// slot is taken. sm.StateMachine and peer.Manager
	// do this internally. Their wrappers must forward ServeDIAM synchronously.
	// Unwrap-only wrappers are bypassed for MessageErrorHandler; wrappers that
	// intercept it must delegate synchronously or take responsibility themselves.
	// Shared application state still needs its own synchronization.
	MaxConcurrentHandlers int

	// MaxQueuedHandlers optionally bounds the per-connection application queue
	// used by protocol-owning handlers (such as sm.StateMachine) when
	// MaxConcurrentHandlers > 0. Zero defaults to max(MaxConcurrentHandlers*4, 64).
	// When the queue is full, excess application requests are rejected with
	// DIAMETER_TOO_BUSY (3004, when Destination-Host is present per RFC 6733
	// §7.1.3) or DIAMETER_UNABLE_TO_COMPLY (5012) without stalling protocol
	// reads or watchdog/disconnect traffic. sm.Settings.InlineApplicationDispatch
	// bypasses application queues and their overload responses. MaxQueuedHandlers
	// still influences the independent control reply queue.
	MaxQueuedHandlers int

	// OnNewConnection, if non-nil, is invoked once per accepted connection
	// after the transport is fully established (TLS handshake complete, if
	// applicable) and before the read loop starts. It runs in the
	// connection's serve goroutine, so long-running work will delay message
	// processing on that connection. Use ConnAs[CloseNotifier] to detect
	// disconnection:
	//
	//	srv.OnNewConnection = func(c diam.Conn) {
	//		slog.Info("peer connected", "remote_addr", c.RemoteAddr())
	//		notifier, ok := diam.ConnAs[diam.CloseNotifier](c)
	//		if !ok {
	//			return
	//		}
	//		go func() {
	//			<-notifier.CloseNotify()
	//			slog.Info("peer disconnected", "remote_addr", c.RemoteAddr())
	//		}()
	//	}
	OnNewConnection func(Conn)

	// RenewAcceptedCER interprets a subsequent admitted base CER as a fresh
	// accepted generation when the handler implements AcceptedCERHandler and
	// RetireHandler. Reserved command-flag bits are ignored (RFC 6733 §3);
	// P and E must be clear. Default false preserves the handler's Open-state
	// CER policy. Prefer SCTP restart notifications; this policy cannot
	// distinguish a retry from a peer restart (RFC 6733 §§1.1.3, 5.6).
	RenewAcceptedCER bool

	// OnConnectionRestart runs after HandleAccept on the fresh generation, before
	// its CER. Context starts from Background; applications may rebuild values
	// here. The hook must return promptly and is invoked once per renewal.
	OnConnectionRestart func(oldConn, newConn Conn, reason RetirementReason)

	// OnShutdownConnection runs once per open connection after its active
	// handlers finish and before the transport closes. The read loop remains
	// available for a DPR/DPA exchange. The callback must honor ctx and
	// return promptly when it is canceled. A generation already retired when
	// Shutdown begins does not receive this callback.
	OnShutdownConnection func(ctx context.Context, c Conn)

	// With LogMode or Observer set, only allowlisted event fields are logged.
	// The descriptions below apply to legacy logging.
	// Logger receives synchronous records about accepted and dialed connections
	// through Conn.Logger. Error records describe recovered panics (value and stack)
	// and failures taking responsibility for malformed messages. Warn records
	// describe malformed messages (RFC 6733 §7), unhandled messages, undecodable
	// input, and accept failures Serve retries. Transport read failures other than
	// bare EOF and errors wrapping net.ErrClosed, and close failures, are Debug.
	// StateMachine logs answered unsupported requests at Info and unmatched answers
	// at Warn; protocol faults are Warn and local failures are Error.
	// A malformed-input record precedes the optional error handler. If Server
	// decides to close, it records that decision before closing. Handlers that
	// close or fail asynchronously log their own decisions before acting.
	// The error attribute retains the error value for errors.As. Connection
	// records include network, local_addr and remote_addr. Slow slog handlers
	// slow the detecting goroutine; buffering and sampling are application choices.
	// Nil uses slog.Default for each record, honoring later slog.SetDefault calls.
	// Use slog.New(slog.DiscardHandler) to discard records.
	Logger *slog.Logger

	mu        sync.Mutex
	listeners map[net.Listener]struct{}
	conns     map[*physicalConn]struct{}
	closed    bool
	stopCh    chan struct{}
}

func (srv *Server) stopSignal() <-chan struct{} {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.stopCh == nil {
		srv.stopCh = make(chan struct{})
		if srv.closed {
			close(srv.stopCh)
		}
	}
	return srv.stopCh
}

func (srv *Server) closeStopChLocked() {
	if srv.stopDials != nil {
		srv.stopDials()
	}
	if srv.stopCh == nil {
		srv.stopCh = make(chan struct{})
		close(srv.stopCh)
		return
	}
	select {
	case <-srv.stopCh:
	default:
		close(srv.stopCh)
	}
}

// ConfigureHandlerBeforeServe atomically installs a handler and chains connection
// hooks while the server is idle. It is used by opt-in connection owners.
func (srv *Server) ConfigureHandlerBeforeServe(handler Handler, onNew func(Conn), onShutdown func(context.Context, Conn)) error {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.closed || srv.runtimeInit || len(srv.listeners) != 0 || len(srv.conns) != 0 {
		return fmt.Errorf("diam: server is already serving or closed")
	}
	if srv.Handler != nil {
		return fmt.Errorf("diam: server already has a handler")
	}
	previousNew, previousShutdown := srv.OnNewConnection, srv.OnShutdownConnection
	srv.Handler = handler
	srv.pinnedDictSnapshot = transport.PinnedDictionarySnapshot(handler)
	srv.OnNewConnection = func(c Conn) {
		if previousNew != nil {
			previousNew(c)
		}
		if onNew != nil {
			onNew(c)
		}
	}
	srv.OnShutdownConnection = func(ctx context.Context, c Conn) {
		if onShutdown != nil {
			onShutdown(ctx, c)
		}
		if previousShutdown != nil {
			previousShutdown(ctx, c)
		}
	}
	return nil
}

// ErrServerClosed is returned by Server.Serve and Server.ListenAndServe(TLS)
// after a call to Server.Close.
var ErrServerClosed = fmt.Errorf("diam: Server closed")

// Close immediately closes all listeners registered with the server and
// closes accepted connections still in a transport handshake. Established
// connections and in-flight handlers continue until their read loop exits
// naturally or their underlying connection is closed by the peer. After Close,
// Server.Serve returns ErrServerClosed and no new connections are accepted.
// The error joins every failure to close a listener or a connection.
func (srv *Server) Close() (result error) {
	defer srv.observeShutdown(&result)()
	srv.mu.Lock()
	srv.closed = true
	srv.closeStopChLocked()
	listeners := make([]net.Listener, 0, len(srv.listeners))
	for l := range srv.listeners {
		listeners = append(listeners, l)
	}
	srv.listeners = nil
	handshaking := make([]*physicalConn, 0, len(srv.conns))
	for c := range srv.conns {
		c.mu.Lock()
		handshakeDone := c.current.handshakeDone
		c.mu.Unlock()
		if handshakeDone != nil {
			select {
			case <-handshakeDone:
			default:
				handshaking = append(handshaking, c)
			}
		}
	}
	srv.mu.Unlock()

	var errs []error
	for _, l := range listeners {
		if err := l.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(handshaking) > 0 {
		errs = append(errs, abortConnectionsCollect(handshaking)...)
	}
	return errors.Join(errs...)
}

const (
	shutdownWorkerLimit = 64
	abortWorkerLimit    = 32
	controlWorkerMin    = 16
)

func (srv *Server) shutdownSnapshot() (listeners []net.Listener, conns []*physicalConn, handshaking []*physicalConn) {
	srv.mu.Lock()
	srv.closed = true
	srv.closeStopChLocked()
	listeners = make([]net.Listener, 0, len(srv.listeners))
	for l := range srv.listeners {
		listeners = append(listeners, l)
	}
	srv.listeners = nil
	conns = make([]*physicalConn, 0, len(srv.conns))
	for p := range srv.conns {
		conns = append(conns, p)
		p.mu.Lock()
		p.draining = true
		c := p.current
		handshakeDone := c.handshakeDone
		c.beginDrain()
		p.mu.Unlock()
		if handshakeDone != nil {
			select {
			case <-handshakeDone:
			default:
				handshaking = append(handshaking, p)
			}
		}
	}
	srv.mu.Unlock()
	return listeners, conns, handshaking
}

// Shutdown stops accepting connections, waits for initialization and active
// handlers (while continuing to admit matched pending answers and base
// DPR/DPA/DWA), runs OnShutdownConnection for each initialized live generation,
// and closes their transports. During drainage, concurrent callbacks are bounded
// by MaxConcurrentHandlers (or 64 when negative) on a separate drain semaphore
// in reader arrival order, so drain callbacks handling pending answers or base
// DPR/DPA/DWA should return promptly without waiting on further inbound messages
// from the same connection; if all drain slots stall until ctx expires,
// remaining transports are aborted concurrently and ctx.Err is returned.
// A caller can use the hook to send a DPR before each transport closes.
// Shutdown abandons any renewal in progress and closes its physical connection.
// A retired generation does not receive the hook: after an association restart
// it cannot send a DPR to the old peer (RFC 9260 §5.2.4; RFC 6733 §5.4).
func (srv *Server) Shutdown(ctx context.Context) (result error) {
	if ctx == nil {
		return fmt.Errorf("diam: nil shutdown context")
	}
	if err := srv.initRuntime(); err != nil {
		return err
	}
	if r := srv.runtime; r != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.timeouts.Shutdown)
		defer cancel()
	}
	defer srv.observeShutdown(&result)()
	listeners, conns, handshaking := srv.shutdownSnapshot()
	var shutdownErrs []error
	for _, l := range listeners {
		if err := l.Close(); err != nil {
			shutdownErrs = append(shutdownErrs, err)
		}
	}
	// Connections still in a transport handshake have no Diameter session to drain;
	// abort them concurrently so graceful SCTP/TLS close cannot stall Shutdown.
	if len(handshaking) > 0 {
		abortConnections(handshaking, true)
	}
	if len(conns) > 0 {
		pool := resource.NewPool(shutdownWorkerLimit)
		if srv.runtime != nil {
			pool = srv.runtime.shutdown
		}
		for _, p := range conns {
			pool.Submit(func() { p.shutdownOnce.Do(func() { srv.shutdownConn(ctx, p) }) })
		}
	}
	for _, p := range conns {
		for _, done := range []<-chan struct{}{p.shutdownDone, p.done} {
			select {
			case <-done:
			case <-ctx.Done():
				abortConnections(conns, false)
				return ctx.Err()
			}
		}
		if p.shutdownErr != nil {
			shutdownErrs = append(shutdownErrs, p.shutdownErr)
		}
	}
	return errors.Join(shutdownErrs...)
}

const abortJoinGrace = 100 * time.Millisecond

func abortPool(conns []*physicalConn) *resource.Pool {
	if len(conns) > 0 && conns[0].admission != nil {
		return conns[0].admission.r.abort
	}
	return resource.NewPool(abortWorkerLimit)
}
func abortConnectionsCollect(conns []*physicalConn) []error {
	pool := abortPool(conns)
	errs := make([]error, len(conns))
	var wg sync.WaitGroup
	wg.Add(len(conns))
	for i, p := range conns {
		pool.Submit(func() {
			defer wg.Done()
			if err := p.abort(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs[i] = err
			}
		})
	}
	wg.Wait()
	return errs
}
func abortConnections(conns []*physicalConn, async bool) {
	if len(conns) == 0 {
		return
	}
	pool := abortPool(conns)
	done := make(chan struct{}, len(conns))
	for _, p := range conns {
		pool.Submit(func() { _ = p.abort(); done <- struct{}{} })
	}
	if async {
		return
	}
	timer := time.NewTimer(abortJoinGrace)
	defer timer.Stop()
	for range conns {
		select {
		case <-done:
		case <-timer.C:
			return
		}
	}
}

// A close may join a failed graceful shutdown with an already closed socket.
// Ignore it only if every cause reports an already closed transport.
func onlyClosed(err error) bool {
	if !errors.Is(err, net.ErrClosed) {
		return false
	}
	if joined, ok := errors.AsType[interface {
		error
		Unwrap() []error
	}](err); ok {
		for _, cause := range joined.Unwrap() {
			if !onlyClosed(cause) {
				return false
			}
		}
	}
	return true
}

func (srv *Server) shutdownConn(ctx context.Context, p *physicalConn) {
	defer close(p.shutdownDone)
	defer func() {
		if ctx.Err() != nil {
			if p.admission != nil {
				p.admission.r.abort.Submit(func() { _ = p.abort() })
			} else {
				_ = p.abort()
			}
			return
		}
		// The callback or another participant may already own the close.
		// Join its actual result, even if closePhysical reports net.ErrClosed.
		_ = p.closePhysical(ctx, true)
		select {
		case <-p.closeDone:
			if err := p.closeErr; err != nil && !onlyClosed(err) {
				p.shutdownErr = errors.Join(p.shutdownErr, err)
			}
		case <-ctx.Done():
		}
	}()
	p.mu.Lock()
	c, retired := p.current, p.retired
	if p.closed || c.retirement.Load() != 0 {
		p.mu.Unlock()
		return
	}
	p.mu.Unlock()
	// Wait for connection initialization (TLS handshake, HandleAccept,
	// OnNewConnection) before draining or running OnShutdownConnection.
	if c.initDone != nil {
		select {
		case <-c.initDone:
		case <-c.done:
			return
		case <-ctx.Done():
			return
		}
		if !c.initOK.Load() {
			return
		}
	}
	if retired != nil {
		select {
		case <-retired.done:
		case <-ctx.Done():
			return
		}
	}
	for {
		c.drainMu.Lock()
		active := c.active
		c.drainMu.Unlock()
		if active == 0 {
			break
		}
		select {
		case <-c.idle:
		case <-c.done:
			return
		case <-ctx.Done():
			return
		}
	}
	select {
	case <-c.done:
		return
	case <-ctx.Done():
		return
	default:
	}
	if srv.OnShutdownConnection != nil {
		func() {
			defer func() {
				if v := recover(); v != nil {
					c.logPanic(v)
					p.shutdownErr = fmt.Errorf("diam: shutdown callback panicked: %v", v)
				}
			}()
			srv.OnShutdownConnection(ctx, c.writer)
		}()
	}
}

func (srv *Server) trackConn(c *conn) bool {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.closed {
		return false
	}
	if srv.conns == nil {
		srv.conns = make(map[*physicalConn]struct{})
	}
	srv.conns[c.owner] = struct{}{}
	return true
}

func (srv *Server) untrackConn(c *conn) {
	srv.mu.Lock()
	delete(srv.conns, c.owner)
	if _, ok := srv.diagnostics[c.owner]; ok {
		delete(srv.diagnostics, c.owner)
		srv.counters.connections.Add(-1)
	}
	srv.mu.Unlock()
}

func (srv *Server) trackListener(l net.Listener, add bool) bool {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if add {
		if srv.closed {
			return false
		}
		if srv.listeners == nil {
			srv.listeners = make(map[net.Listener]struct{})
		}
		srv.listeners[l] = struct{}{}
		return true
	}
	delete(srv.listeners, l)
	return true
}

func (srv *Server) isClosed() bool {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	return srv.closed
}

// onceCloseListener wraps a net.Listener so that Close is idempotent.
// Used internally by ListenAndServe(TLS) so the defer l.Close() and
// Server.Close do not both close the underlying listener, which triggers
// file-descriptor reuse races on SCTP (see 29cbaef). Only the first Close
// reports the outcome of closing the listener; later calls return
// net.ErrClosed, as a second Close of a net listener does, so a close
// failure reaches exactly one caller.
type onceCloseListener struct {
	net.Listener
	once sync.Once
}

func (oc *onceCloseListener) Close() error {
	err := net.ErrClosed
	oc.once.Do(func() { err = oc.Listener.Close() })
	return err
}

// closeOwnedListener closes a listener ListenAndServe(TLS) opened, after
// Serve returned *err, and joins a close failure to *err. When Server.Close
// closed the listener first, Close reports net.ErrClosed here, and the
// failure, if any, was returned by Server.Close.
func closeOwnedListener(l net.Listener, err *error) {
	if closeErr := l.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
		*err = errors.Join(*err, fmt.Errorf("diam: close listener: %w", closeErr))
	}
}

// serverHandler uses the root captured at dispatch admission. Calls outside
// Server admission use the configured Handler or DefaultServeMux.
type serverHandler struct {
	srv *Server
}

func (sh serverHandler) ServeDIAM(w Conn, m *Message) {
	var handler Handler
	if m != nil && m.dispatch != nil {
		handler = m.dispatch.queue.handler
	}
	if handler == nil {
		handler = sh.srv.handler()
	}
	handler.ServeDIAM(w, m)
}

// ListenAndServe listens on the network address srv.Addr and then
// calls Serve to handle requests on incoming connections. It closes the
// listener when Serve returns; a failure to close it is joined to the error
// Serve returned.
//
// If srv.Network is blank, "tcp" is used
// If srv.Addr is blank, ":3868" is used.
func (srv *Server) ListenAndServe() (err error) {
	network := srv.Network
	if len(network) == 0 {
		network = "tcp"
	}
	addr := srv.Addr
	if len(addr) == 0 {
		addr = ":3868"
	}
	l, e := multistreamListen(network, addr, srv.SCTPPartialReliability, srv.SCTPConfig)
	if e != nil {
		return e
	}
	l = &onceCloseListener{Listener: l}
	defer closeOwnedListener(l, &err)
	return srv.Serve(l)
}

// Serve accepts incoming connections on the Listener l, creating a
// new service goroutine for each. The service goroutines read requests and
// then call srv.Handler to reply to them.
// The caller is responsible for closing l when Serve returns.
// Serve retries transient accept errors with a capped exponential backoff.
// Serve returns ErrServerClosed after srv.Close is called.
func (srv *Server) Serve(l net.Listener) error {
	return srv.serveListener(context.Background(), l, nil)
}

func (srv *Server) serveListener(ctx context.Context, l net.Listener, ep *Endpoint) error {
	if err := srv.initRuntime(); err != nil {
		return err
	}
	if r := srv.runtime; r != nil {
		if r.ctx.Err() != nil {
			return ErrRuntimeClosed
		}
		stop := context.AfterFunc(r.ctx, func() { _ = l.Close() })
		defer stop()
	}
	if !srv.trackListener(l, true) {
		return ErrServerClosed
	}
	defer srv.trackListener(l, false)
	stopCh := srv.stopSignal()
	var tempDelay time.Duration // how long to sleep on accept failure
	for {
		rw, e := l.Accept()
		if e != nil {
			if srv.runtime != nil && srv.runtime.ctx.Err() != nil {
				return ErrRuntimeClosed
			}
			if srv.isClosed() {
				return ErrServerClosed
			}
			if retryAcceptError(e) {
				if tempDelay == 0 {
					tempDelay = 5 * time.Millisecond
				} else {
					tempDelay *= 2
				}
				if max := 1 * time.Second; tempDelay > max {
					tempDelay = max
				}
				attrs := append(addrAttrs(l.Addr(), nil),
					slog.Any(logKeyError, e), slog.Duration(logKeyRetryIn, tempDelay))
				srv.logger().LogAttrs(context.Background(), slog.LevelWarn,
					"diam: accept failed; retrying", attrs...)
				timer := time.NewTimer(tempDelay)
				select {
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				case <-stopCh:
					timer.Stop()
					return ErrServerClosed
				}
				continue
			}
			// Returned, not logged: the caller decides how to report it,
			// and a listener's error already names its network and address.
			return e
		}
		tempDelay = 0
		a, err := srv.reserveAccepted(ctx, rw, ep)
		if err != nil {
			srv.rejected(err)
			_ = abortUnderlying(rw)
			if srv.isClosed() {
				return ErrServerClosed
			}
			if errors.Is(err, ErrLimitReached) || errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
				continue
			}
			return err
		}
		c, err := srv.prepareConn(rw, ep, RoleServer)
		if err != nil {
			srv.rejected(err)
			a.release()
			// A failed subscription affects only the newly accepted association.
			if raw, ok := rw.(*sctp.Conn); ok && raw != nil {
				srv.logger().Warn("diam: subscribe accepted SCTP connection; closing connection", "error", err)
				continue
			}
			return err
		}
		c.accepted = true
		if !c.attach(a) {
			srv.rejected(ErrRuntimeClosed)
			a.release()
			_ = c.owner.abortTransport()
			return ErrRuntimeClosed
		}
		if !srv.trackConn(c) {
			srv.rejected(ErrServerClosed)
			c.owner.releaseAdmission()
			_ = c.owner.abortTransport()
			return ErrServerClosed
		}
		c.registered()
		go c.serveContext(ctx)
	}
}

// ListenAndServeNetwork listens on the network & addr
// and then calls Serve with handler to handle requests
// on incoming connections.
//
// If handler is nil, DefaultServeMux is used.
//
// If dict is nil, the shared, initially base-only dict.Default is used.
// Pass an explicitly selected parser for application dictionaries.
// ListenAndServeNetwork never offers PR-SCTP when an association is set up; see
// Server.SCTPPartialReliability to opt in and for restarts.
func ListenAndServeNetwork(network, addr string, handler Handler, dp *dict.Parser) error {
	server := &Server{Network: network, Addr: addr, Handler: handler, Dict: dp}
	return server.ListenAndServe()
}

// ListenAndServe listens on the TCP network address addr
// and then calls Serve with handler to handle requests
// on incoming connections.
//
// If handler is nil, DefaultServeMux is used.
//
// If dict is nil, the shared, initially base-only dict.Default is used.
// Pass an explicitly selected parser for application dictionaries.
func ListenAndServe(addr string, handler Handler, dp *dict.Parser) error {
	return ListenAndServeNetwork("tcp", addr, handler, dp)
}

// ListenAndServeTLS listens on the network address srv.Addr and
// then calls Serve to handle requests on incoming TLS connections.
//
// Either filenames containing a certificate and matching private key
// for the server must be provided either the callback
// srv.TLSConfig.GetCertificate should be filled in advance.
// If the certificate is signed by a
// certificate authority, the certFile should be the concatenation
// of the server's certificate followed by the CA's certificate.
//
// It closes the listener when Serve returns; a failure to close it is joined
// to the error Serve returned.
//
// If srv.Network is blank, "tcp" is used
// If srv.Addr is blank, ":5868" is used (RFC 6733 §2.1, Verified Erratum 3997).
func (srv *Server) ListenAndServeTLS(certFile, keyFile string) (err error) {
	if isSCTPNetwork(srv.Network) {
		return ErrTLSOverSCTPUnsupported
	}
	network := srv.Network
	if len(network) == 0 {
		network = "tcp"
	}
	addr := defaultTransportAddress(srv.Addr, true)
	var config *tls.Config
	if srv.TLSConfig == nil {
		config = new(tls.Config)
	} else {
		config = TLSConfigClone(srv.TLSConfig)
	}
	if config.GetCertificate == nil {
		config.Certificates = make([]tls.Certificate, 1)
		config.Certificates[0], err = tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return err
		}
	}
	conn, err := net.Listen(network, addr)
	if err != nil {
		return err
	}
	tlsListener := tls.NewListener(conn, config)
	tlsListener = &onceCloseListener{Listener: tlsListener}
	defer closeOwnedListener(tlsListener, &err)
	return srv.Serve(tlsListener)
}

// ListenAndServeNetworkTLS acts identically to ListenAndServeNetwork, except that it
// expects SSL connections. Additionally, files containing a certificate and
// matching private key for the server must be provided. If the certificate
// is signed by a certificate authority, the certFile should be the concatenation
// of the server's certificate followed by the CA's certificate.
//
// One can use generate_cert.go in crypto/tls to generate cert.pem and key.pem.
// ListenAndServeNetworkTLS rejects SCTP with ErrTLSOverSCTPUnsupported.
func ListenAndServeNetworkTLS(network, addr string, certFile string, keyFile string, handler Handler, dp *dict.Parser) error {
	server := &Server{Network: network, Addr: addr, Handler: handler, Dict: dp}
	return server.ListenAndServeTLS(certFile, keyFile)
}

// ListenAndServeTLS acts identically to ListenAndServe, except that it
// expects SSL connections. Additionally, files containing a certificate and
// matching private key for the server must be provided. If the certificate
// is signed by a certificate authority, the certFile should be the concatenation
// of the server's certificate followed by the CA's certificate.
//
// One can use generate_cert.go in crypto/tls to generate cert.pem and key.pem.
func ListenAndServeTLS(addr string, certFile string, keyFile string, handler Handler, dp *dict.Parser) error {
	return ListenAndServeNetworkTLS("tcp", addr, certFile, keyFile, handler, dp)
}
