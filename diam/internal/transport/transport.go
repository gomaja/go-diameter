// Package transport shares native connection lifecycle signals inside diam.
package transport

import (
	"context"
	"time"

	"github.com/gomaja/go-diameter/diam/dict"
)

// Signal exposes a read signal through an unexported method. Embedding it does
// not add an exported method to the handler-visible connection.
type Signal func() <-chan struct{}

func (s Signal) readDone() <-chan struct{} {
	if s == nil {
		return nil
	}
	return s()
}

// ReadDone discovers the native read signal at this connection layer. Wrappers
// decide which capabilities they intercept before unwrapping to another layer.
func ReadDone(c any) (<-chan struct{}, bool) {
	n, ok := c.(interface{ readDone() <-chan struct{} })
	if !ok {
		return nil, false
	}
	done := n.readDone()
	return done, done != nil
}

// OrderedEOFSignal exposes an ordered end-of-input signal that closes only
// after the transport read loop has ended AND every message decoded before EOF
// has released its BeginDispatch admission barrier (without waiting for
// unrelated slow application callbacks). Embedding it does not add an exported
// method to the handler-visible connection.
type OrderedEOFSignal func() <-chan struct{}

func (s OrderedEOFSignal) orderedEOF() <-chan struct{} {
	if s == nil {
		return nil
	}
	return s()
}

// OrderedEOF discovers the native ordered-EOF signal at this connection layer.
func OrderedEOF(c any) (<-chan struct{}, bool) {
	n, ok := c.(interface{ orderedEOF() <-chan struct{} })
	if !ok {
		return nil, false
	}
	done := n.orderedEOF()
	return done, done != nil
}

// LocalCloseSignal exposes a signal closed exclusively on explicit local
// closure, abort, or generation retirement (not remote read EOF). Embedding it
// does not add an exported method to the handler-visible connection.
type LocalCloseSignal func() <-chan struct{}

func (s LocalCloseSignal) localClosed() <-chan struct{} {
	if s == nil {
		return nil
	}
	return s()
}

// LocalClosed discovers the native explicit-local-close signal at this
// connection layer.
func LocalClosed(c any) (<-chan struct{}, bool) {
	n, ok := c.(interface{ localClosed() <-chan struct{} })
	if !ok {
		return nil, false
	}
	done := n.localClosed()
	return done, done != nil
}

// WorkTracker allows a protocol-owning handler (such as sm.StateMachine) to
// attach asynchronously queued application callbacks to the native connection's
// dispatch/shutdown accounting without blocking the connection read loop.
type WorkTracker func() (func(), bool)

func (w WorkTracker) trackWork() (func(), bool) {
	if w == nil {
		return nil, false
	}
	return w()
}

// TrackWork registers one asynchronous callback on c's dispatch wait group at
// this connection layer. The returned done function MUST be called exactly once
// when ok is true.
func TrackWork(c any) (func(), bool) {
	if t, ok := c.(interface{ trackWork() (func(), bool) }); ok {
		return t.trackWork()
	}
	return nil, false
}

// DispatchLimits exposes Server.MaxConcurrentHandlers and
// Server.MaxQueuedHandlers to protocol-owning handlers through an unexported
// method.
type DispatchLimits func() (maxConcurrent, maxQueued int)

func (d DispatchLimits) dispatchLimits() (int, int) {
	if d == nil {
		return 0, 0
	}
	return d()
}

// ConnectionDispatchLimits discovers the server concurrency and queue limits
// configured for c's connection generation.
func ConnectionDispatchLimits(c any) (maxConcurrent, maxQueued int, ok bool) {
	if d, found := c.(interface{ dispatchLimits() (int, int) }); found {
		maxC, maxQ := d.dispatchLimits()
		return maxC, maxQ, true
	}
	return 0, 0, false
}

// ProtocolControlMarker reserves separate server capacity for base controls.
// The zero value leaves application execution to the protocol handler's queues.
type ProtocolControlMarker struct {
	inlineApplicationDispatch bool
}

// NewProtocolControlMarker captures the application dispatch policy.
func NewProtocolControlMarker(inline bool) ProtocolControlMarker {
	return ProtocolControlMarker{inlineApplicationDispatch: inline}
}

func (m ProtocolControlMarker) protocolControlDispatch() bool {
	return m.inlineApplicationDispatch
}

// ProtocolDispatch reports whether this handler layer owns protocol controls
// and whether its application callbacks occupy server workers directly.
func ProtocolDispatch(h any) (controls, inline bool) {
	m, ok := h.(interface{ protocolControlDispatch() bool })
	if !ok {
		return false, false
	}
	return true, m.protocolControlDispatch()
}

// WriteCloseDefer defers automatic byte-stream closure on write failure until
// the matching Release call runs. Embedding it does not add an exported method
// to the handler-visible connection.
type WriteCloseDefer struct {
	enter func()
	exit  func()
}

// NewWriteCloseDefer binds enter and exit callbacks once per connection.
func NewWriteCloseDefer(enter, exit func()) WriteCloseDefer {
	return WriteCloseDefer{enter: enter, exit: exit}
}

func (d WriteCloseDefer) writeCloseDefer() (func(), func()) {
	return d.enter, d.exit
}

// WriteCloseGuard ends a deferred byte-stream write-close scope at most once.
type WriteCloseGuard struct {
	exit func()
}

// Release ends the deferred write-close scope and closes the connection if a
// byte-stream write failed while no other scope remained active.
func (g *WriteCloseGuard) Release() {
	if g.exit != nil {
		exit := g.exit
		g.exit = nil
		exit()
	}
}

// DeferWriteClose enters a deferred byte-stream write-close scope at this
// connection layer. Callers that log, release protocol state, or publish
// observers before closing a failed write defer Release on the returned guard.
func DeferWriteClose(c any) (WriteCloseGuard, bool) {
	d, ok := c.(interface{ writeCloseDefer() (func(), func()) })
	if !ok {
		return WriteCloseGuard{}, false
	}
	enter, exit := d.writeCloseDefer()
	if enter == nil || exit == nil {
		return WriteCloseGuard{}, false
	}
	enter()
	return WriteCloseGuard{exit: exit}, true
}

// Aborter exposes native transport abort without adding an exported method to
// diam.Conn.
type Aborter func() error

func (a Aborter) abortConn() error {
	if a == nil {
		return nil
	}
	return a()
}

// Abort immediately tears down the native transport at this connection layer if
// supported, bypassing graceful SCTP shutdown or blocking TLS close waits.
func Abort(c any) (error, bool) {
	a, ok := c.(interface{ abortConn() error })
	if !ok {
		return nil, false
	}
	return a.abortConn(), true
}

// TransportDeadlineWriter writes a serialized Diameter frame while applying an
// explicit manager-owned write deadline distinct from caller context deadlines.
// Embedding it does not add an exported method to diam.Conn.
type TransportDeadlineWriter func(ctx context.Context, b []byte, stream uint, explicitStream bool, deadline time.Time) (int, error)

func (w TransportDeadlineWriter) writeWithTransportDeadline(ctx context.Context, b []byte, stream uint, explicitStream bool, deadline time.Time) (int, error) {
	if w == nil {
		return 0, nil
	}
	return w(ctx, b, stream, explicitStream, deadline)
}

// WriteWithTransportDeadline writes b through the native manager-owned deadline
// hook at this connection layer when supported.
func WriteWithTransportDeadline(c any, ctx context.Context, b []byte, stream uint, explicitStream bool, deadline time.Time) (int, error, bool) {
	w, ok := c.(interface {
		writeWithTransportDeadline(context.Context, []byte, uint, bool, time.Time) (int, error)
	})
	if !ok {
		return 0, nil, false
	}
	n, err := w.writeWithTransportDeadline(ctx, b, stream, explicitStream, deadline)
	return n, err, true
}

// DictionarySnapshot exposes a handler-pinned immutable dictionary snapshot so
// diam.Server decodes incoming messages against the exact snapshot captured at
// handler construction.
type DictionarySnapshot func() *dict.Snapshot

func (d DictionarySnapshot) pinnedDictionarySnapshot() *dict.Snapshot {
	if d == nil {
		return nil
	}
	return d()
}

// PinnedDictionarySnapshot discovers a pinned immutable dictionary snapshot at
// this handler layer, if any.
func PinnedDictionarySnapshot(h any) *dict.Snapshot {
	p, ok := h.(interface{ pinnedDictionarySnapshot() *dict.Snapshot })
	if !ok {
		return nil
	}
	return p.pinnedDictionarySnapshot()
}
