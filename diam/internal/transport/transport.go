// Package transport shares native connection lifecycle signals inside diam.
package transport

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

// ProtocolControlMarker marks a protocol-owning handler (such as sm.StateMachine
// or peer.Manager) so diam.Server routes base control messages (CER/CEA/DWR/DWA/
// DPR/DPA) onto a dedicated control lane and separates protocol admission from
// application handler execution so saturated application workers cannot starve
// protocol traffic or answers.
type ProtocolControlMarker struct{}

func (ProtocolControlMarker) protocolControlDispatch() {}

// HasProtocolControlDispatch reports whether h opts into protocol-priority
// dispatch for base controls and matched pending answers.
func HasProtocolControlDispatch(h any) bool {
	_, ok := h.(interface{ protocolControlDispatch() })
	return ok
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
