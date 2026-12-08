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
