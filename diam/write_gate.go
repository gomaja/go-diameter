package diam

import (
	"context"
	"os"
	"sync"
	"time"

	"github.com/gomaja/go-diameter/diam/internal/resource"
)

// writeGate owns one whole transport write with strict FIFO waiter handoff.
// Its state transition can be made under the request tracker's Closing lock
// without holding either lock over I/O.
type writeGate struct {
	stats      *serverCounters
	controller *resource.Controller
	mu         sync.Mutex
	held       bool
	head       *writeWaiter
	tail       *writeWaiter
}

type writeWaiter struct {
	prev, next *writeWaiter
	granted    chan struct{}
	enqueued   bool
	req        *RequestWrite
	check      func() error
	ticket     *pendingTicket
	err        error
}

func (g *writeGate) enqueueLocked(w *writeWaiter) {
	w.prev = g.tail
	w.next = nil
	if g.tail != nil {
		g.tail.next = w
	} else {
		g.head = w
	}
	g.tail = w
	w.enqueued = true
	if g.stats != nil {
		g.stats.waiters.Add(1)
	}
}

func (g *writeGate) removeLocked(w *writeWaiter) {
	if !w.enqueued {
		return
	}
	if w.prev != nil {
		w.prev.next = w.next
	} else {
		g.head = w.next
	}
	if w.next != nil {
		w.next.prev = w.prev
	} else {
		g.tail = w.prev
	}
	w.prev = nil
	w.next = nil
	w.enqueued = false
	if g.stats != nil {
		g.stats.waiters.Add(-1)
	}
}

func (g *writeGate) tryAcquire(r *RequestWrite, check func() error) (bool, *pendingTicket, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.held || g.head != nil {
		return false, nil, nil
	}
	if check != nil {
		if err := check(); err != nil {
			return false, nil, err
		}
	}
	if r != nil {
		ticket, err := r.admitTicket(func() { g.held = true })
		if err != nil {
			return false, nil, err
		}
		return true, ticket, nil
	}
	g.held = true
	return true, nil, nil
}

// lockContext acquires the write gate in FIFO order while observing caller
// cancellation, the single absolute write deadline, generation closure/fence,
// logical Closing, and request completion.
func (g *writeGate) lockContext(
	ctx context.Context,
	deadline time.Time,
	fromTimeout bool,
	fenceCh <-chan struct{},
	r *RequestWrite,
	check func() error,
) (*pendingTicket, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return nil, gateDeadlineError(ctx, fromTimeout)
	}
	if check != nil {
		if err := check(); err != nil {
			return nil, err
		}
	}

	var closing, completed <-chan struct{}
	if r != nil {
		closing, completed = r.closingDone(), r.done
	}
	if g.controller != nil {
		wait := ctx
		if wait == nil {
			wait = context.Background()
		}
		if !deadline.IsZero() {
			var cancel context.CancelFunc
			wait, cancel = context.WithDeadline(wait, deadline)
			defer cancel()
		}
		if r != nil && !r.control && !r.dpr && !r.managed {
			release, err := r.reservePending(g.controller, wait, fenceCh, closing)
			if err != nil {
				return nil, gateAdmissionError(ctx, fromTimeout, check, closing, completed, err)
			}
			defer release()
		}
		if ok, ticket, err := g.tryAcquire(r, check); ok || err != nil {
			return ticket, err
		}
		permit, err := g.controller.AcquireUntil(wait, fenceCh, closing, completed, resource.Waiters, 1, resource.Policy)
		if err != nil {
			return nil, gateAdmissionError(ctx, fromTimeout, check, closing, completed, err)
		}
		defer permit.Release()
	}
	g.mu.Lock()
	if !g.held && g.head == nil {
		if check != nil {
			if err := check(); err != nil {
				g.mu.Unlock()
				return nil, err
			}
		}
		if r != nil {
			ticket, err := r.admitTicket(func() { g.held = true })
			g.mu.Unlock()
			return ticket, err
		}
		g.held = true
		g.mu.Unlock()
		return nil, nil
	}
	w := &writeWaiter{
		granted: make(chan struct{}),
		req:     r,
		check:   check,
	}
	g.enqueueLocked(w)
	g.mu.Unlock()

	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	var timer *time.Timer
	var timerCh <-chan time.Time
	if !deadline.IsZero() {
		wait := time.Until(deadline)
		if wait <= 0 {
			if err := g.cancelWaiter(w); err != nil {
				return nil, err
			}
			return nil, gateDeadlineError(ctx, fromTimeout)
		}
		timer = time.NewTimer(wait)
		defer timer.Stop()
		timerCh = timer.C
	}

	var cancelErr error
	select {
	case <-w.granted:
		if w.err != nil {
			return nil, w.err
		}
		// Recheck post-handoff cancellation/deadline/fence deterministically.
		if check != nil {
			if err := check(); err != nil {
				cancelErr = err
			}
		}
		if cancelErr == nil && ctx != nil {
			if err := ctx.Err(); err != nil {
				cancelErr = err
			}
		}
		if cancelErr == nil && !deadline.IsZero() && !time.Now().Before(deadline) {
			cancelErr = gateDeadlineError(ctx, fromTimeout)
		}
		if cancelErr != nil {
			if w.ticket != nil {
				w.ticket.finish(NotSent)
			}
			g.unlock()
			return nil, cancelErr
		}
		return w.ticket, nil
	case <-ctxDone:
		cancelErr = ctx.Err()
	case <-timerCh:
		cancelErr = gateDeadlineError(ctx, fromTimeout)
	case <-fenceCh:
		if check != nil {
			cancelErr = check()
		}
		if cancelErr == nil {
			cancelErr = ErrConnectionRetired
		}
	case <-closing:
		cancelErr = ErrConnectionClosing
	case <-completed:
		cancelErr = ErrRequestCompleted
	}

	if handedOffErr := g.cancelWaiter(w); handedOffErr != nil && cancelErr == nil {
		cancelErr = handedOffErr
	}
	return nil, cancelErr
}

// cancelWaiter removes w from the queue if still waiting, or cleanly rolls back
// and hands off ownership if unlock() already popped w.
func (g *writeGate) cancelWaiter(w *writeWaiter) error {
	g.mu.Lock()
	if w.enqueued {
		g.removeLocked(w)
		g.mu.Unlock()
		return nil
	}
	g.mu.Unlock()
	<-w.granted
	if w.err != nil {
		return w.err
	}
	if w.ticket != nil {
		w.ticket.finish(NotSent)
	}
	g.unlock()
	return nil
}

func gateAdmissionError(ctx context.Context, fromTimeout bool, check func() error, closing, completed <-chan struct{}, err error) error {
	if check != nil {
		if e := check(); e != nil {
			return e
		}
	}
	select {
	case <-closing:
		return ErrConnectionClosing
	case <-completed:
		return ErrRequestCompleted
	default:
	}
	if err == context.DeadlineExceeded {
		return gateDeadlineError(ctx, fromTimeout)
	}
	return err
}
func gateDeadlineError(ctx context.Context, fromTimeout bool) error {
	if !fromTimeout && ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		return context.DeadlineExceeded
	}
	return os.ErrDeadlineExceeded
}

func (g *writeGate) lockUntil(until time.Time) bool {
	_, err := g.lockContext(context.Background(), until, true, nil, nil, nil)
	return err == nil
}

func (g *writeGate) unlock() {
	g.mu.Lock()
	for g.head != nil {
		w := g.head
		g.removeLocked(w)
		if w.check != nil {
			if err := w.check(); err != nil {
				w.err = err
				close(w.granted)
				continue
			}
		}
		if w.req != nil {
			ticket, err := w.req.admitTicket(func() {})
			if err != nil {
				w.err = err
				close(w.granted)
				continue
			}
			w.ticket = ticket
		}
		// Hand ownership directly to w with g.held remaining true.
		close(w.granted)
		g.mu.Unlock()
		return
	}
	g.held = false
	g.mu.Unlock()
}
