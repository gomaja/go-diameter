// Package resource accounts for shared, finite runtime budgets.
package resource

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

const (
	Connections     = "connections"
	Handshakes      = "handshakes"
	Unauthenticated = "unauthenticated"
	Handlers        = "handlers"
	QueuedHandlers  = "queued_handlers"
	Pending         = "pending_requests"
	Waiters         = "write_waiters"
	Buffered        = "buffered_bytes"
	Queued          = "queued_bytes"
)

var ErrLimitReached = errors.New("diam: resource limit reached")
var ErrClosed = errors.New("diam: runtime closed")

type LimitError struct {
	Resource       string
	Limit, Current int64
}

func (e *LimitError) Error() string {
	return fmt.Sprintf("%v: %s (%d/%d)", ErrLimitReached, e.Resource, e.Current, e.Limit)
}
func (*LimitError) Unwrap() error { return ErrLimitReached }

type budget struct {
	limit    int64
	used     atomic.Int64
	rejected atomic.Uint64
	mu       sync.Mutex
	changed  chan struct{}
}
type Controller struct {
	budgets map[string]*budget
	done    chan struct{}
	once    sync.Once
	reject  bool
}

func New(limits map[string]int64, reject bool) *Controller {
	c := &Controller{budgets: make(map[string]*budget), done: make(chan struct{}), reject: reject}
	for name, n := range limits {
		c.budgets[name] = &budget{limit: n}
	}
	return c
}
func (c *Controller) Close()                { c.once.Do(func() { close(c.done) }) }
func (c *Controller) Done() <-chan struct{} { return c.done }
func (c *Controller) Used(k string) int64   { return c.budgets[k].used.Load() }
func (c *Controller) Rejections() map[string]uint64 {
	out := make(map[string]uint64, len(c.budgets))
	for name, b := range c.budgets {
		out[name] = b.rejected.Load()
	}
	return out
}

type Permit struct {
	local, total *atomic.Int64
	b            *budget
	n            int64
	released     atomic.Bool
}

// Account mirrors this reservation in its connection and server gauges.
// Call once before handing the permit to another goroutine.
func (p *Permit) Account(local, total *atomic.Int64) {
	if p == nil {
		return
	}
	p.local, p.total = local, total
	local.Add(p.n)
	total.Add(p.n)
}

func (p *Permit) Release() {
	if p == nil || !p.released.CompareAndSwap(false, true) {
		return
	}
	if p.local != nil {
		p.local.Add(-p.n)
		p.total.Add(-p.n)
	}
	b := p.b
	b.mu.Lock()
	b.used.Add(-p.n)
	if b.changed != nil {
		close(b.changed)
		b.changed = nil
	}
	b.mu.Unlock()
}

type Mode uint8

const (
	Policy Mode = iota
	Try         // Probe capacity without recording a rejection.
	Reject
	Wait // Wait for capacity regardless of controller reject policy.
)

func (c *Controller) Acquire(ctx context.Context, stop <-chan struct{}, k string, n int64, mode Mode) (*Permit, error) {
	return c.AcquireUntil(ctx, stop, nil, nil, k, n, mode)
}

func (c *Controller) AcquireUntil(ctx context.Context, stop, closing, completed <-chan struct{}, k string, n int64, mode Mode) (*Permit, error) {
	if c == nil || n == 0 {
		return nil, nil
	}
	b := c.budgets[k]
	if b == nil || n < 0 {
		return nil, fmt.Errorf("invalid reservation %s: %d", k, n)
	}
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-stop:
			return nil, context.Canceled
		case <-closing:
			return nil, context.Canceled
		case <-completed:
			return nil, context.Canceled
		case <-c.done:
			return nil, ErrClosed
		default:
		}
		b.mu.Lock()
		select {
		case <-c.done:
			b.mu.Unlock()
			return nil, ErrClosed
		default:
		}
		used := b.used.Load()
		if n <= b.limit-used {
			b.used.Add(n)
			b.mu.Unlock()
			return &Permit{b: b, n: n}, nil
		}
		if n > b.limit || mode == Try || mode == Reject || mode == Policy && c.reject {
			if mode != Try {
				b.rejected.Add(1)
			}
			b.mu.Unlock()
			return nil, &LimitError{k, b.limit, used}
		}
		if b.changed == nil {
			b.changed = make(chan struct{})
		}
		changed := b.changed
		b.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-stop:
			return nil, context.Canceled
		case <-closing:
			return nil, context.Canceled
		case <-completed:
			return nil, context.Canceled
		case <-c.done:
			return nil, ErrClosed
		case <-changed:
		}
	}
}

// Pool starts at most limit workers across all batches. Idle workers exit.
type Pool struct {
	mu             sync.Mutex
	limit, running int
	jobs           []func()
}

func NewPool(limit int) *Pool { return &Pool{limit: max(1, limit)} }
func (p *Pool) Submit(job func()) {
	p.mu.Lock()
	p.jobs = append(p.jobs, job)
	if p.running < p.limit {
		p.running++
		go p.run()
	}
	p.mu.Unlock()
}
func (p *Pool) run() {
	for {
		p.mu.Lock()
		if len(p.jobs) == 0 {
			p.jobs = nil
			p.running--
			p.mu.Unlock()
			return
		}
		job := p.jobs[0]
		p.jobs[0] = nil
		p.jobs = p.jobs[1:]
		if len(p.jobs) == 0 {
			p.jobs = nil
		}
		p.mu.Unlock()
		job()
	}
}

// Work transfers ownership from a queue slot to an active handler. Protocol
// executors must never wait while holding their admission locks.
type Work struct {
	c                   *Controller
	slot, bytes, active *Permit
}

func (c *Controller) Admit(ctx context.Context, stop <-chan struct{}, size int64, localFull, locked bool) (*Work, error) {
	return c.AdmitUntil(ctx, stop, nil, size, localFull, locked)
}

func (c *Controller) AdmitUntil(ctx context.Context, stop, interrupt <-chan struct{}, size int64, localFull, locked bool) (*Work, error) {
	if c == nil {
		return nil, nil
	}
	if c.reject && localFull && !locked {
		// A native reader cannot park on its per-connection semaphore in reject mode.
		b := c.budgets[Handlers]
		b.rejected.Add(1)
		return nil, &LimitError{Resource: Handlers, Limit: b.limit, Current: b.used.Load()}
	}
	w := &Work{c: c}
	if !localFull {
		mode := Try
		if c.reject {
			mode = Reject
		}
		p, err := c.AcquireUntil(ctx, stop, interrupt, nil, Handlers, 1, mode)
		if err == nil {
			w.active = p
			return w, nil
		}
		if c.reject || !errors.Is(err, ErrLimitReached) {
			return nil, err
		}
	}
	mode := Policy
	if locked {
		mode = Reject
	}
	var err error
	w.slot, err = c.AcquireUntil(ctx, stop, interrupt, nil, QueuedHandlers, 1, mode)
	if err != nil {
		return nil, err
	}
	w.bytes, err = c.AcquireUntil(ctx, stop, interrupt, nil, Queued, size, mode)
	if err != nil {
		w.Release()
		return nil, err
	}
	return w, nil
}
func (w *Work) Start(stop <-chan struct{}) error {
	return w.StartUntil(stop, nil)
}
func (w *Work) StartUntil(stop, interrupt <-chan struct{}) error {
	if w == nil || w.active != nil {
		return nil
	}
	var err error
	w.active, err = w.c.AcquireUntil(context.Background(), stop, interrupt, nil, Handlers, 1, Wait)
	w.slot.Release()
	w.bytes.Release()
	return err
}
func (w *Work) Release() {
	if w != nil {
		w.slot.Release()
		w.bytes.Release()
		w.active.Release()
	}
}

// RejectIfFull checks an immediate-rejection policy without taking a slot.
// A successful preflight still requires Acquire before publishing work.
func (c *Controller) RejectIfFull(k string) error {
	if c == nil || !c.reject {
		return nil
	}
	b := c.budgets[k]
	if used := b.used.Load(); used >= b.limit {
		b.rejected.Add(1)
		return &LimitError{k, b.limit, used}
	}
	return nil
}
