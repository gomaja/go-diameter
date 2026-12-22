package observe

import (
	"sync"
	"sync/atomic"
)

// Dispatcher starts one worker on first use. Close seals the FIFO and lets
// that worker drain it asynchronously, even when called by the callback.
type Dispatcher[T any] struct {
	mu              sync.Mutex
	queue           chan T
	closed          bool
	Drops, Failures atomic.Uint64
	pending         atomic.Uint64
}

func (d *Dispatcher[T]) Emit(o interface{ Observe(T) }, e T, dropped func(uint64) T) {
	if o == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	if d.queue == nil {
		d.queue = make(chan T, 4096)
		go d.run(o, dropped)
	}
	select {
	case d.queue <- e:
	default:
		d.Drops.Add(1)
		d.pending.Add(1)
	}
}

func (d *Dispatcher[T]) run(o interface{ Observe(T) }, dropped func(uint64) T) {
	deliver := func(e T) {
		defer func() {
			if recover() != nil {
				d.Failures.Add(1)
			}
		}()
		o.Observe(e)
	}
	for e := range d.queue {
		deliver(e)
		if n := d.pending.Swap(0); n != 0 {
			deliver(dropped(n))
		}
	}
	if n := d.pending.Swap(0); n != 0 {
		deliver(dropped(n))
	}
}
func (d *Dispatcher[T]) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closed && d.queue != nil {
		close(d.queue)
	}
	d.closed = true
}

// Sink connects a child server directly to its owner's asynchronous FIFO.
type Sink[T any] struct {
	Enqueue  func(T)
	Identity any
}

func (s Sink[T]) Observe(e T)           { s.Enqueue(e) }
func (s Sink[T]) ObserverIdentity() any { return s.Identity }
