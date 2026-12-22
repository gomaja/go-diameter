// Package executor runs bounded FIFO work queues with no idle workers.
package executor

import "sync"

type Status uint8

const (
	Admitted Status = iota
	Full
	Closed
)

// Hooks are optional. Admit runs under the queue lock and must not block.
// It can attach a resource reservation (including queued bytes) to the item.
// Release runs once outside the lock after execution, cancellation or discard.
// Panic handles a recovered panic. Without it a panic propagates normally.
type Hooks[T any] struct {
	Admit   func(item T, queued bool) (T, bool)
	Release func(T)
	Panic   func(T, any)
}

type Executor[T any] struct {
	mu                sync.Mutex
	workers, capacity int
	running, reserved int
	ring              []T
	head, count       int
	closed, stopped   bool
	run               func(T)
	hooks             Hooks[T]
}

func New[T any](workers, capacity int, run func(T), hooks Hooks[T]) *Executor[T] {
	if workers <= 0 || capacity < 0 || run == nil {
		panic("executor: invalid configuration")
	}
	return &Executor[T]{workers: workers, capacity: capacity, run: run, hooks: hooks}
}

func (e *Executor[T]) Limits() (workers, capacity int) { return e.workers, e.capacity }

func (e *Executor[T]) Stats() (running, queued int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.running, e.count
}

func (e *Executor[T]) admitLocked(item T) (T, Status) {
	if e.closed {
		return item, Closed
	}
	// Reservations consume idle worker slots first, then free ring slots.
	freeWorkers := e.workers - e.running
	if e.reserved-freeWorkers >= e.capacity-e.count {
		return item, Full
	}
	if e.hooks.Admit != nil {
		var ok bool
		item, ok = e.hooks.Admit(item, e.reserved >= freeWorkers)
		if !ok {
			return item, Full
		}
	}
	return item, Admitted
}

func (e *Executor[T]) Submit(item T) Status {
	_, status := e.SubmitWithResult(item)
	return status
}

// SubmitWithResult returns the item on rejection so callers can inspect
// details recorded by Admit after the queue lock is released.
func (e *Executor[T]) SubmitWithResult(item T) (T, Status) {
	e.mu.Lock()
	defer e.mu.Unlock()
	item, status := e.admitLocked(item)
	if status == Admitted {
		e.pushLocked(item)
		var zero T
		return zero, status
	}
	return item, status
}

// Reserve checks capacity before the caller consumes external ownership.
// Each successful reservation must be committed or cancelled exactly once.
// FIFO order is determined at commit, not reservation.
func (e *Executor[T]) Reserve(item T) (T, Status) {
	e.mu.Lock()
	defer e.mu.Unlock()
	item, status := e.admitLocked(item)
	if status == Admitted {
		e.reserved++
	}
	return item, status
}

func (e *Executor[T]) Cancel(item T) { e.resolve(item, false) }
func (e *Executor[T]) Commit(item T) { e.resolve(item, true) }

func (e *Executor[T]) resolve(item T, commit bool) {
	e.mu.Lock()
	if e.reserved == 0 {
		e.mu.Unlock()
		panic("executor: no reservation")
	}
	e.reserved--
	run := commit && !e.stopped
	if run {
		e.pushLocked(item)
	}
	e.mu.Unlock()
	if !run && e.hooks.Release != nil {
		e.hooks.Release(item)
	}
}

func (e *Executor[T]) pushLocked(item T) {
	if e.running < e.workers {
		e.running++
		go e.worker(item)
		return
	}
	if e.count == len(e.ring) {
		next := make([]T, min(max(len(e.ring)*2, 8), e.capacity))
		n := copy(next, e.ring[e.head:])
		copy(next[n:], e.ring[:e.head])
		e.ring, e.head = next, 0
	}
	e.ring[(e.head+e.count)%len(e.ring)] = item
	e.count++
}

func (e *Executor[T]) popLocked() T {
	item := e.ring[e.head]
	var zero T
	e.ring[e.head] = zero
	e.head = (e.head + 1) % len(e.ring)
	e.count--
	return item
}

// Drain seals admission and lets workers finish all accepted work, including
// outstanding reservations. Neither shutdown mode waits for active callbacks.
func (e *Executor[T]) Drain() {
	e.mu.Lock()
	e.closed = true
	e.mu.Unlock()
}

// Stop discards queued work in FIFO order. Later commits are discarded too.
func (e *Executor[T]) Stop() []T {
	e.mu.Lock()
	e.closed, e.stopped = true, true
	dropped := make([]T, e.count)
	for i := range dropped {
		dropped[i] = e.popLocked()
	}
	e.ring, e.head = nil, 0
	e.mu.Unlock()
	if e.hooks.Release != nil {
		for _, item := range dropped {
			e.hooks.Release(item)
		}
	}
	return dropped
}

func (e *Executor[T]) execute(item T) {
	if e.hooks.Release != nil {
		defer e.hooks.Release(item)
	}
	if e.hooks.Panic != nil {
		defer func() {
			if v := recover(); v != nil {
				e.hooks.Panic(item, v)
			}
		}()
	}
	e.run(item)
}

func (e *Executor[T]) next() (T, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.count == 0 {
		e.running--
		var zero T
		return zero, false
	}
	return e.popLocked(), true
}

func (e *Executor[T]) worker(item T) {
	active := true
	defer func() {
		// runtime.Goexit also runs defers. Transfer this slot to a replacement
		// if the callback exited without returning to the loop.
		if active {
			if next, ok := e.next(); ok {
				go e.worker(next)
			}
		}
	}()
	for active {
		e.execute(item)
		item, active = e.next()
	}
}
