package resource

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestPermitContention(t *testing.T) {
	for _, k := range []string{Connections, Handshakes, Unauthenticated, Handlers, QueuedHandlers, Pending, Waiters, Buffered, Queued} {
		t.Run(k, func(t *testing.T) {
			c := New(map[string]int64{k: 7}, true)
			p, err := c.Acquire(t.Context(), nil, k, 7, Policy)
			if err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			for range 100 {
				wg.Go(func() {
					_, err := c.Acquire(t.Context(), nil, k, 1, Policy)
					var le *LimitError
					if !errors.As(err, &le) || !errors.Is(err, ErrLimitReached) || le.Current != 7 || le.Limit != 7 || le.Resource != k {
						t.Errorf("rejection %v", err)
					}
				})
			}
			wg.Wait()
			for range 100 {
				wg.Go(p.Release)
			}
			wg.Wait()
			if c.Used(k) != 0 || c.Rejections()[k] != 100 {
				t.Fatal(c.Used(k), c.Rejections())
			}
		})
	}
}
func TestWaitCancellationAndWake(t *testing.T) {
	c := New(map[string]int64{Buffered: 4}, false)
	if _, err := c.Acquire(t.Context(), nil, Buffered, 5, Policy); !errors.Is(err, ErrLimitReached) {
		t.Fatal(err)
	}
	p, err := c.Acquire(t.Context(), nil, Buffered, 4, Policy)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if _, err := c.Acquire(ctx, nil, Buffered, 1, Policy); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	acquire := func() { q, err := c.Acquire(t.Context(), nil, Buffered, 4, Policy); q.Release(); result <- err }
	go acquire()
	p.Release()
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	p, err = c.Acquire(t.Context(), nil, Buffered, 4, Policy)
	if err != nil {
		t.Fatal(err)
	}
	go acquire()
	c.Close()
	c.Close()
	if err := <-result; !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	p.Release()
	if c.Used(Buffered) != 0 {
		t.Fatal("leaked bytes")
	}
}
func TestQueueRollback(t *testing.T) {
	c := New(map[string]int64{Handlers: 1, QueuedHandlers: 1, Queued: 20}, false)
	w, err := c.Admit(t.Context(), nil, 20, false, true)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Release()
	if _, err = c.Admit(t.Context(), nil, 21, false, true); !errors.Is(err, ErrLimitReached) || c.Used(QueuedHandlers) != 0 {
		t.Fatal(err)
	}
	q, err := c.Admit(t.Context(), nil, 20, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Admit(t.Context(), nil, 1, false, true); !errors.Is(err, ErrLimitReached) {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	close(stop)
	if err = q.Start(stop); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	q.Release()
	if c.Used(Queued) != 0 || c.Used(QueuedHandlers) != 0 {
		t.Fatal("queue leak")
	}
}
