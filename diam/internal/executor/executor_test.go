package executor

import (
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

func TestFIFOAndDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		step := make(chan struct{})
		var got []int
		e := New(1, 16, func(i int) {
			<-step
			got = append(got, i)
		}, Hooks[int]{})
		for i := range 9 {
			if e.Submit(i) != Admitted {
				t.Fatal(i)
			}
		}
		// Wrap the initial eight slots, then grow with a nonzero head.
		for range 4 {
			step <- struct{}{}
		}
		synctest.Wait()
		for i := 9; i < 20; i++ {
			if e.Submit(i) != Admitted {
				t.Fatal(i)
			}
		}
		last, status := e.Reserve(20)
		if status != Admitted || e.Submit(21) != Full {
			t.Fatal("reservation did not hold the final slot")
		}
		e.Drain()
		e.Commit(last)
		if running, queued := e.Stats(); running != 1 || queued != 16 || e.Submit(22) != Closed {
			t.Fatalf("draining %d/%d", running, queued)
		}
		close(step)
		synctest.Wait()
		if len(got) != 21 {
			t.Fatal(got)
		}
		for i, v := range got {
			if i != v {
				t.Fatal(got)
			}
		}
		if r, q := e.Stats(); r != 0 || q != 0 {
			t.Fatal(r, q)
		}
	})
}

func TestStopAndReservationBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var used atomic.Int64
		block := make(chan struct{})
		e := New(1, 5, func(n int64) {
			if n != 0 {
				t.Error("discarded work ran")
			}
			<-block
		}, Hooks[int64]{
			Admit: func(n int64, queued bool) (int64, bool) {
				if !queued {
					return 0, true
				}
				if n > 10-used.Load() {
					return n, false
				}
				used.Add(n)
				return n, true
			},
			Release: func(n int64) { used.Add(-n) },
		})
		e.Submit(100)
		item, status := e.Reserve(8)
		if status != Admitted || e.Submit(3) != Full {
			t.Fatal("byte limit")
		}
		e.Cancel(item)
		if e.Submit(2) != Admitted || e.Submit(3) != Admitted {
			t.Fatal("cancel leaked capacity")
		}
		item, status = e.Reserve(5)
		if status != Admitted || used.Load() != 10 {
			t.Fatal(used.Load())
		}
		if dropped := e.Stop(); !slices.Equal(dropped, []int64{2, 3}) || used.Load() != 5 {
			t.Fatal(dropped, used.Load())
		}
		e.Commit(item)
		close(block)
		synctest.Wait()
		if used.Load() != 0 || len(e.Stop()) != 0 || e.Submit(1) != Closed {
			t.Fatal("shutdown leaked a reservation")
		}
	})
}

func TestAbnormalWorkerExit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		block := make(chan struct{})
		var released []int
		var caught any
		e := New(1, 2, func(n int) {
			<-block
			switch n {
			case 0:
				runtime.Goexit()
			case 1:
				panic("handler")
			}
		}, Hooks[int]{
			Panic:   func(_ int, v any) { caught = v },
			Release: func(i int) { released = append(released, i) },
		})
		for i := range 3 {
			e.Submit(i)
		}
		e.Drain()
		close(block)
		synctest.Wait()
		if caught != "handler" || !slices.Equal(released, []int{0, 1, 2}) {
			t.Fatal(caught, released)
		}
	})
}

func TestConcurrentAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		block := make(chan struct{})
		var ran, accepted atomic.Int32
		e := New(4, 17, func(int) { ran.Add(1); <-block }, Hooks[int]{})
		var wg sync.WaitGroup
		for i := range 200 {
			wg.Go(func() {
				if e.Submit(i) == Admitted {
					accepted.Add(1)
				}
			})
		}
		wg.Wait()
		synctest.Wait()
		if r, q := e.Stats(); r != 4 || q != 17 || ran.Load() != 4 || accepted.Load() != 21 {
			t.Fatal(r, q, ran.Load(), accepted.Load())
		}
		close(block)
		synctest.Wait()
		if ran.Load() != 21 {
			t.Fatal(ran.Load())
		}
	})
}
