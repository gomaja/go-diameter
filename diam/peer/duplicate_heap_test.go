package peer

import (
	"container/heap"
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
)

func TestDuplicateIssue220(t *testing.T) {
	for _, tc := range []struct{ limit, expired uint32 }{{20, 2}, {100, 1}} {
		t.Run(fmt.Sprint(tc.limit), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var calls atomic.Int32
				m := duplicateManager(t, &DuplicateSuppressionConfig{MaxEntries: int(tc.limit), TTL: 2 * time.Second}, duplicateCounter(t, &calls))
				c := duplicatePipe(t, m, duplicateClient)
				for id := uint32(1); id <= tc.limit+1; id++ {
					if id == tc.expired+1 || id == tc.limit+1 {
						time.Sleep(time.Second)
					}
					write(t, c, duplicateRequest(id, id, duplicateClient))
					checkDuplicateAnswer(t, read(t, c), id, id, diam.Success)
					synctest.Wait()
				}
				if v := m.Stats().Duplicates; v.Expirations != uint64(tc.expired) || v.AdmissionRejections != 0 || v.Entries != int(tc.limit+1-tc.expired) {
					t.Fatalf("after reclamation: %+v", v)
				}
				if calls.Load() != int32(tc.limit+1) {
					t.Fatalf("leader calls = %d", calls.Load())
				}
			})
		})
	}
}

func TestDuplicateOutOfOrderExpiry(t *testing.T) {
	// Exercise heap ordering independently of the clock clamp. An earlier
	// raw completion with a fixed TTL would otherwise tie the previous one.
	d := &duplicateSuppressor{entries: make(map[duplicateKey]*duplicateEntry)}
	now := time.Now()
	for seq, offset := range []time.Duration{5, 3, 7, 1, 3, 2, 4, 0} {
		e := &duplicateEntry{key: duplicateKey{end: uint32(seq)}, heapIdx: -1, sequence: uint64(seq), state: duplicateNoReplay, expires: now.Add(offset * time.Second)}
		d.entries[e.key] = e
		d.tombstones++
		heap.Push(&d.expiry, e)
	}
	for _, id := range []uint32{7, 3, 5, 1, 4, 6, 0, 2} {
		e := d.expiry[0]
		if e.key.end != id {
			t.Fatalf("earliest=%d, want %d", e.key.end, id)
		}
		d.removeExpired(e)
		if e.heapIdx != -1 {
			t.Fatal("removed entry retained an index")
		}
		for i, entry := range d.expiry {
			if entry.heapIdx != i {
				t.Fatalf("index %d points to %d", i, entry.heapIdx)
			}
		}
	}
}

func TestDuplicateClockRollback(t *testing.T) {
	s, _ := duplicateSession(t, &DuplicateSuppressionConfig{TTL: time.Minute})
	d := s.m.duplicates
	start := time.Unix(1000, 0)
	now := start
	s.m.cfg.Now = func() time.Time { return now }
	var calls atomic.Int32
	h := duplicateCounter(t, &calls)
	send := func(id uint32) { d.serve(s, h, duplicateRequest(id, id, duplicateClient)) }
	send(1)
	now = start.Add(-time.Hour)
	send(2)
	send(1)
	if !d.maxNow.Equal(start) || !d.expiry[1].expires.Equal(start.Add(time.Minute)) || d.expiry[0].key.end != 1 || d.stats().Replays != 1 {
		t.Fatalf("rollback changed retention or tie order: %+v", d.stats())
	}
	now = start.Add(time.Minute - time.Nanosecond)
	send(2)
	now = start.Add(time.Minute)
	send(3)
	if v := d.stats(); v.Expirations != 2 || v.Replays != 2 || v.Entries != 1 || calls.Load() != 3 {
		t.Fatalf("expiry at logical deadline: %+v", v)
	}
}

func TestDuplicateSameKeyBeyondExpiryBatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := duplicateSession(t, &DuplicateSuppressionConfig{TTL: time.Second})
		d := s.m.duplicates
		var calls atomic.Int32
		h := duplicateCounter(t, &calls)
		for id := range uint32(40) {
			d.serve(s, h, duplicateRequest(id+1, id, duplicateClient))
		}
		old := d.entries[duplicateKey{duplicateClient, 33}]
		time.Sleep(time.Second)
		d.serve(s, h, duplicateRequest(41, 33, duplicateClient))
		if v := d.stats(); v.Expirations != 17 || v.Entries != 24 || old.heapIdx != -1 || calls.Load() != 41 {
			t.Fatalf("expired key survived bounded batch: %+v", v)
		}
		for i, e := range d.expiry {
			if e.heapIdx != i || (i > 0 && d.expiry.Less(i, (i-1)/2)) {
				t.Fatalf("bad heap at %d", i)
			}
		}
	})
}

func TestDuplicateAdmissionRejected(t *testing.T) {
	for _, result := range []uint32{diam.UnableToComply, diam.TooBusy} {
		t.Run(fmt.Sprint(result), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				defer close(release)
				var rejected []diam.Event
				m := duplicateManagerWithObserver(t, &DuplicateSuppressionConfig{MaxEntries: 2, TTL: time.Second}, func(diam.Conn, *diam.Message) { <-release }, Limits{}, diam.ObserverFunc(func(e diam.Event) {
					if e.Kind == diam.EventDuplicateAdmissionRejected {
						rejected = append(rejected, e)
					}
				}))
				c := duplicatePipe(t, m, duplicateClient)
				for id := uint32(1); id <= 2; id++ {
					write(t, c, duplicateRequest(id, id, duplicateClient))
				}
				synctest.Wait()
				time.Sleep(2 * time.Second)
				req := duplicateRequest(3, 3, duplicateClient)
				if result == diam.TooBusy {
					req.AddAVP(diam.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity("server.example.test")))
				}
				write(t, c, req)
				checkDuplicateAnswer(t, read(t, c), 3, 3, result)
				synctest.Wait()
				if v := m.Stats().Duplicates; v.InFlight != 2 || v.Entries != 2 || v.AdmissionRejections != 1 || v.Misses != 3 || len(m.duplicates.expiry) != 0 {
					t.Errorf("saturation: %+v", v)
				}
				if len(rejected) != 1 || rejected[0].Layer != diam.LayerDuplicate || rejected[0].Outcome != diam.OutcomeRejected || rejected[0].Reason != diam.ReasonCapacity || rejected[0].Kind.String() != "duplicate_admission_rejected" {
					t.Errorf("rejection event: %+v", rejected)
				}
			})
		})
	}
}

func TestDuplicateReservationPreflight(t *testing.T) {
	now := time.Now()
	d := &duplicateSuppressor{entries: make(map[duplicateKey]*duplicateEntry), cfg: DuplicateSuppressionConfig{MaxBytes: 100, TTL: time.Minute}}
	for id := range uint32(2) {
		e := &duplicateEntry{key: duplicateKey{end: id}, heapIdx: -1, ready: make(chan struct{})}
		d.insert(e)
		if !d.reserve(20, now, nil) {
			t.Fatal("missing capture budget")
		}
		d.complete(e, make([]byte, 20), now)
	}
	if !d.reserve(60, now, nil) || d.reserve(41, now, nil) || d.reserve(21, now, d.expiry[0]) {
		t.Fatal("invalid reservation decision")
	}
	if v := d.stats(); v.Replayable != 2 || v.Evictions != 0 || d.answerBytes != 40 || d.pinnedBytes != 60 || v.Bytes != 100 {
		t.Fatalf("failed preflight demoted a live answer: %+v", v)
	}
	if !d.reserve(20, now.Add(time.Minute), nil) {
		t.Fatal("expired answer was not reclaimed")
	}
	if v := d.stats(); v.Expirations != 1 || v.AnswerEvictions != 0 || v.Replayable != 1 || d.answerBytes != 20 || d.pinnedBytes != 80 {
		t.Fatalf("reservation demoted an expired answer: %+v", v)
	}
}

// Compare constant-time snapshots with independent counts at quiescent
// points while other workers are blocked in handlers or waiting for leaders.
func TestDuplicateConcurrentStatsAndClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const batch = 4
		size := duplicateAnswer(duplicateRequest(1, 1, duplicateClient)).Len()
		s, wire := duplicateSession(t, &DuplicateSuppressionConfig{
			MaxEntries: 2 * batch, MaxBytes: batch * size, MaxAnswerBytes: size, MaxWaiters: 1, TTL: time.Second,
		})
		// The recording test connection stores only one write. Use its
		// stateless transport for simultaneous answers.
		s.handlerConn = &requestHandlerConn{Conn: wire.fakeConn, s: s}
		m, d := s.m, s.m.duplicates
		check := func(want DuplicateStats) {
			t.Helper()
			synctest.Wait()
			got := m.Stats().Duplicates
			if got != want {
				t.Errorf("stats = %+v, want %+v", got, want)
			}
			var running, ready, tombstones, retained int
			for _, e := range d.entries {
				switch e.state {
				case duplicateInFlight:
					running++
					if e.heapIdx != -1 {
						t.Error("in-flight leader in heap")
					}
					continue
				case duplicateReady:
					ready++
					retained += len(e.answer)
				case duplicateNoReplay:
					tombstones++
				}
				if d.expiry[e.heapIdx] != e {
					t.Error("invalid expiry index")
				}
			}
			if running != got.InFlight || ready != got.Replayable || tombstones != got.Tombstones ||
				ready+tombstones != len(d.expiry) || ready != d.answers.Len() || len(d.entries) != got.Entries ||
				retained != d.answerBytes || retained+d.pinnedBytes != got.Bytes || got.Bytes != got.RetainedBytes {
				t.Errorf("cache differs from snapshot: %+v", got)
			}
		}
		gates := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
		h := diam.HandlerFunc(func(c diam.Conn, r *diam.Message) {
			if id := r.Header.EndToEndID; id < 2*batch {
				<-gates[id/batch]
			}
			if _, err := duplicateAnswer(r).WriteTo(c); err != nil {
				t.Error(err)
			}
		})
		send := func(id uint32) { d.serve(s, h, duplicateRequest(id+1, id, duplicateClient)) }
		for id := range uint32(2 * batch) {
			go send(id)
		}
		want := DuplicateStats{Entries: 8, InFlight: 8, Misses: 8}
		check(want)
		send(9)
		want.Misses++
		want.AdmissionRejections++
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		retry := duplicateRequest(20, 1, duplicateClient)
		retry.SetContext(ctx)
		go d.serve(s, h, retry)
		want.Hits++
		want.Waiters++
		check(want)
		send(1)
		want.Hits++
		want.WaiterRejections++
		cancel()
		want.Waiters--
		check(want)
		close(gates[0])
		want.InFlight -= batch
		want.Replayable = batch
		want.Bytes, want.RetainedBytes = batch*size, batch*size
		check(want)
		close(gates[1])
		want.InFlight = 0
		want.Tombstones = batch
		want.AnswerEvictions, want.Evictions = batch, batch
		check(want)
		send(1)
		want.Hits++
		want.ReplayFailures++
		check(want)
		time.Sleep(time.Second)
		send(10)
		send(10)
		want.Entries, want.Replayable, want.Tombstones = 1, 1, 0
		want.Bytes, want.RetainedBytes = size, size
		want.Expirations = 2 * batch
		want.Evictions += want.Expirations
		want.Misses++
		want.Hits++
		want.Replays++
		check(want)
		closeManager(t, m, nil)
		want.Entries, want.Replayable, want.Bytes, want.RetainedBytes = 0, 0, 0, 0
		check(want)
		if d.entries != nil || d.expiry != nil || d.answers.Front() != nil {
			t.Fatal("closed cache retained indexes")
		}
	})
}

func TestDuplicateCopyPinsTemplateThroughExpiry(t *testing.T) {
	size := duplicateAnswer(duplicateRequest(1, 1, duplicateClient)).Len()
	s, wire := duplicateSession(t, &DuplicateSuppressionConfig{MaxBytes: 3 * size, MaxAnswerBytes: size})
	d := s.m.duplicates
	var calls atomic.Int32
	d.serve(s, duplicateCounter(t, &calls), duplicateRequest(1, 1, duplicateClient))
	e := d.expiry[0]
	now := s.m.clockNow()
	// Pause two replay copies between reservation and copy completion.
	for range 2 {
		if !d.reserve(size, now, e) {
			t.Fatal("copy did not fit")
		}
		d.pinTemplate(e)
	}
	if got, err := d.replayBuffer(wire, e, 0, now); err != ErrQueueFull || got != nil || e.state != duplicateReady {
		t.Fatalf("shared template transferred to another replay: %v", err)
	}
	d.expire(e.expires)
	d.releaseTemplate(e, size)
	if d.bytes != 3*size || d.pinnedBytes != d.bytes || d.answerBytes != 0 || len(d.entries) != 0 {
		t.Fatalf("template freed before last reader: %+v", d.stats())
	}
	d.releaseTemplate(e, size)
	if d.bytes != 2*size || d.pinnedBytes != d.bytes || d.stats().Expirations != 1 {
		t.Fatalf("last reader retained template: %+v", d.stats())
	}
}

func TestDuplicateReplayOwnershipTransferCountsEviction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		size := duplicateAnswer(duplicateRequest(1, 1, duplicateClient)).Len()
		var calls, evicted atomic.Int32
		m := duplicateManagerWithObserver(t, &DuplicateSuppressionConfig{
			MaxBytes: size, MaxAnswerBytes: size, TTL: time.Minute,
		}, duplicateCounter(t, &calls), Limits{}, diam.ObserverFunc(func(e diam.Event) {
			if e.Kind == diam.EventDuplicateEvicted {
				evicted.Add(1)
			}
		}))
		c := duplicatePipe(t, m, duplicateClient)
		write(t, c, duplicateRequest(1, 10, duplicateClient))
		checkDuplicateAnswer(t, read(t, c), 1, 10, diam.Success)
		synctest.Wait()
		write(t, c, duplicateRequest(2, 10, duplicateClient))
		checkDuplicateAnswer(t, read(t, c), 2, 10, diam.Success)
		synctest.Wait()
		if v := m.Stats().Duplicates; v.Replays != 1 || v.AnswerEvictions != 1 || v.Evictions != 1 || v.Tombstones != 1 || v.Replayable != 0 || evicted.Load() != 1 || calls.Load() != 1 {
			t.Fatalf("ownership transfer stats=%+v evicted=%d calls=%d", v, evicted.Load(), calls.Load())
		}
	})
}

func TestDuplicateClockRollbackDiscoveryAdmissionAndWaitBudget(t *testing.T) {
	t.Run("discovery_admission", func(t *testing.T) {
		s, _ := duplicateSession(t, &DuplicateSuppressionConfig{TTL: time.Minute})
		d := s.m.duplicates
		a, _ := s.binding()
		start := time.Unix(2000, 0)
		now := start
		s.m.cfg.Now = func() time.Time { return now }
		var calls atomic.Int32
		h := duplicateCounter(t, &calls)
		// Advance logical maxNow to start.
		d.serve(s, h, duplicateRequest(1, 1, duplicateClient))
		// Roll clock back an hour and admit a discovery lease valid under raw time.
		now = start.Add(-time.Hour)
		a.discovery.Store(&discoveryState{spec: Discovery{ApplicationIDs: []uint32{5}}, expires: now.Add(30 * time.Minute)})
		d.serve(s, h, duplicateRequest(2, 2, duplicateClient))
		if calls.Load() != 2 {
			t.Fatalf("newly admitted discovery peer rejected after clock rollback: calls=%d", calls.Load())
		}
	})
	t.Run("wait_budget", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s, _ := duplicateSession(t, &DuplicateSuppressionConfig{
				TTL: time.Minute, WaitTimeout: 5 * time.Second,
			})
			d := s.m.duplicates
			a, _ := s.binding()
			var offset atomic.Int64
			s.m.cfg.Now = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
			var calls atomic.Int32
			// Push logical maxNow 1h ahead of the rolled-back clock.
			d.serve(s, duplicateCounter(t, &calls), duplicateRequest(1, 1, duplicateClient))
			offset.Store(int64(-time.Hour))
			a.discovery.Store(&discoveryState{spec: Discovery{ApplicationIDs: []uint32{5}}, expires: s.m.clockNow().Add(2 * time.Second)})

			release := make(chan struct{})
			leaderStarted := make(chan struct{})
			leaderDone := make(chan struct{})
			go func() {
				defer close(leaderDone)
				d.serve(s, diam.HandlerFunc(func(c diam.Conn, req *diam.Message) {
					close(leaderStarted)
					<-release
					_, _ = duplicateAnswer(req).WriteTo(c)
				}), duplicateRequest(2, 2, duplicateClient))
			}()
			<-leaderStarted

			waiterDone := make(chan struct{})
			go func() {
				defer close(waiterDone)
				d.serve(s, duplicateCounter(t, &calls), duplicateRequest(3, 2, duplicateClient))
			}()
			synctest.Wait()

			// Refresh lease repeatedly while logical clock stays frozen behind maxNow.
			for range 2 {
				time.Sleep(2 * time.Second)
				a.discovery.Store(&discoveryState{spec: Discovery{ApplicationIDs: []uint32{5}}, expires: s.m.clockNow().Add(2 * time.Second)})
				synctest.Wait()
			}
			// Final 1s exhausts the remaining WaitTimeout (2s + 2s + 1s = 5s).
			time.Sleep(time.Second)
			synctest.Wait()
			select {
			case <-waiterDone:
			default:
				close(release)
				<-leaderDone
				t.Fatal("waiter exceeded WaitTimeout under backward clock step")
			}
			close(release)
			<-leaderDone
		})
	})
}
