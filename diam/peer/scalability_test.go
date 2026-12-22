package peer

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/sm"
)

func TestBoundedFailoverOnClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _, sessions := outboundTestManager(t)
		if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
			t.Fatal(err)
		}
		const count = 512
		workers, _ := m.retries.Limits()
		block := make(chan struct{})
		sessions[1].beforeAdmission = func() { <-block }
		msg := outboundRequest("", "example.net")
		requests := make([]*pendingRequest, count)
		for i := range requests {
			requests[i] = &pendingRequest{current: sessions[0], msg: msg, ctx: t.Context(), result: make(chan sendResult, 1),
				entries: make(map[*session]pendingAttempt), attemptedHosts: map[string]bool{"a.example.net": true}}
			m.logicalPending[requests[i]] = struct{}{}
		}
		synctest.Wait()
		before := runtime.NumGoroutine()
		var callers sync.WaitGroup
		for _, p := range requests {
			callers.Go(func() { m.failoverUnsentAttempt(sessions[0], p, ErrQueueFull) })
		}
		callers.Wait()
		synctest.Wait()
		if r, q := m.retries.Stats(); r != workers || q != count-workers {
			t.Fatalf("workers=%d queued=%d, want %d/%d", r, q, workers, count-workers)
		}
		if delta := runtime.NumGoroutine() - before; delta > workers+4 {
			t.Errorf("failover added %d goroutines with a %d worker limit", delta, workers)
		}
		closed := make(chan error, 1)
		go func() { closed <- m.Close(context.Background(), sm.DisconnectRebooting) }()
		synctest.Wait()
		if r, q := m.retries.Stats(); r != workers || q != 0 {
			t.Errorf("close left %d running, %d waiting", r, q)
		}
		close(block)
		synctest.Wait()
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
		for i, p := range requests {
			select {
			case result := <-p.result:
				if !errors.Is(result.err, ErrFailover) || len(p.result) != 0 {
					t.Fatal(i, result.err)
				}
			default:
				t.Fatalf("stranded request %d", i)
			}
		}
		if r, q := m.retries.Stats(); r != 0 || q != 0 || m.Stats().PendingRequests != 0 {
			t.Fatal("retry work survived Close")
		}
	})
}

func TestSessionQueueByteOwnership(t *testing.T) {
	for _, mode := range []string{"send", "retire", "abort", "local", "runtime", "items"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				msg := outboundRequest("", "example.net")
				size := int64(msg.Len())
				local, global := 4*size, 4*size
				if mode == "local" {
					local = 2 * size
				}
				if mode == "runtime" {
					global = 2 * size
				}
				rt, err := diam.NewRuntime(diam.ServerLimits{MaxQueuedBytes: global}, diam.Timeouts{})
				if err != nil {
					t.Fatal(err)
				}
				defer rt.Close()
				var events queueEvents
				m, err := New(Config{Observer: &events, Settings: testSettings("local.example.net"), Runtime: rt, Limits: Limits{MaxQueuedBytes: local}})
				if err != nil {
					t.Fatal(err)
				}
				defer closeManager(t, m, nil)
				c := newFakeConn()
				defer c.Close()
				capacity := 2
				if mode == "items" {
					capacity = 1
				}
				s := &session{m: m, c: c, closed: make(chan struct{}), writes: make(chan writeRequest, capacity), ingress: make(chan incoming, capacity)}
				if err = s.initProtocol(); err != nil {
					t.Fatal(err)
				}
				check := func(want int64) {
					t.Helper()
					if got, shared := s.queuedBytes.Load(), rt.Stats().QueuedBytes; got != want || shared != want {
						t.Fatalf("session=%d runtime=%d, want %d", got, shared, want)
					}
				}
				if err = s.send(msg, false); err != nil {
					t.Fatal(err)
				}
				check(size)
				if mode == "send" {
					m.wg.Add(1)
					go s.writer()
					synctest.Wait()
					check(0)
					s.close()
					return
				}
				d := newProtocolDelivery()
				if err = s.enqueueIncoming(incoming{msg: msg, delivery: d}); err != nil {
					t.Fatal(err)
				}
				check(2 * size)
				if mode == "local" || mode == "runtime" || mode == "items" {
					for _, err = range []error{s.send(msg, false), s.enqueue(msg)} {
						if !errors.Is(err, ErrQueueFull) || (mode == "runtime") != errors.Is(err, diam.ErrLimitReached) {
							t.Fatalf("unexpected rejection %v", err)
						}
					}
					check(2 * size)
					if mode == "items" {
						events.check(t, 2, diam.ResourceQueuedHandlers, 1)
					} else {
						events.check(t, 2, diam.ResourceQueuedBytes, 2*size)
					}
				}
				if mode == "retire" {
					m.sessions[c] = s
					if err = m.HandleRetire(c, diam.SCTPAssociationRestart); err != nil {
						t.Fatal(err)
					}
				} else {
					s.forceCloseAsync()
				}
				if !errors.Is(s.enqueue(msg), net.ErrClosed) || !errors.Is(s.send(msg, false), net.ErrClosed) {
					t.Fatal("admitted after close")
				}
				m.wg.Add(2)
				go s.writer()
				go s.dispatch()
				synctest.Wait()
				check(0)
				select {
				case <-d.done:
				default:
					t.Fatal("ingress delivery not settled")
				}
			})
		})
	}
}

func TestSnapshotClockOutsideManagerLock(t *testing.T) {
	m := &Manager{peers: make(map[string]*actor)}
	a := &actor{m: m}
	a.snapshotValue.Store(PeerSnapshot{Eligible: true, SecurityValidUntil: time.Now().Add(time.Hour), Applications: []uint32{4}})
	m.peers["peer.example.net"] = a
	calls := 0
	m.cfg.Now = func() time.Time {
		if !m.mu.TryLock() {
			t.Fatal("snapshot holds manager lock")
		}
		m.mu.Unlock()
		calls++
		return time.Now()
	}
	p := m.Peers()
	p[0].Applications[0] = 0
	if m.Stats().EligiblePeers != 1 || m.Peers()[0].Applications[0] != 4 || calls != 3 {
		t.Fatal("snapshot changed published state")
	}
}

func TestRetryClockOutsidePendingLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _, sessions := outboundTestManager(t)
		if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
			t.Fatal(err)
		}
		sessions[1].security.ValidUntil = time.Now().Add(time.Hour)
		calls := 0
		m.cfg.Now = func() time.Time {
			if m.pendingMu.TryLock() {
				m.pendingMu.Unlock()
			} else {
				t.Error("called clock with pendingMu locked")
			}
			calls++
			return time.Now()
		}
		result := sendAsync(m, t.Context(), outboundRequest("", "example.net"))
		first := nextWrite(t, sessions[0])
		sessions[0].close()
		synctest.Wait()
		second := nextWrite(t, sessions[1])
		if calls == 0 || second.Header.EndToEndID != first.Header.EndToEndID || second.Header.CommandFlags&diam.RetransmittedFlag == 0 {
			t.Fatal("retry did not transfer a sent request")
		}
		m.receiveAnswer(sessions[1], second.Answer(diam.Success))
		if out := <-result; out.err != nil || out.answer == nil {
			t.Fatal(out.err)
		}
	})
}

func TestSessionQueueConcurrentClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rt, err := diam.NewRuntime(diam.ServerLimits{MaxQueuedBytes: 4096}, diam.Timeouts{})
		if err != nil {
			t.Fatal(err)
		}
		defer rt.Close()
		m, err := New(Config{Settings: testSettings("local.example.net"), Runtime: rt, Limits: Limits{MaxQueuedBytes: 2048}})
		if err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)
		c := newFakeConn()
		s := &session{m: m, c: c, closed: make(chan struct{}), writes: make(chan writeRequest, 16), ingress: make(chan incoming, 16)}
		if err := s.initProtocol(); err != nil {
			t.Fatal(err)
		}
		msg := outboundRequest("", "example.net")
		var producers sync.WaitGroup
		start := make(chan struct{})
		for i := range 64 {
			producers.Go(func() {
				<-start
				var err error
				if i%2 == 0 {
					err = s.send(msg, false)
				} else {
					err = s.enqueue(msg)
				}
				if err != nil && !errors.Is(err, ErrQueueFull) && !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
			})
		}
		m.wg.Add(1)
		go s.writer()
		close(start)
		s.forceCloseAsync()
		producers.Wait()
		m.wg.Add(1)
		go s.dispatch()
		synctest.Wait()
		if s.queuedBytes.Load() != 0 || rt.Stats().QueuedBytes != 0 || len(s.ingress)+len(s.writes) != 0 {
			t.Fatal("charge survived shutdown")
		}
	})
}
