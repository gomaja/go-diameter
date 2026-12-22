package peer

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
	"github.com/gomaja/go-diameter/diam/internal/resource"
)

type queueEvents []diam.Event

func (events *queueEvents) Observe(e diam.Event) {
	if e.Kind == diam.EventQueueFull {
		*events = append(*events, e)
	}
}

func (events *queueEvents) check(t *testing.T, count int, resource diam.ResourceKind, limit int64) {
	t.Helper()
	synctest.Wait()
	if len(*events) != count {
		t.Fatalf("got %d queue events, want %d: %v", len(*events), count, *events)
	}
	for _, e := range *events {
		if e.Resource != resource || e.Limit != limit || e.Current != limit || e.Reason != diam.ReasonQueueFull || e.Outcome != diam.OutcomeRejected {
			t.Fatalf("queue event %+v, want %s at %d/%d", e, resource, limit, limit)
		}
	}
}

func TestHeldMessageByteOwnership(t *testing.T) {
	for _, mode := range []string{"count", "bytes", "runtime", "clear", "replay", "abort", "retire"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var events queueEvents
				m, _, ss := outboundTestManagerWithConfig(t, Config{Observer: &events})
				s := ss[0]
				m.cfg.Limits.IngressQueue = 2
				msg := outboundRequest("", "example.net").Answer(diam.Success)
				size := int64(msg.Len())
				limit := int64(0)
				switch mode {
				case "runtime":
					limit = size
				case "bytes":
					// A partially decoded frame still retains the whole wire payload.
					size = 4 << 20
					msg.Header.MessageLength = uint32(size)
				}
				rt := accountingRuntime(t, diam.ServerLimits{MaxQueuedBytes: limit})
				m.cfg.Runtime = rt
				hold := func() {
					in := protocol.Input{Kind: protocol.Receive, Message: msg}
					s.runProtocol(in, []protocol.Effect{{Kind: protocol.Hold, Input: &in}}, nil)
				}
				check := func(n int) {
					t.Helper()
					synctest.Wait()
					if got := rt.Stats().QueuedBytes; len(s.held) != n || got != int64(n)*size {
						t.Errorf("%d held, charged %d, want %d/%d", len(s.held), got, n, int64(n)*size)
					}
				}
				hold()
				check(1)
				switch mode {
				case "count", "bytes", "runtime":
					if mode == "count" {
						hold()
						check(2)
					}
					hold()
					if mode == "count" {
						events.check(t, 1, diam.ResourceQueuedHandlers, 2)
					} else {
						events.check(t, 1, diam.ResourceQueuedBytes, size)
					}
					if !isSessionClosed(s) {
						t.Error("overflow did not close the session")
					}
					if mode == "runtime" && rt.Stats().Rejections[resource.Queued] != 1 {
						t.Error("missing runtime rejection")
					}
				case "clear":
					s.clearHeld()
				case "replay":
					s.replayHeld(nil)
				case "abort":
					s.abortProtocol()
				case "retire":
					m.sessions[s.c] = s
					if err := m.HandleRetire(s.c, diam.SCTPAssociationRestart); err != nil {
						t.Fatal(err)
					}
				}
				check(0)
				s.clearHeld()
				check(0)
			})
		})
	}
}

func TestOverloadByteOwnership(t *testing.T) {
	for _, mode := range []string{"local", "runtime", "drop"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var events queueEvents
				m, _, ss := outboundTestManagerWithConfig(t, Config{Observer: &events})
				s := ss[0]
				c := &blockedWriteConn{fakeConn: s.c.(*fakeConn), entered: make(chan struct{}), release: make(chan struct{}), written: make(chan []byte, 4)}
				s.c = c
				unblock := sync.OnceFunc(func() { close(c.release) })
				defer unblock()
				msg := outboundRequest("a.example.net", "example.net")
				size := int64(msg.Len())
				limit := int64(0)
				if mode == "runtime" {
					limit = 2 * size
				} else {
					m.cfg.Limits.MaxQueuedBytes = 2 * size
				}
				rt := accountingRuntime(t, diam.ServerLimits{MaxQueuedBytes: limit})
				m.cfg.Runtime = rt
				var finished atomic.Int32
				submit := func() { s.enqueueOverloadRejectionWithWork(msg, func() { finished.Add(1) }) }
				check := func(n int32) {
					t.Helper()
					synctest.Wait()
					if got := rt.Stats().QueuedBytes; got != int64(n)*size || finished.Load() != 3-n {
						t.Errorf("bytes %d, released %d, want %d/%d", got, finished.Load(), int64(n)*size, 3-n)
					}
				}
				submit()
				staticResult(t, c.entered)
				submit()
				submit()
				check(2)
				events.check(t, 1, diam.ResourceQueuedBytes, 2*size)
				if mode == "runtime" && rt.Stats().Rejections[resource.Queued] != 1 {
					t.Error("missing global rejection")
				}
				want := 2
				if mode == "drop" {
					s.closeExecutors()
					check(1)
					want = 1
				}
				unblock()
				check(0)
				if len(c.written) != want {
					t.Fatalf("%d overload answers, want %d", len(c.written), want)
				}
				for range want {
					var h diam.Header
					if err := h.DecodeFromBytes(<-c.written); err != nil || h.HopByHopID != msg.Header.HopByHopID || h.EndToEndID != msg.Header.EndToEndID || h.CommandFlags&diam.ErrorFlag == 0 {
						t.Fatalf("overload answer %+v: %v", h, err)
					}
				}
			})
		})
	}
}

func TestRetryQueueAccounting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rt := accountingRuntime(t, diam.ServerLimits{})
		var events queueEvents
		m, _, ss := outboundTestManagerWithConfig(t, Config{Observer: &events, Runtime: rt, Limits: Limits{RetryWorkers: 1, RetryQueue: 1}})
		accountingRoutes(t, m)
		block := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(block) })
		defer unblock()
		ss[1].beforeAdmission = func() { <-block }
		check := func(logical, attempts, queued int, rejected uint64) {
			t.Helper()
			synctest.Wait()
			v := m.Stats()
			if got := m.MetricsSnapshot().Stats; got != v {
				t.Fatalf("metrics %+v, want %+v", got, v)
			}
			if v.PendingRequests != logical || v.PendingAttempts != attempts || v.RetryQueueDepth != queued || v.RetryQueueRejections != rejected || rt.Stats().PendingRequests != int64(logical) {
				t.Fatalf("want logical=%d attempts=%d queued=%d rejected=%d, got %+v", logical, attempts, queued, rejected, v)
			}
		}
		var results []<-chan sendResult
		for i := range 3 {
			result := sendAsync(m, t.Context(), outboundRequest("", "example.net"))
			results = append(results, result)
			takeAttempt(t, ss[0])
			if i == 0 {
				check(1, 1, 0, 0)
			}
			detached := m.claimRetiredRequests(ss[0])
			if len(detached) != 1 {
				t.Fatal("missing retired attempt")
			}
			if i == 0 {
				check(1, 0, 0, 0)
			}
			m.scheduleRetries(detached)
			switch i {
			case 0:
				check(1, 1, 0, 0)
			case 1:
				check(2, 1, 1, 0)
			}
		}
		check(2, 1, 1, 1)
		events.check(t, 1, diam.ResourceQueuedHandlers, 1)
		if out := staticResult(t, results[2]); !errors.Is(out.err, ErrQueueFull) {
			t.Fatal(out.err)
		}
		unblock()
		check(2, 2, 0, 1)
		for _, result := range results[:2] {
			w := takeAttempt(t, ss[1])
			m.receiveAnswer(ss[1], w.msg.Answer(diam.Success))
			if out := staticResult(t, result); out.err != nil {
				t.Fatal(out.err)
			}
		}
		check(0, 0, 0, 1)
		if rt.Stats().QueuedBytes != 0 {
			t.Fatal(rt.Stats())
		}
	})
}

func TestCallbackQueueAccounting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		block := make(chan struct{})
		defer close(block)
		m, err := New(Config{Settings: testSettings("local.example.net"), Limits: Limits{ObserverQueue: 1}, OnPeerEvent: func(PeerEvent) { <-block }})
		if err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)
		m.notify(PeerEvent{})
		synctest.Wait()
		for range 4 {
			m.notify(PeerEvent{})
		}
		if got := m.Stats(); got.CallbackDrops != 3 || got.ObserverDrops != 0 {
			t.Fatal(got)
		}
	})
}

func TestReconnectMaximum(t *testing.T) {
	for _, limit := range []time.Duration{0, time.Nanosecond, 2 * time.Second, 1<<63 - 1} {
		m, err := New(Config{Settings: testSettings("local.example.net"), Timers: Timers{ReconnectMax: limit}})
		if err != nil {
			t.Fatal(err)
		}
		a := actor{m: m, failures: 64}
		if limit == 0 {
			limit = 5 * time.Minute
		}
		if d := a.reconnectInterval(); d <= 0 || d > limit || m.cfg.Timers.ReconnectMax != limit {
			t.Fatalf("delay %v, cap %v", d, limit)
		}
		closeManager(t, m, nil)
	}
}
