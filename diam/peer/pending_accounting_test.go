package peer

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/internal/resource"
)

func accountingRoutes(t *testing.T, m *Manager) {
	t.Helper()
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
		t.Fatal(err)
	}
}

func takeAttempt(t *testing.T, s *session) writeRequest {
	t.Helper()
	w := staticResult(t, s.writes)
	s.releaseQueue(w.queued)
	return w
}

func TestPendingAdmissionOrder(t *testing.T) {
	m, _, _ := outboundTestManager(t)
	rt := accountingRuntime(t, diam.ServerLimits{MaxBufferedBytes: 1, MaxQueuedBytes: 1, MaxPendingRequests: 1, SaturationPolicy: diam.RejectImmediately})
	m.cfg.Runtime = rt
	p, err := rt.ResourceController().Acquire(t.Context(), nil, resource.Pending, 1, resource.Policy)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Release()
	bad := outboundRequest("a.example.net", "example.net")
	bad.Header.Version = 2
	wrong := outboundRequest("a.example.net", "example.net")
	wrong.AVP[2].Data = datatype.DiameterIdentity("foreign.example")
	for _, msg := range []*diam.Message{bad, wrong} {
		if _, err = m.Send(t.Context(), msg); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("validation: %v", err)
		}
	}
	_, err = m.Send(t.Context(), outboundRequest("a.example.net", "example.net"))
	var limit *diam.LimitError
	if !errors.As(err, &limit) || limit.Resource != resource.Pending {
		t.Errorf("first permit: %v", err)
	}
	p.Release()
	if _, err = m.Send(t.Context(), outboundRequest("", "missing.net")); !errors.Is(err, ErrNoRoute) {
		t.Errorf("unreachable: %v", err)
	}
	if got := rt.Stats(); got.Rejections[resource.Buffered]+got.Rejections[resource.Queued] != 0 || got.PendingRequests != 0 {
		t.Fatal(got)
	}
}

func TestPendingBudgetCoversAdmission(t *testing.T) {
	for _, key := range []string{resource.Pending, resource.Queued, resource.Buffered} {
		t.Run(key, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, _, _ := outboundTestManager(t)
				msg := outboundRequest("a.example.net", "example.net")
				size := int64(msg.Len())
				rt := accountingRuntime(t, diam.ServerLimits{MaxPendingRequests: 1, MaxQueuedBytes: 2 * size, MaxBufferedBytes: size})
				m.cfg.Runtime = rt
				m.cfg.Timers.Request = time.Second
				n := map[string]int64{resource.Pending: 1, resource.Queued: 2 * size, resource.Buffered: size}[key]
				p, err := rt.ResourceController().Acquire(t.Context(), nil, key, n, resource.Policy)
				if err != nil {
					t.Fatal(err)
				}
				defer p.Release()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				result := sendAsync(m, ctx, msg)
				synctest.Wait()
				time.Sleep(time.Second)
				synctest.Wait()
				select {
				case out := <-result:
					if !errors.Is(out.err, ErrRequestTimeout) {
						t.Fatal(out.err)
					}
				default:
					cancel()
					<-result
					t.Error("request outlived admission budget")
				}
				p.Release()
				if got := rt.Stats(); got.PendingRequests+got.BufferedBytes+got.QueuedBytes != 0 {
					t.Fatal(got)
				}
			})
		})
	}
}

func TestRetainedPendingClone(t *testing.T) {
	for _, mode := range []string{"success", "closing", "cancel", "timeout", "shutdown", "failover"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, _, ss := outboundTestManager(t)
				accountingRoutes(t, m)
				rt := accountingRuntime(t, diam.ServerLimits{})
				m.cfg.Runtime = rt
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				req := requestWithoutOrigins("", "example.net")
				header := *req.Header
				result := sendAsync(m, ctx, req)
				w := takeAttempt(t, ss[0])
				synctest.Wait()
				if len(req.AVP) != 1 || *req.Header != header {
					t.Fatal("modified original request")
				}
				check := func(want int64) {
					t.Helper()
					if got := rt.Stats(); got.PendingRequests != want || got.BufferedBytes != 0 || got.QueuedBytes != want*int64(w.msg.Len()) {
						t.Errorf("pending %d, clone %d bytes: %+v", want, w.msg.Len(), got)
					}
				}
				check(1)
				var want error
				switch mode {
				case "success":
					m.receiveAnswer(ss[0], w.msg.Answer(diam.Success))
				case "closing", "failover":
					if ss[0].writeOne(w) {
						t.Fatal("writer stopped")
					}
					if mode == "closing" {
						m.closeAdmission(ss[0])
						m.receiveClosingAnswer(ss[0], w.msg.Answer(diam.Success))
					} else {
						m.failoverSession(ss[0])
						alt := takeAttempt(t, ss[1])
						if got := m.Stats(); got.PendingRequests != 1 || got.PendingAttempts != 2 {
							t.Fatal(got)
						}
						check(1)
						m.receiveAnswer(ss[1], alt.msg.Answer(diam.Success))
					}
				case "cancel":
					cancel()
					want = context.Canceled
				case "timeout":
					time.Sleep(m.cfg.Timers.Request)
					want = ErrRequestTimeout
				case "shutdown":
					closeManager(t, m, nil)
					want = ErrFailover
				}
				if out := staticResult(t, result); !errors.Is(out.err, want) {
					t.Fatalf("got %v, want %v", out.err, want)
				}
				check(0)
			})
		})
	}
}

func TestInitialPendingFullAlternate(t *testing.T) {
	m, _, ss := outboundTestManager(t)
	accountingRoutes(t, m)
	m.cfg.Limits.PendingPerPeer = 1
	first := sendAsync(m, t.Context(), outboundRequest("a.example.net", "example.net"))
	w := takeAttempt(t, ss[0])
	defer func() { m.receiveAnswer(ss[0], w.msg.Answer(diam.Success)); <-first }()
	if _, err := m.Send(t.Context(), outboundRequest("a.example.net", "example.net")); !errors.Is(err, ErrPendingFull) {
		t.Fatal(err)
	}
	result := sendAsync(m, t.Context(), outboundRequest("", "example.net"))
	select {
	case out := <-result:
		t.Fatalf("alternate not tried: %v", out.err)
	case alt := <-ss[1].writes:
		ss[1].releaseQueue(alt.queued)
		if alt.msg.Header.CommandFlags&diam.RetransmittedFlag != 0 {
			t.Fatal("unsent request marked retransmitted")
		}
		m.receiveAnswer(ss[1], alt.msg.Answer(diam.Success))
		if out := staticResult(t, result); out.err != nil {
			t.Fatal(out.err)
		}
	}
}

func TestQueuedLeaseRevocationIsScoped(t *testing.T) {
	m, actors, ss := outboundTestManager(t)
	a, s := actors[0], ss[0]
	m.localApps[5] = struct{}{}
	fixtureOffer(a, 4, 5)
	a.publish(nil)
	result := sendAsync(m, t.Context(), outboundRequest("a.example.net", "example.net"))
	w := takeAttempt(t, s)
	spec := discoverySpec()
	spec.ApplicationIDs = []uint32{5}
	a.discovery.Store(&discoveryState{spec: spec, expires: spec.ExpiresAt})
	if s.writeOne(w) || s.c.Closed() {
		t.Fatal("scope change closed session")
	}
	if out := staticResult(t, result); !errors.Is(out.err, ErrLeaseExpired) {
		t.Errorf("revoked app: %v", out.err)
	}
	other := outboundRequest("a.example.net", "example.net")
	other.Header.ApplicationID = 5
	if err := s.send(other, false); err != nil {
		t.Fatal(err)
	}
	if s.writeOne(takeAttempt(t, s)) {
		t.Fatal("authorized write stopped session")
	}
}

func TestQueuedRequestLosesSessionAuthorization(t *testing.T) {
	for _, mode := range []string{"lease", "security"} {
		t.Run(mode, func(t *testing.T) {
			m, actors, ss := outboundTestManager(t)
			s := ss[0]
			result := sendAsync(m, t.Context(), outboundRequest("a.example.net", "example.net"))
			w := takeAttempt(t, s)
			if mode == "lease" {
				actors[0].discovery.Store(&discoveryState{revoked: true})
			} else {
				s.security.ValidUntil = time.Now().Add(-time.Second)
			}
			if !s.writeOne(w) || !s.c.Closed() {
				t.Fatal("expired session remained open")
			}
			if out := staticResult(t, result); !errors.Is(out.err, ErrLeaseExpired) {
				t.Fatal(out.err)
			}
		})
	}
}

func TestPendingGeneratorBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rt := accountingRuntime(t, diam.ServerLimits{})
		block := make(chan struct{})
		defer close(block)
		m, _, _ := outboundTestManagerWithConfig(t, Config{Runtime: rt, Timers: Timers{Request: time.Second}, EndToEnd: func() (uint32, error) { <-block; return 0, nil }})
		req := outboundRequest("a.example.net", "example.net")
		result := sendAsync(m, t.Context(), req)
		synctest.Wait()
		if v := rt.Stats(); v.PendingRequests != 1 || v.QueuedBytes != int64(req.Len()) || v.BufferedBytes != 0 {
			t.Fatal(v)
		}
		time.Sleep(time.Second)
		if out := staticResult(t, result); !errors.Is(out.err, ErrRequestTimeout) {
			t.Fatal(out.err)
		}
		if v := rt.Stats(); v.PendingRequests+v.QueuedBytes+v.BufferedBytes != 0 {
			t.Fatal(v)
		}
	})
}

func TestSendRejectsVendorIDWithoutVFlag(t *testing.T) {
	rt := accountingRuntime(t, diam.ServerLimits{})
	m, _, _ := outboundTestManagerWithConfig(t, Config{Runtime: rt})
	req := outboundRequest("", "example.net")
	// RFC 6733 §4.1: Vendor-ID must not be set without the V flag.
	req.AddAVP(&diam.AVP{Code: avp.DestinationHost, Flags: avp.Mbit, VendorID: 10415, Data: datatype.DiameterIdentity("a.example.net")})
	if _, err := m.Send(t.Context(), req); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("got %v, want ErrInvalidRequest", err)
	}
	if v := rt.Stats(); v.PendingRequests != 0 || v.QueuedBytes != 0 {
		t.Fatalf("leaked permits on invalid AVP: %+v", v)
	}
}

type panickingAVPData struct{}

func (panickingAVPData) Serialize() []byte     { panic("clone panic") }
func (panickingAVPData) Len() int              { return 4 }
func (panickingAVPData) Padding() int          { return 0 }
func (panickingAVPData) Type() datatype.TypeID { return datatype.OctetStringType }
func (panickingAVPData) String() string        { return "panic" }

func TestSendReleasesPermitsOnPanic(t *testing.T) {
	rt := accountingRuntime(t, diam.ServerLimits{})
	m, _, _ := outboundTestManagerWithConfig(t, Config{Runtime: rt})
	req := outboundRequest("a.example.net", "example.net")
	req.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, panickingAVPData{}))
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		_, _ = m.Send(t.Context(), req)
	}()
	if !panicked {
		t.Fatal("expected panic")
	}
	if v := rt.Stats(); v.PendingRequests != 0 || v.QueuedBytes != 0 || v.BufferedBytes != 0 {
		t.Fatalf("leaked runtime permits after panic: %+v", v)
	}
	if st := m.Stats(); st.PendingRequests != 0 {
		t.Fatalf("leaked logical pending after panic: %+v", st)
	}
}

func TestCancelledQueuedRetryRetainsCloneBudgetUntilRelease(t *testing.T) {
	rt := accountingRuntime(t, diam.ServerLimits{})
	m, _, ss := outboundTestManagerWithConfig(t, Config{
		Runtime: rt,
		Limits:  Limits{RetryWorkers: 1, RetryQueue: 4},
	})
	accountingRoutes(t, m)
	s1, s2 := ss[0], ss[1]
	// Block the single retry worker in s2's beforeAdmission hook while a second retry queues behind it.
	workerBlocked := make(chan struct{})
	releaseWorker := make(chan struct{})
	s2.beforeAdmission = func() {
		select {
		case <-workerBlocked:
		default:
			close(workerBlocked)
		}
		<-releaseWorker
	}
	ctx1, cancel1 := context.WithCancel(t.Context())
	defer cancel1()
	ctx2, cancel2 := context.WithCancel(t.Context())
	res1 := sendAsync(m, ctx1, outboundRequest("", "example.net"))
	_ = s1.writeOne(takeAttempt(t, s1))
	res2 := sendAsync(m, ctx2, outboundRequest("", "example.net"))
	_ = s1.writeOne(takeAttempt(t, s1))
	// Close s1 so both requests schedule retries onto the single-worker retry executor.
	s1.close()
	<-workerBlocked
	// Cancel the second request while its retry task is still queued behind worker 1.
	cancel2()
	if out := staticResult(t, res2); !errors.Is(out.err, context.Canceled) {
		t.Fatalf("req2 = %v, want Canceled", out.err)
	}
	// Both clones must still be charged in QueuedBytes while task2 remains queued,
	// even though req2's logical pending slot has already been released.
	reqLen := int64(outboundRequest("", "example.net").Len())
	if v := rt.Stats(); v.PendingRequests != 1 || v.QueuedBytes != 2*reqLen {
		close(releaseWorker)
		t.Fatalf("cancelled queued retry accounting mismatch: stats=%+v want pending=1 queued=%d", v, 2*reqLen)
	}
	cancel1()
	close(releaseWorker)
	_ = staticResult(t, res1)
	// Drain any write queued on s2 before req1 cancellation completed and wait for retry drain.
	deadline := time.Now().Add(2 * time.Second)
	for {
		select {
		case w := <-s2.writes:
			s2.releaseQueue(w.queued)
		default:
		}
		if v := rt.Stats(); v.PendingRequests == 0 && v.QueuedBytes == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("permits not released after retry drain: %+v", rt.Stats())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestManagerWriteDeadlineDuringBufferAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const budget = 50 * time.Millisecond
		const capacity = 4096
		rt := accountingRuntime(t, diam.ServerLimits{MaxBufferedBytes: capacity})
		srv := &diam.Server{Runtime: rt, Handler: diam.HandlerFunc(func(diam.Conn, *diam.Message) {})}
		raw, peer := net.Pipe()
		defer func() { _ = peer.Close() }()
		c, err := srv.NewConn(raw)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		m, _, sessions := outboundThreePeerManager(t, [3]diam.Conn{c}, [3]bool{})
		m.cfg.Timers.Write = budget
		result := sendAsync(m, t.Context(), outboundRequest("a.example.net", "example.net"))
		w := takeAttempt(t, sessions[0])
		held, err := rt.ResourceController().Acquire(t.Context(), nil, resource.Buffered, capacity, resource.Policy)
		if err != nil {
			t.Fatal(err)
		}
		defer held.Release()
		time.Sleep(budget / 2) // already spent in the queue
		if sessions[0].writeOne(w) || c.Closed() {
			t.Fatal("buffer timeout retired the connection")
		}
		if !time.Now().Equal(w.deadline) {
			t.Fatalf("writer released at %v, want %v", time.Now(), w.deadline)
		}
		out := staticResult(t, result)
		var we *diam.WriteError
		if !errors.As(out.err, &we) || we.Delivery != diam.NotSent || we.Stage != diam.WriteGate || !errors.Is(we, os.ErrDeadlineExceeded) {
			t.Fatalf("write failure = %v", out.err)
		}
	})
}

func TestManagerRequestTimeoutReleasesBufferedWriter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const capacity = 4096
		rt := accountingRuntime(t, diam.ServerLimits{MaxBufferedBytes: capacity})
		srv := &diam.Server{Runtime: rt, Handler: diam.HandlerFunc(func(diam.Conn, *diam.Message) {})}
		raw, peer := net.Pipe()
		defer func() { _ = peer.Close() }()
		c, err := srv.NewConn(raw)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		m, _, sessions := outboundThreePeerManager(t, [3]diam.Conn{c}, [3]bool{true})
		m.cfg.Timers.Request = 50 * time.Millisecond
		m.cfg.Timers.Write = 5 * time.Second
		held, err := rt.ResourceController().Acquire(t.Context(), nil, resource.Buffered, capacity, resource.Policy)
		if err != nil {
			t.Fatal(err)
		}
		defer held.Release()
		start := time.Now()
		result := sendAsync(m, t.Context(), outboundRequest("a.example.net", "example.net"))
		synctest.Wait()
		// The sole writer holds the hop until writeOne returns, even if Send
		// has already released the logical request and published its result.
		heldHops := func() int {
			m.pendingMu.Lock()
			defer m.pendingMu.Unlock()
			return len(m.controls[sessions[0]])
		}
		if heldHops() != 1 {
			t.Fatal("writer did not reach buffer admission")
		}
		time.Sleep(m.cfg.Timers.Request)
		synctest.Wait()
		if out := staticResult(t, result); !errors.Is(out.err, ErrRequestTimeout) {
			t.Fatalf("Send = %v", out.err)
		}
		if hops := heldHops(); hops != 0 || time.Since(start) != m.cfg.Timers.Request || c.Closed() {
			t.Fatalf("writer still held %d hops at %v, closed=%t", hops, time.Since(start), c.Closed())
		}
	})
}
