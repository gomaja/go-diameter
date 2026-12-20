package peer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"
	"github.com/gomaja/go-diameter/diam/internal/logtest"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
	"github.com/gomaja/go-diameter/diam/sm"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

func awaitEligible(t *testing.T, m *Manager, want bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, p := range m.Peers() {
			if p.Eligible == want {
				return
			}
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("peer Eligible never reached %v: %+v", want, m.Peers())
}

func testDPR(cause sm.DisconnectCause) *diam.Message {
	m := diam.NewMessage(diam.DisconnectPeer, diam.RequestFlag, 0, 0, 0, dict.Default)
	m.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("known.example.net")))
	m.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	m.AddAVP(diam.NewAVP(avp.DisconnectCause, avp.Mbit, 0, datatype.Enumerated(cause)))
	return m
}

func assertCleanAccounting(t *testing.T, m *Manager, extra ...*session) {
	t.Helper()
	if got := m.activeSends.Load(); got != 0 {
		t.Fatalf("activeSends = %d, want 0", got)
	}
	if got := m.activeHandlers.Load(); got != 0 {
		t.Fatalf("activeHandlers = %d, want 0", got)
	}
	m.pendingMu.Lock()
	if len(m.pending) != 0 {
		m.pendingMu.Unlock()
		t.Fatalf("pending map not empty: %v", m.pending)
	}
	if len(m.controls) != 0 {
		m.pendingMu.Unlock()
		t.Fatalf("controls map not empty: %v", m.controls)
	}
	m.pendingMu.Unlock()
	m.mu.RLock()
	for host, a := range m.peers {
		m.pendingMu.Lock()
		pc := a.pendingCount
		m.pendingMu.Unlock()
		if pc != 0 {
			m.mu.RUnlock()
			t.Fatalf("peer %s pendingCount = %d, want 0", host, pc)
		}
	}
	seen := make(map[*session]struct{}, len(m.sessions)+len(extra))
	sessions := make([]*session, 0, len(m.sessions)+len(extra))
	for _, s := range m.sessions {
		seen[s] = struct{}{}
		sessions = append(sessions, s)
	}
	m.mu.RUnlock()
	for _, s := range extra {
		if s == nil {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			sessions = append(sessions, s)
		}
	}
	for _, s := range sessions {
		if got := s.handlersInFlight.Load(); got != 0 {
			t.Fatalf("session handlersInFlight = %d, want 0", got)
		}
		s.coreMu.Lock()
		nHeld := len(s.held)
		nCoreWrites := len(s.coreWrites)
		s.coreMu.Unlock()
		if nHeld != 0 {
			t.Fatalf("session held queue not empty: %d", nHeld)
		}
		if nCoreWrites != 0 {
			t.Fatalf("session coreWrites not empty: %d", nCoreWrites)
		}
		s.execMu.Lock()
		appExec := s.appExec
		overloadExec := s.overloadExec
		s.execMu.Unlock()
		if appExec != nil {
			appExec.mu.Lock()
			running, count := appExec.running, appExec.count
			appExec.mu.Unlock()
			if running != 0 || count != 0 {
				t.Fatalf("appExec running=%d count=%d, want 0/0", running, count)
			}
		}
		if overloadExec != nil {
			overloadExec.mu.Lock()
			running, count := overloadExec.running, overloadExec.count
			overloadExec.mu.Unlock()
			if running != 0 || count != 0 {
				t.Fatalf("overloadExec running=%d count=%d, want 0/0", running, count)
			}
		}
		if s.requests != nil && s.requests.HasPending() {
			t.Fatal("session native PendingRequests still has pending entries")
		}
	}
}

// outboundThreePeerManager sets up three eligible peers A, B, C backed by
// controllable fakeConns and returns them in route order.
func outboundThreePeerManager(t *testing.T, conns [3]diam.Conn, startWriters [3]bool) (*Manager, [3]*actor, [3]*session) {
	t.Helper()
	testDict := newTestDictionary(creditcontrol.Dictionary())
	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: testSettings("local.example.net", testDict),
		Timers:   Timers{Request: 2 * time.Second, Closing: 200 * time.Millisecond, Write: 500 * time.Millisecond},
		Limits:   Limits{Events: 8, WriteQueue: 2, PendingPerPeer: 16},
	})
	if err != nil {
		t.Fatal(err)
	}
	names := [3]datatype.DiameterIdentity{"a.example.net", "b.example.net", "c.example.net"}
	var actors [3]*actor
	var sessions [3]*session
	for i, name := range names {
		c := conns[i]
		if c == nil {
			c = newFakeConn(testDict)
		}
		a := &actor{
			m:      m,
			cfg:    PeerConfig{Host: name},
			events: make(chan event, 16),
			done:   make(chan struct{}),
			state:  IOpen,
			meta:   &smpeer.Metadata{OriginHost: name, OriginRealm: "example.net", Applications: []uint32{4}},
		}
		s := &session{
			m:             m,
			c:             c,
			actor:         a,
			gen:           1,
			writes:        make(chan writeRequest, 2+16),
			appWriteLimit: 2,
			ingress:       make(chan incoming, 8),
			closed:        make(chan struct{}),
		}
		a.i, a.active = s, s
		a.publishHealth(WatchdogOkay, nil)
		close(a.done)
		m.peers[identity(name)] = a
		m.sessions[c] = s
		actors[i] = a
		sessions[i] = s
		if startWriters[i] {
			m.wg.Add(1)
			go s.writer()
		}
	}
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: names[:]}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, s := range sessions {
			s.close()
		}
		close(m.done)
		m.wg.Wait()
	})
	return m, actors, sessions
}

type localNotSentConn struct {
	*fakeConn
	err error
}

func (c *localNotSentConn) Write([]byte) (int, error) { return 0, c.err }
func (c *localNotSentConn) WriteStream([]byte, uint) (int, error) {
	return 0, c.err
}
func (c *localNotSentConn) WriteContext(context.Context, []byte) (int, error) {
	return 0, c.err
}
func (c *localNotSentConn) WriteStreamContext(context.Context, []byte, uint) (int, error) {
	return 0, c.err
}

// TestFailoverSecondUnsentQueueFullAndImmediateNotSent verifies retry ownership
// across consecutive unsent rejections: A NotSent -> B queue full -> C success
// and A NotSent -> B immediate NotSent (before failovering clears) -> C success.
func TestFailoverSecondUnsentQueueFullAndImmediateNotSent(t *testing.T) {
	notSentErr := &diam.WriteError{Stage: diam.WriteTransport, Delivery: diam.NotSent, Err: errors.New("message too long")}

	t.Run("A-NotSent-B-QueueFull-C-Success", func(t *testing.T) {
		testDict := newTestDictionary(creditcontrol.Dictionary())
		connA := &localNotSentConn{fakeConn: newFakeConn(testDict), err: notSentErr}
		m, _, sessions := outboundThreePeerManager(t, [3]diam.Conn{connA, nil, nil}, [3]bool{true, false, false})

		// Saturate B's application write queue limit (appWriteLimit == 2).
		sessions[1].writes <- writeRequest{msg: outboundRequest("", "example.net")}
		sessions[1].writes <- writeRequest{msg: outboundRequest("", "example.net")}

		resCh := sendAsync(m, context.Background(), outboundRequest("", "example.net"))

		// C must receive the request promptly with T clear, well before Timers.Request.
		cReq := nextWrite(t, sessions[2])
		if cReq.Header.CommandFlags&diam.RetransmittedFlag != 0 {
			t.Fatalf("request on C set T bit after unsent A and queue-full B: %+v", cReq.Header)
		}
		if connA.Closed() || sessions[1].c.Closed() {
			t.Fatal("unsent rejections closed healthy peer connections")
		}
		m.receiveAnswer(sessions[2], cReq.Answer(diam.Success))
		select {
		case res := <-resCh:
			if res.err != nil || res.answer == nil {
				t.Fatalf("Send = %+v, want answer", res)
			}
		case <-time.After(time.Second):
			t.Fatal("Send stranded after second unsent rejection")
		}
		assertCleanAccounting(t, m)
	})

	t.Run("A-NotSent-B-ImmediateNotSent-C-Success", func(t *testing.T) {
		testDict := newTestDictionary(creditcontrol.Dictionary())
		connA := &localNotSentConn{fakeConn: newFakeConn(testDict), err: notSentErr}
		connB := &localNotSentConn{fakeConn: newFakeConn(testDict), err: notSentErr}
		m, _, sessions := outboundThreePeerManager(t, [3]diam.Conn{connA, connB, nil}, [3]bool{true, true, false})

		// Delay retryWithCause right after B's queue admission so B's writer
		// executes failoverUnsentAttempt while p.failovering is still true.
		bWriterDone := make(chan struct{})
		sessions[1].afterAdmission = func() {
			deadline := time.Now().Add(time.Second)
			for time.Now().Before(deadline) {
				m.pendingMu.Lock()
				n := len(m.pending[sessions[1]])
				m.pendingMu.Unlock()
				if n == 0 {
					close(bWriterDone)
					return
				}
				time.Sleep(time.Millisecond)
			}
		}

		resCh := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
		select {
		case <-bWriterDone:
		case <-time.After(time.Second):
			t.Fatal("B writer did not process NotSent before afterAdmission returned")
		}

		cReq := nextWrite(t, sessions[2])
		if cReq.Header.CommandFlags&diam.RetransmittedFlag != 0 {
			t.Fatalf("request on C set T bit after unsent A and B: %+v", cReq.Header)
		}
		m.receiveAnswer(sessions[2], cReq.Answer(diam.Success))
		select {
		case res := <-resCh:
			if res.err != nil || res.answer == nil {
				t.Fatalf("Send = %+v, want answer", res)
			}
		case <-time.After(time.Second):
			t.Fatal("Send stranded after B immediate NotSent")
		}
		assertCleanAccounting(t, m)
	})

	t.Run("A-NotSent-B-ImmediateNotSent-NoC-ReturnsError", func(t *testing.T) {
		testDict := newTestDictionary(creditcontrol.Dictionary())
		connA := &localNotSentConn{fakeConn: newFakeConn(testDict), err: notSentErr}
		connB := &localNotSentConn{fakeConn: newFakeConn(testDict), err: notSentErr}
		m, _, sessions := outboundThreePeerManager(t, [3]diam.Conn{connA, connB, nil}, [3]bool{true, true, false})
		if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
			t.Fatal(err)
		}
		sessions[1].afterAdmission = func() {
			deadline := time.Now().Add(time.Second)
			for time.Now().Before(deadline) {
				m.pendingMu.Lock()
				n := len(m.pending[sessions[1]])
				m.pendingMu.Unlock()
				if n == 0 {
					return
				}
				time.Sleep(time.Millisecond)
			}
		}

		resCh := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
		select {
		case res := <-resCh:
			if !errors.Is(res.err, notSentErr) {
				t.Fatalf("Send err = %v, want %v", res.err, notSentErr)
			}
		case <-time.After(time.Second):
			t.Fatal("Send waited for request timeout instead of completing after B NotSent")
		}
		assertCleanAccounting(t, m)
	})
}

// TestQueuedRequestFailoverKeepsTClearAcrossSuspectEOFAndRetire verifies that a
// request queued in s.writes without ever entering physical publication keeps T
// clear across SUSPECT, EOF, and SCTP retirement, while a previously
// transmitted request retains T=1 and its End-to-End ID across subsequent
// unsent retries.
func TestQueuedRequestFailoverKeepsTClearAcrossSuspectEOFAndRetire(t *testing.T) {
	for _, trigger := range []string{"suspect", "eof", "retire"} {
		t.Run(trigger, func(t *testing.T) {
			m, actors, sessions := outboundTestManager(t)
			if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
				t.Fatal(err)
			}

			// Request X is physically writing/transmitted; request Y remains queued (writing == false).
			resX := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
			reqX := nextWrite(t, sessions[0])
			resY := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
			reqY := nextQueuedWrite(t, sessions[0])

			switch trigger {
			case "suspect":
				actors[0].publishWatchdog(WatchdogSuspect, errors.New("silent"))
			case "eof":
				sessions[0].close()
			case "retire":
				m.mu.Lock()
				m.sessions[sessions[0].c] = sessions[0]
				m.mu.Unlock()
				if err := m.HandleRetire(sessions[0].c, diam.SCTPAssociationRestart); err != nil {
					t.Fatalf("HandleRetire: %v", err)
				}
			}

			got := make(map[uint32]*diam.Message, 2)
			for range 2 {
				msg := nextWrite(t, sessions[1])
				got[msg.Header.EndToEndID] = msg
			}
			retryX := got[reqX.Header.EndToEndID]
			retryY := got[reqY.Header.EndToEndID]
			if retryX == nil || retryY == nil {
				t.Fatalf("missing failover writes on B: got=%v", got)
			}
			if retryX.Header.CommandFlags&diam.RetransmittedFlag == 0 {
				t.Fatalf("%s: transmitted request X lost T bit: %+v", trigger, retryX.Header)
			}
			if retryY.Header.CommandFlags&diam.RetransmittedFlag != 0 {
				t.Fatalf("%s: queued unsent request Y set T bit on first transmission: %+v", trigger, retryY.Header)
			}
			m.receiveAnswer(sessions[1], retryX.Answer(diam.Success))
			m.receiveAnswer(sessions[1], retryY.Answer(diam.Success))
			if r := <-resX; r.err != nil {
				t.Fatalf("X failed: %v", r.err)
			}
			if r := <-resY; r.err != nil {
				t.Fatalf("Y failed: %v", r.err)
			}
			assertCleanAccounting(t, m)
		})
	}

	t.Run("prior-tx-followed-by-unsent-retry-keeps-T1-and-E2E", func(t *testing.T) {
		testDict := newTestDictionary(creditcontrol.Dictionary())
		notSentErr := &diam.WriteError{Stage: diam.WriteTransport, Delivery: diam.NotSent, Err: errors.New("emsgsize")}
		connB := &localNotSentConn{fakeConn: newFakeConn(testDict), err: notSentErr}
		m, _, sessions := outboundThreePeerManager(t, [3]diam.Conn{nil, connB, nil}, [3]bool{false, true, false})

		resCh := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
		first := nextWrite(t, sessions[0])
		// A already transmitted; now A closes, B rejects with NotSent, and C succeeds.
		sessions[0].close()

		cReq := nextWrite(t, sessions[2])
		if cReq.Header.EndToEndID != first.Header.EndToEndID {
			t.Fatalf("C End-to-End ID = %d, want %d", cReq.Header.EndToEndID, first.Header.EndToEndID)
		}
		if cReq.Header.CommandFlags&diam.RetransmittedFlag == 0 {
			t.Fatalf("C lost T=1 after prior transmission on A and unsent failure on B: %+v", cReq.Header)
		}
		m.receiveAnswer(sessions[2], cReq.Answer(diam.Success))
		if res := <-resCh; res.err != nil || res.answer == nil {
			t.Fatalf("Send = %+v", res)
		}
		assertCleanAccounting(t, m)
	})
}

type blockedCloseNetConn struct {
	net.Conn
	closeEntered chan struct{}
	closeGate    chan struct{}
	closeOnce    sync.Once
}

func (c *blockedCloseNetConn) Close() error {
	c.closeOnce.Do(func() { close(c.closeEntered) })
	<-c.closeGate
	return c.Conn.Close()
}

// TestManagerCloseRespectsDeadlineWithBlockedPhysicalClose verifies that a slow
// or blocked physical transport Close cannot stall Manager.Close past its
// context deadline, and that releasing the transport still finishes cleanup.
func TestManagerCloseRespectsDeadlineWithBlockedPhysicalClose(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: testSettings("local.example.net", testDict),
		Timers:   Timers{Closing: 5 * time.Second, Request: 5 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{Host: "known.example.net", NoAutoReconnect: true}); err != nil {
		t.Fatal(err)
	}
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"known.example.net"}}}); err != nil {
		t.Fatal(err)
	}

	c1, c2 := net.Pipe()
	defer func() { _ = c2.Close() }()
	blocked := &blockedCloseNetConn{
		Conn:         c1,
		closeEntered: make(chan struct{}),
		closeGate:    make(chan struct{}),
	}
	var releaseOnce sync.Once
	releaseClose := func() { releaseOnce.Do(func() { close(blocked.closeGate) }) }
	t.Cleanup(releaseClose)

	srv := &diam.Server{Dict: testDict}
	if err := m.BindServer(srv); err != nil {
		t.Fatal(err)
	}
	dconn, err := srv.NewConn(blocked)
	if err != nil {
		t.Fatal(err)
	}
	s := m.acceptConnection(dconn)
	if s == nil {
		t.Fatal("acceptConnection returned nil")
	}

	// Open via CER/CEA on c2.
	write(t, c2, capabilitiesExchangeRequest(t))
	if code(t, read(t, c2)) != diam.Success {
		t.Fatal("CEA failed")
	}
	awaitEligible(t, m, true)

	// Start an outbound Send that will be pending when Close expires.
	sendRes := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
	_ = read(t, c2) // consume outbound request so it is in flight

	closeCtx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	start := time.Now()
	closeErr := m.Close(closeCtx, sm.DisconnectRebooting)
	elapsed := time.Since(start)
	if !errors.Is(closeErr, context.DeadlineExceeded) {
		t.Fatalf("Manager.Close err = %v, want DeadlineExceeded", closeErr)
	}
	if elapsed > 600*time.Millisecond {
		t.Fatalf("Manager.Close blocked for %v past 80ms deadline", elapsed)
	}

	// Pending Send must already have settled immediately upon forced close.
	select {
	case res := <-sendRes:
		if !errors.Is(res.err, ErrFailover) {
			t.Fatalf("Send err after force close = %v, want ErrFailover", res.err)
		}
	case <-time.After(time.Second):
		t.Fatal("Send did not settle after forced Close")
	}

	select {
	case <-blocked.closeEntered:
	case <-time.After(time.Second):
		t.Fatal("async transport Close was not invoked")
	}

	// Releasing the blocked physical Close must allow Manager shutdown to finish.
	releaseClose()
	select {
	case <-m.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Manager.closed did not finish after releasing blocked Close")
	}
	assertCleanAccounting(t, m)
}

// TestPriorityShutdownOvertakingConnGoneSettlesAllPending verifies that when
// priority stopCh overtakes a queued connGone after closeObserved(), every
// pending request settles immediately with zero leaked pendingCount.
func TestPriorityShutdownOvertakingConnGoneSettlesAllPending(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: testSettings("local.example.net", testDict),
		Timers:   Timers{Closing: 200 * time.Millisecond, Request: 5 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{Host: "known.example.net", NoAutoReconnect: true}); err != nil {
		t.Fatal(err)
	}
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"known.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &diam.Server{Dict: testDict}
	if err := m.BindServer(srv); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(l) }()
	defer func() { _ = srv.Shutdown(context.Background()) }()

	remote, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	write(t, remote, capabilitiesExchangeRequest(t))
	if code(t, read(t, remote)) != diam.Success {
		t.Fatal("CEA failed")
	}
	awaitEligible(t, m, true)

	// Send one request and confirm it reached the wire.
	sendRes := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
	_ = read(t, remote)

	// Pause the actor via testHook so EOF (closeObserved + connGone) queues
	// behind the hook while Manager.Close signals priority stopCh.
	m.mu.RLock()
	a := m.peers["known.example.net"]
	s := a.activeSession.Load()
	m.mu.RUnlock()
	entered := make(chan struct{})
	release := make(chan struct{})
	a.post(event{testHook: func() {
		close(entered)
		<-release
	}})
	<-entered

	// Trigger EOF so watch() runs closeObserved() and dispatch() queues connGone.
	_ = remote.Close()
	select {
	case <-s.closed:
	case <-time.After(time.Second):
		t.Fatal("session did not observe remote EOF")
	}
	// Give dispatch() time to enqueue connGone onto a.events behind testHook
	// and assert the ordering was genuinely established before Manager.Close.
	deadline := time.Now().Add(time.Second)
	for len(a.events) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(a.events) == 0 {
		close(release)
		t.Fatal("connGone was not queued behind testHook before Manager.Close")
	}

	closeDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		closeDone <- m.Close(ctx, sm.DisconnectRebooting)
	}()
	// Wait until Manager.Close closes a.stopCh so priority select runs stop first.
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-a.stopCh:
			goto signaled
		default:
			time.Sleep(time.Millisecond)
		}
	}
	t.Fatal("Manager.Close did not signal a.stopCh")
signaled:
	close(release)

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Manager.Close = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Manager.Close timed out")
	}
	select {
	case res := <-sendRes:
		if !errors.Is(res.err, ErrFailover) {
			t.Fatalf("Send err = %v, want ErrFailover", res.err)
		}
	case <-time.After(time.Second):
		t.Fatal("Send stayed pending past Manager.Close after priority stop overtook connGone")
	}
	assertCleanAccounting(t, m)
}

// TestOverloadSubmissionRacingManagerClose exercises both handler-queue
// saturation and Drain rejection racing Manager.Close under -race to verify
// zero WaitGroup misuse, late admission, or accounting drift.
func TestOverloadSubmissionRacingManagerClose(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	for _, mode := range []string{"saturation", "drain"} {
		t.Run(mode, func(t *testing.T) {
			for range 10 {
				m, err := New(Config{
					Logger:   logtest.New().Logger(),
					Settings: testSettings("local.example.net", testDict),
					Timers:   Timers{Closing: 100 * time.Millisecond},
					Limits:   Limits{HandlersPerConnection: 1, ApplicationQueue: 1},
				})
				if err != nil {
					t.Fatal(err)
				}
				if err := m.AddPeer(PeerConfig{Host: "known.example.net", NoAutoReconnect: true}); err != nil {
					t.Fatal(err)
				}
				fc := newFakeConn(testDict)
				m.mu.RLock()
				a := m.peers["known.example.net"]
				m.mu.RUnlock()
				s := m.newSession(fc, a, 1, false)
				if s == nil {
					t.Fatal("newSession returned nil")
				}
				var block chan struct{}
				if mode == "drain" {
					_ = m.Drain(context.Background())
				} else {
					block = make(chan struct{})
					m.HandleIdx(diam.CommandIndex{AppID: 4, Code: diam.ReAuth, Request: true}, diam.HandlerFunc(func(diam.Conn, *diam.Message) {
						<-block
					}))
					// Saturate the single worker and single queue slot.
					for range 2 {
						m.wg.Add(1)
						s.handlersInFlight.Add(1)
						m.activeHandlers.Add(1)
						s.dispatchRequest(handlerApplicationRequest(t))
					}
				}

				var wg sync.WaitGroup
				req := handlerApplicationRequest(t)
				for range 8 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						s.enqueueOverloadRejection(req)
					}()
				}
				if block != nil {
					go func() {
						time.Sleep(2 * time.Millisecond)
						close(block)
					}()
				}
				closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				err = m.Close(closeCtx, sm.DisconnectRebooting)
				cancel()
				if err != nil {
					t.Fatalf("Manager.Close: %v", err)
				}
				wg.Wait()
				assertCleanAccounting(t, m, s)
			}
		})
	}

	t.Run("deterministic-barrier", func(t *testing.T) {
		m, err := New(Config{
			Logger:   logtest.New().Logger(),
			Settings: testSettings("local.example.net", testDict),
			Timers:   Timers{Closing: 100 * time.Millisecond},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.AddPeer(PeerConfig{Host: "known.example.net", NoAutoReconnect: true}); err != nil {
			t.Fatal(err)
		}
		fc := newFakeConn(testDict)
		m.mu.RLock()
		a := m.peers["known.example.net"]
		m.mu.RUnlock()
		s := m.newSession(fc, a, 1, false)
		if s == nil {
			t.Fatal("newSession returned nil")
		}
		entered := make(chan struct{})
		release := make(chan struct{})
		s.beforeOverloadAddWork = func() {
			close(entered)
			<-release
		}
		var workReleased atomic.Bool
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.enqueueOverloadRejectionWithWork(handlerApplicationRequest(t), func() {
				workReleased.Store(true)
			})
		}()
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("overload submission did not reach beforeOverloadAddWork barrier")
		}

		// Close the Manager completely (all actors/workers exit, m.wg.Wait returns).
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := m.Close(closeCtx, sm.DisconnectRebooting); err != nil {
			t.Fatalf("Manager.Close: %v", err)
		}
		// Release the paused overload submitter AFTER final worker exit.
		close(release)
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("overload submission did not finish after barrier release")
		}
		if !workReleased.Load() {
			t.Fatal("rejected overload submission did not release transport work token")
		}
		assertCleanAccounting(t, m, s)
	})
}

// TestHeldInputsPreserveHalfCloseAndFatalReplyDuringSendingCEA verifies that
// inputs held during SendingCEA retain transport work tracking (for pipelined
// TCP half-close) and fatal-reply completion barriers (for pipelined fatal
// malformed requests).
func TestHeldInputsPreserveHalfCloseAndFatalReplyDuringSendingCEA(t *testing.T) {
	t.Run("pipelined-CER-AppReq-FIN", func(t *testing.T) {
		testDict := newTestDictionary(creditcontrol.Dictionary())
		m, err := New(Config{
			Logger:   logtest.New().Logger(),
			Settings: testSettings("local.example.net", testDict),
			Timers:   Timers{CER: 2 * time.Second, Closing: 500 * time.Millisecond},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.AddPeer(PeerConfig{Host: "known.example.net", NoAutoReconnect: true}); err != nil {
			t.Fatal(err)
		}
		m.HandleIdx(diam.CommandIndex{AppID: 4, Code: diam.ReAuth, Request: true}, diam.HandlerFunc(func(c diam.Conn, req *diam.Message) {
			ans := req.Answer(diam.Success)
			ans.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("local.example.net")))
			ans.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
			_, _ = ans.WriteTo(c)
		}))

		ceaEntered := make(chan struct{})
		releaseCEA := make(chan struct{})
		var ceaOnce sync.Once
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &diam.Server{
			Dict: testDict,
			OnNewConnection: func(c diam.Conn) {
				if s := m.getSession(c); s != nil {
					s.beforePublication = func(msg *diam.Message) {
						if msg.Header.CommandCode == diam.CapabilitiesExchange && msg.Header.CommandFlags&diam.RequestFlag == 0 {
							ceaOnce.Do(func() {
								close(ceaEntered)
								<-releaseCEA
							})
						}
					}
				}
			},
		}
		if err := m.BindServer(srv); err != nil {
			t.Fatal(err)
		}
		go func() { _ = srv.Serve(l) }()
		defer closeManager(t, m, srv)

		tcpConn, err := net.DialTCP("tcp", nil, l.Addr().(*net.TCPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tcpConn.Close() }()

		// Pipeline CER + application request + TCP CloseWrite (half-close).
		write(t, tcpConn, capabilitiesExchangeRequest(t))
		<-ceaEntered
		req := handlerApplicationRequest(t)
		req.Header.HopByHopID = 7771
		write(t, tcpConn, req)
		if err := tcpConn.CloseWrite(); err != nil {
			t.Fatal(err)
		}

		// Wait until the pipelined request is held in s.held before releasing CEA.
		m.mu.RLock()
		a := m.peers["known.example.net"]
		m.mu.RUnlock()
		deadline := time.Now().Add(time.Second)
		for {
			m.mu.RLock()
			var s *session
			for _, cand := range m.sessions {
				if owner, _ := cand.binding(); owner == a {
					s = cand
					break
				}
			}
			m.mu.RUnlock()
			if s != nil {
				s.coreMu.Lock()
				nHeld := len(s.held)
				s.coreMu.Unlock()
				if nHeld >= 1 {
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatal("pipelined request was not held during SendingCEA")
			}
			time.Sleep(time.Millisecond)
		}

		// Give the reader loop a moment to observe FIN and wait on c.hwg.
		time.Sleep(20 * time.Millisecond)
		close(releaseCEA)

		cea := read(t, tcpConn)
		if cea.Header.CommandCode != diam.CapabilitiesExchange || code(t, cea) != diam.Success {
			t.Fatalf("first reply = %+v, want 2001 CEA", cea.Header)
		}
		ans := read(t, tcpConn)
		if ans.Header.HopByHopID != 7771 || code(t, ans) != diam.Success {
			t.Fatalf("second reply = %+v, want 2001 application answer", ans.Header)
		}
	})

	t.Run("pipelined-CER-FatalMalformedReq", func(t *testing.T) {
		testDict := newTestDictionary(creditcontrol.Dictionary())
		m, err := New(Config{
			Logger:   logtest.New().Logger(),
			Settings: testSettings("local.example.net", testDict),
			Timers:   Timers{CER: 2 * time.Second, Closing: 500 * time.Millisecond},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.AddPeer(PeerConfig{Host: "known.example.net", NoAutoReconnect: true}); err != nil {
			t.Fatal(err)
		}

		ceaEntered := make(chan struct{})
		releaseCEA := make(chan struct{})
		var ceaOnce sync.Once
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &diam.Server{
			Dict: testDict,
			OnNewConnection: func(c diam.Conn) {
				if s := m.getSession(c); s != nil {
					s.beforePublication = func(msg *diam.Message) {
						if msg.Header.CommandCode == diam.CapabilitiesExchange && msg.Header.CommandFlags&diam.RequestFlag == 0 {
							ceaOnce.Do(func() {
								close(ceaEntered)
								<-releaseCEA
							})
						}
					}
				}
			},
		}
		if err := m.BindServer(srv); err != nil {
			t.Fatal(err)
		}
		go func() { _ = srv.Serve(l) }()
		defer closeManager(t, m, srv)

		tcpConn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tcpConn.Close() }()

		write(t, tcpConn, capabilitiesExchangeRequest(t))
		<-ceaEntered

		// Craft a fatal malformed request (unsupported Diameter version 2 ->
		// fatal MessageError 5011 requiring an error answer before close).
		bad := handlerApplicationRequest(t)
		bad.Header.HopByHopID = 8881
		wire, err := bad.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		wire[0] = 2 // Diameter version != 1 -> fatal UnsupportedVersion (5011)
		if _, err := tcpConn.Write(wire); err != nil {
			t.Fatal(err)
		}

		// Wait for the fatal error input to enter s.held while CEA is gated.
		m.mu.RLock()
		a := m.peers["known.example.net"]
		m.mu.RUnlock()
		deadline := time.Now().Add(time.Second)
		for {
			m.mu.RLock()
			var s *session
			for _, cand := range m.sessions {
				if owner, _ := cand.binding(); owner == a {
					s = cand
					break
				}
			}
			m.mu.RUnlock()
			if s != nil {
				s.coreMu.Lock()
				nHeld := len(s.held)
				s.coreMu.Unlock()
				if nHeld >= 1 {
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatal("pipelined fatal malformed request was not held during SendingCEA")
			}
			time.Sleep(time.Millisecond)
		}

		// Keep CEA gated briefly to prove HandleMessageError is waiting on the
		// held fatalReplyCompletion instead of returning immediately and closing TCP.
		time.Sleep(30 * time.Millisecond)
		close(releaseCEA)

		cea := read(t, tcpConn)
		if cea.Header.CommandCode != diam.CapabilitiesExchange || code(t, cea) != diam.Success {
			t.Fatalf("first reply = %+v, want 2001 CEA", cea.Header)
		}
		errAns := read(t, tcpConn)
		if errAns.Header.HopByHopID != 8881 || code(t, errAns) != diam.UnsupportedVersion {
			t.Fatalf("second reply = %+v (code %d), want 5011 UnsupportedVersion", errAns.Header, code(t, errAns))
		}
	})
}

type syntheticTimeoutSCTPConn struct {
	mu            sync.Mutex
	writeDeadline time.Time
	outStreams    uint16
	closed        atomic.Bool
	aborted       atomic.Bool
	readCh        chan []byte
	closedCh      chan struct{}
	closeOnce     sync.Once
}

func newSyntheticTimeoutSCTPConn(outStreams uint16) *syntheticTimeoutSCTPConn {
	return &syntheticTimeoutSCTPConn{
		outStreams: outStreams,
		readCh:     make(chan []byte, 4),
		closedCh:   make(chan struct{}),
	}
}

func (c *syntheticTimeoutSCTPConn) Read(b []byte) (int, error) {
	n, _, err := c.ReadAny(b)
	return n, err
}
func (c *syntheticTimeoutSCTPConn) ReadAny(b []byte) (int, uint, error) {
	select {
	case data := <-c.readCh:
		return copy(b, data), 0, nil
	case <-c.closedCh:
		return 0, 0, io.EOF
	}
}
func (c *syntheticTimeoutSCTPConn) ReadStream(b []byte, _ uint) (int, error) {
	n, _, err := c.ReadAny(b)
	return n, err
}
func (c *syntheticTimeoutSCTPConn) ReadAtLeast(b []byte, _ int, _ uint) (int, uint, error) {
	return c.ReadAny(b)
}
func (c *syntheticTimeoutSCTPConn) SetCurrentStream(s uint) uint { return s }
func (c *syntheticTimeoutSCTPConn) Write(b []byte) (int, error)  { return c.WriteStream(b, 0) }
func (c *syntheticTimeoutSCTPConn) WriteStream(b []byte, _ uint) (int, error) {
	return c.WriteStreamContext(context.Background(), b, 0)
}
func (c *syntheticTimeoutSCTPConn) WriteContext(ctx context.Context, b []byte) (int, error) {
	return c.WriteStreamContext(ctx, b, 0)
}
func (c *syntheticTimeoutSCTPConn) WriteStreamContext(ctx context.Context, _ []byte, _ uint) (int, error) {
	c.mu.Lock()
	dl := c.writeDeadline
	c.mu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	var timer *time.Timer
	var timerCh <-chan time.Time
	if !dl.IsZero() {
		timer = time.NewTimer(max(0, time.Until(dl)))
		defer timer.Stop()
		timerCh = timer.C
	}
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-timerCh:
		return 0, os.ErrDeadlineExceeded
	case <-c.closedCh:
		return 0, net.ErrClosed
	}
}
func (c *syntheticTimeoutSCTPConn) Close() error {
	c.closed.Store(true)
	c.closeOnce.Do(func() { close(c.closedCh) })
	return nil
}
func (c *syntheticTimeoutSCTPConn) Abort() error {
	c.aborted.Store(true)
	return c.Close()
}
func (c *syntheticTimeoutSCTPConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3868}
}
func (c *syntheticTimeoutSCTPConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3869}
}
func (c *syntheticTimeoutSCTPConn) SetDeadline(t time.Time) error {
	return c.SetWriteDeadline(t)
}
func (c *syntheticTimeoutSCTPConn) SetReadDeadline(time.Time) error { return nil }
func (c *syntheticTimeoutSCTPConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return nil
}
func (c *syntheticTimeoutSCTPConn) CurrentStream() uint                             { return 0 }
func (c *syntheticTimeoutSCTPConn) CurrentWriterStream() uint                       { return 0 }
func (c *syntheticTimeoutSCTPConn) SetWriterStream(s uint) uint                     { return s }
func (c *syntheticTimeoutSCTPConn) ResetWriterStream()                              {}
func (c *syntheticTimeoutSCTPConn) ResetCurrentStream()                             {}
func (c *syntheticTimeoutSCTPConn) OutboundStreams() uint16                         { return c.outStreams }
func (c *syntheticTimeoutSCTPConn) SetErrorHandler(diam.MutistreamConnErrorHandler) {}

var (
	_ diam.MultistreamConn          = (*syntheticTimeoutSCTPConn)(nil)
	_ diam.MultistreamContextWriter = (*syntheticTimeoutSCTPConn)(nil)
)

// TestSCTPWriteTimeoutPolicyConsistentAcrossQueueDelay verifies that manager
// write-timeout ownership stays consistent across zero delay, sub-threshold
// delay, supra-threshold delay, and tighter caller deadlines under both
// SCTPWriteTimeoutClose and SCTPWriteTimeoutKeep.
func TestSCTPWriteTimeoutPolicyConsistentAcrossQueueDelay(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	const writeBudget = 120 * time.Millisecond

	for _, policy := range []diam.SCTPWriteTimeoutPolicy{diam.SCTPWriteTimeoutClose, diam.SCTPWriteTimeoutKeep} {
		policyName := "close"
		if policy == diam.SCTPWriteTimeoutKeep {
			policyName = "keep"
		}
		for _, tc := range []struct {
			name          string
			queueDelay    time.Duration
			callerTimeout time.Duration
			expectClosed  bool
		}{
			{"zero-delay", 0, 0, policy == diam.SCTPWriteTimeoutClose},
			{"below-threshold-delay", 4 * time.Millisecond, 0, policy == diam.SCTPWriteTimeoutClose},
			{"above-threshold-delay", 25 * time.Millisecond, 0, policy == diam.SCTPWriteTimeoutClose},
			{"tighter-caller-deadline", 20 * time.Millisecond, 45 * time.Millisecond, false},
		} {
			t.Run(policyName+"/"+tc.name, func(t *testing.T) {
				rawA := newSyntheticTimeoutSCTPConn(4)
				srv := &diam.Server{
					Dict:                   testDict,
					WriteTimeout:           writeBudget,
					SCTPWriteTimeoutPolicy: policy,
					Handler:                diam.HandlerFunc(func(diam.Conn, *diam.Message) {}),
				}
				dconnA, err := srv.NewConn(rawA)
				if err != nil {
					t.Fatal(err)
				}
				defer dconnA.Close()

				m, _, sessions := outboundThreePeerManager(t, [3]diam.Conn{dconnA, nil, nil}, [3]bool{true, false, false})
				m.cfg.Timers.Write = writeBudget
				if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
					t.Fatal(err)
				}
				if tc.queueDelay > 0 {
					sessions[0].beforePublication = func(*diam.Message) {
						time.Sleep(tc.queueDelay)
					}
				}

				ctx := context.Background()
				var cancel context.CancelFunc
				if tc.callerTimeout > 0 {
					ctx, cancel = context.WithTimeout(ctx, tc.callerTimeout)
					defer cancel()
				}
				resCh := sendAsync(m, ctx, outboundRequest("", "example.net"))

				if tc.callerTimeout > 0 {
					select {
					case res := <-resCh:
						if !errors.Is(res.err, context.DeadlineExceeded) {
							t.Fatalf("caller deadline err = %v, want DeadlineExceeded", res.err)
						}
					case <-time.After(time.Second):
						t.Fatal("timed out waiting for caller deadline cancellation")
					}
				} else {
					bReq := nextWrite(t, sessions[1])
					if bReq.Header.CommandFlags&diam.RetransmittedFlag != 0 && !tc.expectClosed {
						t.Fatalf("SCTPWriteTimeoutKeep set T bit on unsent failover: %+v", bReq.Header)
					}
					m.receiveAnswer(sessions[1], bReq.Answer(diam.Success))
					select {
					case res := <-resCh:
						if res.err != nil || res.answer == nil {
							t.Fatalf("failover Send = %+v", res)
						}
					case <-time.After(time.Second):
						t.Fatal("failover Send timed out")
					}
				}

				if gotClosed := dconnA.Closed() || rawA.closed.Load(); gotClosed != tc.expectClosed {
					t.Fatalf("connA closed = %v (aborted=%v), want %v", gotClosed, rawA.aborted.Load(), tc.expectClosed)
				}
				// Allow writer goroutine to run its defer releaseControl after
				// Send returned on caller ctx.Done().
				dl := time.Now().Add(time.Second)
				for time.Now().Before(dl) {
					m.pendingMu.Lock()
					nCtrl := len(m.controls)
					m.pendingMu.Unlock()
					if nCtrl == 0 {
						break
					}
					time.Sleep(time.Millisecond)
				}
				assertCleanAccounting(t, m)
			})
		}
	}
}

// TestHeldDPRDuringCEAPreventsTransientEligibility verifies that a DPR pipelined
// behind CER (with an earlier held application request) prevents any transient
// routing eligibility publication when CEA finishes writing.
func TestHeldDPRDuringCEAPreventsTransientEligibility(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	var sawEligible atomic.Bool
	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: testSettings("local.example.net", testDict),
		Timers:   Timers{CER: 2 * time.Second, Closing: 500 * time.Millisecond},
		OnPeerEvent: func(ev PeerEvent) {
			if ev.Peer.Eligible {
				sawEligible.Store(true)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{Host: "known.example.net", NoAutoReconnect: true}); err != nil {
		t.Fatal(err)
	}
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"known.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	m.HandleIdx(diam.CommandIndex{AppID: 4, Code: diam.ReAuth, Request: true}, diam.HandlerFunc(func(c diam.Conn, req *diam.Message) {
		ans := req.Answer(diam.Success)
		ans.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("local.example.net")))
		ans.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		_, _ = ans.WriteTo(c)
	}))

	ceaEntered := make(chan struct{})
	releaseCEA := make(chan struct{})
	var ceaOnce sync.Once
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &diam.Server{
		Dict: testDict,
		OnNewConnection: func(c diam.Conn) {
			if s := m.getSession(c); s != nil {
				s.beforePublication = func(msg *diam.Message) {
					if msg.Header.CommandCode == diam.CapabilitiesExchange && msg.Header.CommandFlags&diam.RequestFlag == 0 {
						ceaOnce.Do(func() {
							close(ceaEntered)
							<-releaseCEA
						})
					}
				}
			}
		},
	}
	if err := m.BindServer(srv); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(l) }()
	defer closeManager(t, m, srv)

	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	// Pipeline CER + application request + DPR while CEA is blocked.
	write(t, conn, capabilitiesExchangeRequest(t))
	<-ceaEntered
	req := handlerApplicationRequest(t)
	req.Header.HopByHopID = 6101
	write(t, conn, req)
	dpr := testDPR(sm.DisconnectRebooting)
	dpr.Header.HopByHopID = 6102
	write(t, conn, dpr)

	// Wait for both held messages to be queued in s.held.
	m.mu.RLock()
	a := m.peers["known.example.net"]
	m.mu.RUnlock()
	deadline := time.Now().Add(time.Second)
	for {
		m.mu.RLock()
		var s *session
		for _, cand := range m.sessions {
			if owner, _ := cand.binding(); owner == a {
				s = cand
				break
			}
		}
		m.mu.RUnlock()
		if s != nil {
			s.coreMu.Lock()
			nHeld := len(s.held)
			s.coreMu.Unlock()
			if nHeld >= 2 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("pipelined request and DPR were not both held")
		}
		time.Sleep(time.Millisecond)
	}

	// Continuously poll routing eligibility while CEA finishes and held messages replay.
	stopPoll := make(chan struct{})
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		for {
			select {
			case <-stopPoll:
				return
			default:
				if m.HasRoute("example.net", 4) {
					sawEligible.Store(true)
				}
			}
		}
	}()

	close(releaseCEA)

	var gotCEA, gotApp, gotDPA bool
	for !gotCEA || !gotApp || !gotDPA {
		msg := read(t, conn)
		switch {
		case msg.Header.CommandCode == diam.CapabilitiesExchange:
			gotCEA = code(t, msg) == diam.Success
		case msg.Header.HopByHopID == 6101:
			gotApp = code(t, msg) == diam.Success
		case msg.Header.HopByHopID == 6102 && msg.Header.CommandCode == diam.DisconnectPeer:
			// RFC 6733 §5.4: DPA carries 5012 while the earlier admitted
			// request handler is in flight, or 2001 if it already finished.
			rc := code(t, msg)
			if rc != diam.Success && rc != diam.UnableToComply {
				t.Fatalf("DPA Result-Code = %d, want 2001 or 5012", rc)
			}
			gotDPA = true
		}
	}
	close(stopPoll)
	<-pollDone
	if sawEligible.Load() {
		t.Fatal("responder published transient routing eligibility despite held DPR")
	}
}

// TestListenerShutdownOfActiveResponderIsIdempotentAndReconnects verifies that
// repeated listener shutdown on an active responder preserves the in-flight
// DPR/DPA exchange and schedules outbound reconnect afterward when configured.
func TestListenerShutdownOfActiveResponderIsIdempotentAndReconnects(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	dialed := make(chan struct{}, 2)

	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: testSettings("local.example.net", testDict),
		Timers:   Timers{Tc: 25 * time.Millisecond, Connect: 200 * time.Millisecond, Closing: time.Second},
		Dial: func(ctx context.Context, e Endpoint) (net.Conn, error) {
			select {
			case dialed <- struct{}{}:
			default:
			}
			return nil, errors.New("outbound probe observed")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{
		Host:      "known.example.net",
		Endpoints: []Endpoint{{Network: "tcp", Address: "127.0.0.1:1"}},
	}); err != nil {
		t.Fatal(err)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &diam.Server{Dict: testDict}
	if err := m.BindServer(srv); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(l) }()
	defer closeManager(t, m, srv)

	// Open inbound responder first, then Start manager so outbound reconnect is permitted.
	remote, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	write(t, remote, capabilitiesExchangeRequest(t))
	if code(t, read(t, remote)) != diam.Success {
		t.Fatal("CEA failed")
	}
	awaitEligible(t, m, true)
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	m.mu.RLock()
	a := m.peers["known.example.net"]
	activeSess := a.activeSession.Load()
	m.mu.RUnlock()
	if activeSess == nil {
		t.Fatal("missing active responder session")
	}

	// Trigger two overlapping listener-scoped shutdowns on the active responder.
	a.requestStopSession(activeSess)
	a.requestStopSession(activeSess)

	// The DPR/DPA exchange must complete uninterrupted (second requestStopSession
	// must NOT close activeSess mid-Closing).
	dpr := read(t, remote)
	if dpr.Header.CommandCode != diam.DisconnectPeer || dpr.Header.CommandFlags&diam.RequestFlag == 0 {
		t.Fatalf("expected DPR after listener shutdown, got %+v", dpr.Header)
	}
	dpa := dpr.Answer(diam.Success)
	dpa.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("known.example.net")))
	dpa.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	write(t, remote, dpa)

	// After DPA closes the responder, the peer must schedule and attempt an
	// outbound reconnect to its configured endpoint.
	select {
	case <-dialed:
	case <-time.After(2 * time.Second):
		t.Fatal("peer with outbound endpoints did not reconnect after responder listener shutdown")
	}
}

// TestResponderPerPeerCERTimeoutOverrideAppliesToSendingCEA verifies that a
// peer's CERTimeout override governs SendingCEA rather than the Manager default.
func TestResponderPerPeerCERTimeoutOverrideAppliesToSendingCEA(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	timeoutEv := make(chan diam.ProtocolErrorEvent, 2)
	settings := testSettings("local.example.net", testDict)
	settings.OnProtocolError = func(ev diam.ProtocolErrorEvent) {
		if errors.Is(ev.Err, diam.ProtocolHandshakeTimeout) {
			select {
			case timeoutEv <- ev:
			default:
			}
		}
	}
	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: settings,
		Timers:   Timers{CER: 5 * time.Second, Closing: 200 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{
		Host:            "known.example.net",
		NoAutoReconnect: true,
		CERTimeout:      60 * time.Millisecond,
	}); err != nil {
		t.Fatal(err)
	}

	ceaEntered := make(chan struct{})
	releaseCEA := make(chan struct{})
	var releaseOnce sync.Once
	unblockCEA := func() { releaseOnce.Do(func() { close(releaseCEA) }) }
	var ceaOnce sync.Once
	sessCh := make(chan *session, 1)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &diam.Server{
		Dict: testDict,
		OnNewConnection: func(c diam.Conn) {
			if s := m.getSession(c); s != nil {
				sessCh <- s
				s.beforePublication = func(msg *diam.Message) {
					if msg.Header.CommandCode == diam.CapabilitiesExchange && msg.Header.CommandFlags&diam.RequestFlag == 0 {
						ceaOnce.Do(func() {
							close(ceaEntered)
							<-releaseCEA
						})
					}
				}
			}
		},
	}
	if err := m.BindServer(srv); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(l) }()
	defer closeManager(t, m, srv)
	defer unblockCEA()

	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	start := time.Now()
	write(t, conn, capabilitiesExchangeRequest(t))
	<-ceaEntered
	s := <-sessCh
	// Wait for actual session closure AND handshake timeout notification rather
	// than reading initial Closed PeerSnapshot.
	select {
	case <-s.closed:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("SendingCEA did not time out within peer CERTimeout override")
	}
	elapsed := time.Since(start)
	select {
	case ev := <-timeoutEv:
		if !ev.Closing {
			t.Fatalf("handshake timeout event Closing=false: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("missing ProtocolHandshakeTimeout event for SendingCEA override")
	}
	unblockCEA()
	if elapsed < 35*time.Millisecond || elapsed > 1500*time.Millisecond {
		t.Fatalf("SendingCEA timeout elapsed = %v, expected ~60ms peer override (not immediate or 5s default)", elapsed)
	}
}

// TestHeldReplayPreservesQueuedBeforeFailedObserverOrder verifies that when a
// held message requires an error reply whose write fails while OnProtocolError
// is blocked inside the Queued callback, Queued finishes before Failed starts.
func TestHeldReplayPreservesQueuedBeforeFailedObserverOrder(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	queuedEntered := make(chan struct{})
	releaseQueued := make(chan struct{})
	failedDone := make(chan struct{})
	var mu sync.Mutex
	var order []string
	var inQueued atomic.Bool
	var overlap atomic.Bool

	settings := testSettings("local.example.net", testDict)
	settings.OnProtocolError = func(ev diam.ProtocolErrorEvent) {
		switch ev.Reply {
		case diam.ProtocolReplyQueued:
			inQueued.Store(true)
			mu.Lock()
			order = append(order, "queued-start")
			mu.Unlock()
			close(queuedEntered)
			<-releaseQueued
			mu.Lock()
			order = append(order, "queued-end")
			mu.Unlock()
			inQueued.Store(false)
		case diam.ProtocolReplyFailed:
			if inQueued.Load() {
				overlap.Store(true)
			}
			mu.Lock()
			order = append(order, "failed")
			mu.Unlock()
			close(failedDone)
		}
	}

	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: settings,
		Timers:   Timers{CER: 2 * time.Second, Closing: 500 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{Host: "known.example.net", NoAutoReconnect: true}); err != nil {
		t.Fatal(err)
	}
	defer closeManager(t, m, nil)

	// Custom conn where CEA succeeds (once released) and the subsequent error
	// reply write immediately fails.
	ceaGate := make(chan struct{})
	var writes atomic.Int32
	fc := newFakeConn(testDict)
	errConn := &scriptedWriteConn{
		fakeConn: fc,
		onWrite: func(b []byte) (int, error) {
			if writes.Add(1) == 1 {
				<-ceaGate
				return len(b), nil
			}
			return 0, errors.New("simulated write failure on held reply")
		},
	}
	s := m.acceptConnection(errConn)
	if s == nil {
		t.Fatal("acceptConnection returned nil")
	}

	// Deliver CER, then an unhandled request (requires 3001 reply) while CEA is gated.
	m.ServeDIAM(errConn, capabilitiesExchangeRequest(t))
	req := handlerApplicationRequest(t)
	req.Header.HopByHopID = 9201
	m.ServeDIAM(errConn, req)

	// Wait until req is held.
	deadline := time.Now().Add(time.Second)
	for {
		s.coreMu.Lock()
		nHeld := len(s.held)
		s.coreMu.Unlock()
		if nHeld >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("unhandled request not held during SendingCEA")
		}
		time.Sleep(time.Millisecond)
	}

	close(ceaGate)
	select {
	case <-queuedEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("OnProtocolError did not receive Queued")
	}
	// Wait until the failing write has definitely executed while Queued is blocked.
	deadline = time.Now().Add(time.Second)
	for writes.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	close(releaseQueued)

	select {
	case <-failedDone:
	case <-time.After(2 * time.Second):
		t.Fatal("OnProtocolError did not receive Failed")
	}
	if overlap.Load() {
		t.Fatal("Failed callback overlapped executing Queued callback")
	}
	mu.Lock()
	got := append([]string(nil), order...)
	mu.Unlock()
	want := []string{"queued-start", "queued-end", "failed"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("observer order = %v, want %v", got, want)
	}
}

type scriptedWriteConn struct {
	*fakeConn
	onWrite func([]byte) (int, error)
}

func (c *scriptedWriteConn) Write(b []byte) (int, error) { return c.onWrite(b) }
func (c *scriptedWriteConn) WriteStream(b []byte, _ uint) (int, error) {
	return c.onWrite(b)
}
func (c *scriptedWriteConn) WriteContext(_ context.Context, b []byte) (int, error) {
	return c.onWrite(b)
}
func (c *scriptedWriteConn) WriteStreamContext(_ context.Context, b []byte, _ uint) (int, error) {
	return c.onWrite(b)
}

// TestPinnedDictionarySnapshotAndCapabilityDeepCopy verifies that mutating
// caller capability AVP slices/elements or mutating the dictionary parser after
// peer.New does not change encoded CER/CEA capabilities or wire decoding.
func TestPinnedDictionarySnapshotAndCapabilityDeepCopy(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	authAVP := diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4))
	authSlice := []*diam.AVP{authAVP}
	settings := testSettings("local.example.net", testDict)
	settings.AuthApplicationID = authSlice

	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{Host: "known.example.net", NoAutoReconnect: true}); err != nil {
		t.Fatal(err)
	}

	// Mutate both the caller's AVP slice/element AND the dictionary parser AFTER New.
	// Load Late-Custom-AVP directly into application 4 (Credit-Control) so a
	// live parser WOULD decode it as Unsigned32 on app 4 RAR messages.
	authAVP.Data = datatype.Unsigned32(9999)
	authSlice[0] = diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(8888))
	if err := testDict.Load(strings.NewReader(`<diameter>
		<application id="4" type="auth" name="CreditControlExt">
			<avp name="Late-Custom-AVP" code="99901" must="M" may="P" must-not="V">
				<data type="Unsigned32"/>
			</avp>
		</application>
	</diameter>`)); err != nil {
		t.Fatal(err)
	}

	// Build the outbound probe using testDict (the manager's actual mutated
	// parser) and prove its live parser decodes AVP 99901 as Unsigned32(42)
	// before exercising Manager's pinned snapshot on both inbound and outbound.
	probeReq := diam.NewRequest(diam.ReAuth, 4, testDict)
	probeReq.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("probe-sess-1")))
	probeReq.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("known.example.net")))
	probeReq.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	probeReq.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	probeReq.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
	probeReq.AddAVP(diam.NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(0)))
	probeReq.AddAVP(diam.NewAVP(99901, 0, 0, datatype.Unsigned32(42)))
	if probeReq.Dictionary() != m.dictionary() {
		t.Fatalf("probeReq dictionary (%p) != manager dictionary (%p)", probeReq.Dictionary(), m.dictionary())
	}
	probeWire, err := probeReq.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	liveDecoded, err := diam.ReadMessage(bytes.NewReader(probeWire), testDict)
	if err != nil {
		t.Fatal(err)
	}
	liveAVP, err := liveDecoded.FindAVP(99901, 0)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := liveAVP.Data.(datatype.Unsigned32); !ok || v != 42 {
		t.Fatalf("live parser decoded AVP 99901 as %T(%v), want datatype.Unsigned32(42)", liveAVP.Data, liveAVP.Data)
	}

	decodedAVP := make(chan *diam.AVP, 1)
	m.HandleIdx(diam.CommandIndex{AppID: 4, Code: diam.ReAuth, Request: true}, diam.HandlerFunc(func(c diam.Conn, req *diam.Message) {
		for _, a := range req.AVP {
			if a.Code == 99901 {
				decodedAVP <- a
			}
		}
		ans := req.Answer(diam.Success)
		ans.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("local.example.net")))
		ans.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		_, _ = ans.WriteTo(c)
	}))

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &diam.Server{Dict: testDict}
	if err := m.BindServer(srv); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(l) }()
	defer closeManager(t, m, srv)

	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	// Verify encoded CEA advertises only app 4 (not mutated 8888/9999).
	write(t, conn, capabilitiesExchangeRequest(t))
	cea := read(t, conn)
	if code(t, cea) != diam.Success {
		t.Fatalf("CEA failed: %v", cea)
	}
	authAVPs, err := cea.FindAVPs(avp.AuthApplicationID, 0)
	if err != nil || len(authAVPs) != 1 || authAVPs[0].Data != datatype.Unsigned32(4) {
		t.Fatalf("CEA Auth-Application-Id AVPs = %v (%v), want single 4", authAVPs, err)
	}

	// Send the exact same app-4 wire bytes: Manager's pinned snapshot must still
	// decode AVP 99901 as datatype.Unknown rather than Unsigned32 from late Load.
	if _, err := conn.Write(probeWire); err != nil {
		t.Fatal(err)
	}
	_ = read(t, conn)

	select {
	case got := <-decodedAVP:
		if _, ok := got.Data.(datatype.Unknown); !ok {
			t.Fatalf("late-loaded AVP decoded as %T, want datatype.Unknown from pinned snapshot", got.Data)
		}
	case <-time.After(time.Second):
		t.Fatal("handler did not receive request with AVP 99901")
	}

	// Verify cloneRequest also pins to m.dictSnapshot rather than the live parser.
	cloned, err := m.cloneRequest(probeReq)
	if err != nil {
		t.Fatal(err)
	}
	clonedAVP, err := cloned.FindAVP(99901, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := clonedAVP.Data.(datatype.Unknown); !ok {
		t.Fatalf("cloneRequest decoded AVP 99901 as %T, want datatype.Unknown from pinned snapshot", clonedAVP.Data)
	}
}

// TestCustomEndToEndGeneratorCancellationAndConcurrencyBound verifies that a
// blocking custom EndToEnd generator respects context cancellation and Manager
// shutdown without deadlocking Drain or wedging actors.
func TestCustomEndToEndGeneratorCancellationAndConcurrencyBound(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	blockGen := make(chan struct{})
	defer close(blockGen)

	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: testSettings("local.example.net", testDict),
		Timers:   Timers{Request: 2 * time.Second, Closing: 200 * time.Millisecond},
		EndToEnd: func() (uint32, error) {
			<-blockGen
			return 1, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	a := &actor{
		m:      m,
		cfg:    PeerConfig{Host: "a.example.net"},
		events: make(chan event, 8),
		done:   make(chan struct{}),
		state:  IOpen,
		meta:   &smpeer.Metadata{OriginHost: "a.example.net", OriginRealm: "example.net", Applications: []uint32{4}},
	}
	s := &session{m: m, c: newFakeConn(testDict), actor: a, gen: 1, writes: make(chan writeRequest, 8), ingress: make(chan incoming, 8), closed: make(chan struct{})}
	a.i, a.active = s, s
	a.publishHealth(WatchdogOkay, nil)
	close(a.done)
	m.peers["a.example.net"] = a
	m.sessions[s.c] = s
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		s.close()
		close(m.done)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = m.Send(ctx, outboundRequest("", "example.net"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Send with blocked EndToEnd err = %v, want DeadlineExceeded", err)
	}
	// Fill the remaining slots of the bounded generator semaphore without
	// mutating the field and verify subsequent calls fail promptly.
	filled := 0
fillLoop:
	for {
		select {
		case m.endToEndSem <- struct{}{}:
			filled++
		default:
			break fillLoop
		}
	}
	semCtx, semCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer semCancel()
	if _, err := m.nextEndToEndID(semCtx, time.Second, nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("saturated EndToEnd semaphore err = %v, want DeadlineExceeded", err)
	}
	for range filled {
		<-m.endToEndSem
	}

	// Drain must complete immediately since Send released activeSends.
	drainCtx, drainCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer drainCancel()
	if err := m.Drain(drainCtx); err != nil {
		t.Fatalf("Drain after cancelled blocked EndToEnd = %v", err)
	}
	// Verify actual Manager.Close unblocks a live peer actor blocked inside
	// control ReserveIDs (CER End-to-End ID generation) without waiting for Timers.CER.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		for {
			c, aerr := l.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	ctrlBlock := make(chan struct{})
	defer close(ctrlBlock)
	ctrlEntered := make(chan struct{})
	var ctrlOnce sync.Once
	m2, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: testSettings("local.example.net", testDict),
		Timers:   Timers{Connect: 2 * time.Second, CER: 10 * time.Second, Closing: 200 * time.Millisecond},
		EndToEnd: func() (uint32, error) {
			ctrlOnce.Do(func() { close(ctrlEntered) })
			<-ctrlBlock
			return 2, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m2.AddPeer(PeerConfig{
		Host:            "remote.example.net",
		Endpoints:       []Endpoint{{Network: "tcp", Address: l.Addr().String()}},
		NoAutoReconnect: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := m2.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctrlEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("outbound CER control ReserveIDs did not enter custom EndToEnd generator")
	}
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer closeCancel()
	if err := m2.Close(closeCtx, sm.DisconnectRebooting); err != nil {
		t.Fatalf("Manager.Close with blocked control EndToEnd generator = %v, want nil", err)
	}
	assertCleanAccounting(t, m)
	assertCleanAccounting(t, m2)
}

// TestSCTPWatchdogStreamFailsClosedWhenNegotiatedCountUnavailable verifies that
// an SCTP (MultistreamConn) association whose OutboundStreams() is unavailable
// (0) fails closed for nonzero PeerWatchdogConfig.Stream while allowing stream
// 0 and byte-stream TCP connections.
func TestSCTPWatchdogStreamFailsClosedWhenNegotiatedCountUnavailable(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: testSettings("local.example.net", testDict),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeManager(t, m, nil)

	srv := &diam.Server{Dict: testDict, Handler: diam.HandlerFunc(func(diam.Conn, *diam.Message) {})}
	unknownSCTP, err := srv.NewConn(newSyntheticTimeoutSCTPConn(0))
	if err != nil {
		t.Fatal(err)
	}
	defer unknownSCTP.Close()

	aNonZero := &actor{m: m, cfg: PeerConfig{Host: "remote.example.net", Watchdog: &PeerWatchdogConfig{Stream: 2}}}
	if err := aNonZero.validateWatchdogStream(unknownSCTP); !errors.Is(err, diam.ErrInvalidStream) {
		t.Fatalf("unknown SCTP stream count with Stream=2 err = %v, want ErrInvalidStream", err)
	}

	aZero := &actor{m: m, cfg: PeerConfig{Host: "remote.example.net", Watchdog: &PeerWatchdogConfig{Stream: 0}}}
	if err := aZero.validateWatchdogStream(unknownSCTP); err != nil {
		t.Fatalf("unknown SCTP stream count with Stream=0 err = %v, want nil", err)
	}

	// Byte-stream TCP connection still permits Watchdog.Stream (ignored on TCP).
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()
	tcpConn, err := srv.NewConn(c1)
	if err != nil {
		t.Fatal(err)
	}
	defer tcpConn.Close()
	if err := aNonZero.validateWatchdogStream(tcpConn); err != nil {
		t.Fatalf("byte-stream conn with Stream=2 err = %v, want nil", err)
	}
}

// TestMultiEndpointDialTimeoutCommitsRotationInBothOrderings verifies that
// endpoint rotation advances once per failed dial generation both when dialDone
// precedes actor timeout and when actor timeout precedes dialDone.
func TestMultiEndpointDialTimeoutCommitsRotationInBothOrderings(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())

	t.Run("dialDone-before-timeout", func(t *testing.T) {
		var mu sync.Mutex
		var order []string
		done := make(chan struct{})
		m, err := New(Config{
			Logger:   logtest.New().Logger(),
			Settings: testSettings("local.example.net", testDict),
			Timers:   Timers{Connect: 30 * time.Millisecond, Tc: 20 * time.Millisecond},
			Dial: func(ctx context.Context, e Endpoint) (net.Conn, error) {
				mu.Lock()
				order = append(order, e.Address)
				n := len(order)
				mu.Unlock()
				if n >= 3 {
					select {
					case <-done:
					default:
						close(done)
					}
				}
				<-ctx.Done()
				return nil, ctx.Err()
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.AddPeer(PeerConfig{
			Host: "remote.example.net",
			Endpoints: []Endpoint{
				{Network: "tcp", Address: "ep-a:3868"},
				{Network: "tcp", Address: "ep-b:3868"},
			},
		}); err != nil {
			t.Fatal(err)
		}
		if err := m.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for rotated second dial generation")
		}
		mu.Lock()
		got := append([]string(nil), order...)
		mu.Unlock()
		if len(got) < 3 || got[0] != "ep-a:3868" || got[1] != "ep-b:3868" || got[2] != "ep-b:3868" {
			t.Fatalf("dial order = %v, want [ep-a ep-b ep-b ...]", got)
		}
	})

	t.Run("timeout-before-dialDone", func(t *testing.T) {
		m, err := New(Config{
			Logger:   logtest.New().Logger(),
			Settings: testSettings("local.example.net", testDict),
			Timers:   Timers{Connect: 50 * time.Millisecond},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)

		a := &actor{
			m: m,
			cfg: PeerConfig{
				Host: "remote.example.net",
				Endpoints: []Endpoint{
					{Network: "tcp", Address: "ep-a:3868"},
					{Network: "tcp", Address: "ep-b:3868"},
				},
				NoAutoReconnect: true,
			},
			events:             make(chan event, 8),
			done:               make(chan struct{}),
			state:              WaitConnAck,
			dialing:            true,
			pendingGen:         1,
			nextGen:            1,
			endpointIndex:      0,
			activeDialIndex:    0,
			hasActiveDialIndex: true,
		}
		a.publish(nil)

		// Actor timeout fires first.
		a.step(timeout, nil, nil)
		if a.state != Closed || a.endpointIndex != 1 {
			t.Fatalf("after actor timeout: state=%s endpointIndex=%d, want Closed and 1", a.state, a.endpointIndex)
		}
		// Late dialDone arrives afterward and must NOT double-rotate or reset index.
		a.onDial(event{kind: dialDone, gen: 1, err: context.DeadlineExceeded, endpointIdx: 1})
		if a.endpointIndex != 1 {
			t.Fatalf("after late dialDone: endpointIndex=%d, want 1", a.endpointIndex)
		}
	})
}

// TestOverload5012DoesNotBypassDefinedCommandGrammar verifies that when
// BuildErrorAnswer fails for a dictionary-defined command, Manager logs and
// refuses to emit an invalid E-clear answer; for a valid dictionary command the
// 5012 answer passes ValidateOutgoing independently; and for a custom command
// absent from the dictionary, Session-Id is placed first before Result-Code.
func TestOverload5012DoesNotBypassDefinedCommandGrammar(t *testing.T) {
	t.Run("defined-command-validation-failure-not-bypassed", func(t *testing.T) {
		// Define a command whose answer grammar forbids the P bit (proxiable=false)
		// while the request sets P=true, causing BuildErrorAnswer to fail
		// validation cleanly.
		d := newTestDictionary(dict.Base())
		if err := d.Load(strings.NewReader(`<diameter>
			<application id="777" type="auth" name="StrictTest">
				<command name="Strict-Op" short="SO" code="7770">
					<request proxiable="true">
						<rule avp="Session-Id" required="true" max="1"/>
						<rule avp="Origin-Host" required="true" max="1"/>
						<rule avp="Origin-Realm" required="true" max="1"/>
					</request>
					<answer proxiable="false">
						<rule avp="Session-Id" required="true" max="1"/>
						<rule avp="Result-Code" required="true" max="1"/>
						<rule avp="Origin-Host" required="true" max="1"/>
						<rule avp="Origin-Realm" required="true" max="1"/>
					</answer>
				</command>
			</application>
		</diameter>`)); err != nil {
			t.Fatal(err)
		}
		records := logtest.New()
		m, err := New(Config{
			Logger:   records.Logger(),
			Settings: testSettings("local.example.net", d),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)

		var wrote atomic.Int32
		fc := &scriptedWriteConn{
			fakeConn: newFakeConn(d),
			onWrite: func(b []byte) (int, error) {
				wrote.Add(1)
				return len(b), nil
			},
		}
		s := &session{m: m, c: fc, closed: make(chan struct{})}

		req := diam.NewMessage(7770, diam.RequestFlag|diam.ProxiableFlag, 777, 11, 22, d)
		req.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("sess-1")))
		req.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("remote.example.net")))
		req.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		s.rejectOverloadedRequest(req)

		if wrote.Load() != 0 {
			t.Fatalf("emitted %d invalid answer(s) after BuildErrorAnswer failed grammar validation", wrote.Load())
		}
		foundWarn := false
		for _, rec := range records.Records() {
			if rec.Level == slog.LevelWarn && strings.Contains(rec.Message, "overloaded request error answer failed") {
				foundWarn = true
				break
			}
		}
		if !foundWarn {
			t.Fatalf("missing Warn diagnostic for failed overload error answer: %v", records.Records())
		}
	})

	t.Run("defined-CCR-5012-validates-outgoing", func(t *testing.T) {
		d := newTestDictionary(creditcontrol.Dictionary())
		m, err := New(Config{
			Logger:   logtest.New().Logger(),
			Settings: testSettings("local.example.net", d),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)

		var raw []byte
		fc := &scriptedWriteConn{
			fakeConn: newFakeConn(d),
			onWrite: func(b []byte) (int, error) {
				raw = append([]byte(nil), b...)
				return len(b), nil
			},
		}
		s := &session{m: m, c: fc, closed: make(chan struct{})}

		ccr := diam.NewRequest(diam.CreditControl, 4, d)
		ccr.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("ccr-sess-1")))
		ccr.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("remote.example.net")))
		ccr.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		ccr.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		ccr.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
		ccr.AddAVP(diam.NewAVP(avp.ServiceContextID, avp.Mbit, 0, datatype.UTF8String("svc@example.net")))
		ccr.AddAVP(diam.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(1)))
		ccr.AddAVP(diam.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0)))
		s.rejectOverloadedRequest(ccr)

		if len(raw) == 0 {
			t.Fatal("no 5012 answer written for valid CCR")
		}
		decoded, err := diam.ReadMessage(bytes.NewReader(raw), d)
		if err != nil {
			t.Fatalf("decode 5012 CCA: %v", err)
		}
		if code(t, decoded) != diam.UnableToComply || decoded.Header.CommandFlags&diam.ErrorFlag != 0 {
			t.Fatalf("decoded CCA code=%d flags=%#x", code(t, decoded), decoded.Header.CommandFlags)
		}
		if verr := decoded.ValidateOutgoing(); verr != nil {
			t.Fatalf("5012 CCA failed independent ValidateOutgoing: %v", verr)
		}
	})

	t.Run("undefined-command-5012-places-SessionID-first", func(t *testing.T) {
		d := newTestDictionary(creditcontrol.Dictionary())
		m, err := New(Config{
			Logger:   logtest.New().Logger(),
			Settings: testSettings("local.example.net", d),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)

		var raw []byte
		fc := &scriptedWriteConn{
			fakeConn: newFakeConn(d),
			onWrite: func(b []byte) (int, error) {
				raw = append([]byte(nil), b...)
				return len(b), nil
			},
		}
		s := &session{m: m, c: fc, closed: make(chan struct{})}

		// Command 99999 is not in the dictionary.
		req := diam.NewMessage(99999, diam.RequestFlag|diam.ProxiableFlag, 4, 33, 44, d)
		req.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("custom-sess-1")))
		req.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("remote.example.net")))
		req.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		req.AddAVP(diam.NewAVP(avp.ProxyInfo, avp.Mbit, 0, &diam.GroupedAVP{
			AVP: []*diam.AVP{
				diam.NewAVP(avp.ProxyHost, avp.Mbit, 0, datatype.DiameterIdentity("proxy.example.net")),
				diam.NewAVP(avp.ProxyState, avp.Mbit, 0, datatype.OctetString("st")),
			},
		}))
		s.rejectOverloadedRequest(req)

		if len(raw) == 0 {
			t.Fatal("no 5012 answer written for undefined custom command")
		}
		decoded, err := diam.ReadMessage(bytes.NewReader(raw), d)
		if err != nil {
			t.Fatalf("decode undefined-command 5012 answer: %v", err)
		}
		if code(t, decoded) != diam.UnableToComply || decoded.Header.CommandFlags&diam.ErrorFlag != 0 {
			t.Fatalf("undefined-command answer code=%d flags=%#x", code(t, decoded), decoded.Header.CommandFlags)
		}
		if len(decoded.AVP) == 0 || decoded.AVP[0].Code != avp.SessionID {
			t.Fatalf("Session-Id is not first AVP in minimal 5012 answer: first=%v", decoded.AVP)
		}
	})
}

type gatedGateNetConn struct {
	net.Conn
	mu          sync.Mutex
	blockFirst  bool
	firstHeld   chan struct{}
	releaseGate chan struct{}
	writes      [][]byte
}

func (c *gatedGateNetConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	shouldBlock := c.blockFirst
	if shouldBlock {
		c.blockFirst = false
	}
	c.mu.Unlock()
	if shouldBlock {
		close(c.firstHeld)
		<-c.releaseGate
	}
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), b...))
	c.mu.Unlock()
	return len(b), nil
}

// TestNativeWriteGateContentionFailoverKeepsTClearAndPreventsDuplicate verifies
// that a request queued on connection A's native FIFO write gate behind another
// write is atomically cancelled before gate admission on SUSPECT or retirement,
// so peer B transmits with T=0 and connection A never emits a duplicate.
func TestNativeWriteGateContentionFailoverKeepsTClearAndPreventsDuplicate(t *testing.T) {
	for _, trigger := range []string{"suspect", "retire"} {
		t.Run(trigger, func(t *testing.T) {
			testDict := newTestDictionary(creditcontrol.Dictionary())
			p1, p2 := net.Pipe()
			defer func() { _ = p1.Close(); _ = p2.Close() }()
			gated := &gatedGateNetConn{
				Conn:        p1,
				blockFirst:  true,
				firstHeld:   make(chan struct{}),
				releaseGate: make(chan struct{}),
			}
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(gated.releaseGate) }) }
			defer release()

			srv := &diam.Server{
				Dict:    testDict,
				Handler: diam.HandlerFunc(func(diam.Conn, *diam.Message) {}),
			}
			dconnA, err := srv.NewConn(gated)
			if err != nil {
				t.Fatal(err)
			}
			defer dconnA.Close()

			// Acquire and hold A's native physical write gate with an application answer.
			holderAns := outboundRequest("", "example.net").Answer(diam.Success)
			holderDone := make(chan error, 1)
			go func() {
				_, werr := holderAns.WriteTo(dconnA)
				holderDone <- werr
			}()
			select {
			case <-gated.firstHeld:
			case <-time.After(time.Second):
				t.Fatal("holder write did not acquire native write gate")
			}

			m, actors, sessions := outboundThreePeerManager(t, [3]diam.Conn{dconnA, nil, nil}, [3]bool{true, false, false})
			if tracker, ok := diam.ConnAs[interface{ PendingRequests() *diam.PendingRequests }](dconnA); ok {
				sessions[0].requests = tracker.PendingRequests()
			} else {
				t.Fatal("native conn did not expose PendingRequests")
			}
			if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
				t.Fatal(err)
			}

			// Send request Y: session A's writer dequeues Y, prepares RequestWrite,
			// sets attempt.writing = true, and blocks in A's native FIFO writeGate.
			resY := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
			var ready bool
			deadline := time.Now().Add(time.Second)
			for time.Now().Before(deadline) {
				m.pendingMu.Lock()
				for _, pr := range m.pending[sessions[0]] {
					if att, ok := pr.entries[sessions[0]]; ok && att.writing && att.write != nil {
						ready = true
					}
				}
				m.pendingMu.Unlock()
				if ready {
					break
				}
				time.Sleep(time.Millisecond)
			}
			if !ready {
				t.Fatalf("%s: writer did not reach writing state with native RequestWrite before timeout", trigger)
			}
			// Give writer a brief window to enqueue inside the native writeGate FIFO.
			time.Sleep(15 * time.Millisecond)

			switch trigger {
			case "suspect":
				actors[0].publishWatchdog(WatchdogSuspect, errors.New("silent"))
			case "retire":
				if err := m.HandleRetire(dconnA, diam.SCTPAssociationRestart); err != nil {
					t.Fatalf("HandleRetire: %v", err)
				}
			}

			// Peer B must receive Y with T=0 (first physical transmission).
			bReq := nextWrite(t, sessions[1])
			if bReq.Header.CommandFlags&diam.RetransmittedFlag != 0 {
				t.Fatalf("%s: request waiting on native write gate set T=1 on B: %+v", trigger, bReq.Header)
			}

			// Release A's write gate BEFORE answering on B: Y must NOT be
			// written as a duplicate on A because CancelIfUnsent cancelled it.
			release()
			select {
			case err := <-holderDone:
				if err != nil {
					t.Logf("holder write returned %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("holder write did not complete after releasing gate")
			}
			time.Sleep(25 * time.Millisecond)

			gated.mu.Lock()
			aWriteCount := len(gated.writes)
			gated.mu.Unlock()
			if aWriteCount != 1 {
				t.Fatalf("%s: connection A transmitted %d frames (want 1 holder answer only, zero duplicate request Y)", trigger, aWriteCount)
			}

			m.receiveAnswer(sessions[1], bReq.Answer(diam.Success))
			select {
			case res := <-resY:
				if res.err != nil || res.answer == nil {
					t.Fatalf("Send Y = %+v", res)
				}
			case <-time.After(time.Second):
				t.Fatal("Send Y did not complete")
			}
			assertCleanAccounting(t, m)
		})
	}
}

// TestConnectionFatalNotSentWriteErrorKeepsTClear verifies that a connection-
// fatal typed WriteError with Delivery==NotSent (e.g. wrapping net.ErrClosed)
// closes the broken session while failing over with T=0 on first transmission.
func TestConnectionFatalNotSentWriteErrorKeepsTClear(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	fatalNotSent := &diam.WriteError{Stage: diam.WriteTransport, Delivery: diam.NotSent, Err: net.ErrClosed}
	connA := &localNotSentConn{fakeConn: newFakeConn(testDict), err: fatalNotSent}
	m, _, sessions := outboundThreePeerManager(t, [3]diam.Conn{connA, nil, nil}, [3]bool{true, false, false})
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
		t.Fatal(err)
	}

	resCh := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
	bReq := nextWrite(t, sessions[1])
	if bReq.Header.CommandFlags&diam.RetransmittedFlag != 0 {
		t.Fatalf("connection-fatal NotSent write error set T=1 on B: %+v", bReq.Header)
	}
	select {
	case <-sessions[0].closed:
	case <-time.After(time.Second):
		t.Fatal("connection-fatal NotSent write error did not close broken session A")
	}
	m.receiveAnswer(sessions[1], bReq.Answer(diam.Success))
	if res := <-resCh; res.err != nil || res.answer == nil {
		t.Fatalf("Send = %+v", res)
	}
	assertCleanAccounting(t, m)
}

// TestHeldInputInstallRacingSessionCloseReleasesWorkToken deterministically
// pauses Hold between trackConnectionWork and s.held insertion while CEA fails
// and closes the session, proving the work token is released and native serve()
// terminates without hanging on c.hwg.Wait().
func TestHeldInputInstallRacingSessionCloseReleasesWorkToken(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: testSettings("local.example.net", testDict),
		Timers:   Timers{CER: 2 * time.Second, Closing: 200 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{Host: "known.example.net", NoAutoReconnect: true}); err != nil {
		t.Fatal(err)
	}

	ceaGate := make(chan struct{})
	holdPaused := make(chan struct{})
	releaseHold := make(chan struct{})
	var holdOnce sync.Once
	var ceaOnce sync.Once
	connCh := make(chan diam.Conn, 1)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &diam.Server{
		Dict: testDict,
		OnNewConnection: func(c diam.Conn) {
			connCh <- c
			if s := m.getSession(c); s != nil {
				s.beforePublication = func(msg *diam.Message) {
					if msg.Header.CommandCode == diam.CapabilitiesExchange && msg.Header.CommandFlags&diam.RequestFlag == 0 {
						ceaOnce.Do(func() { <-ceaGate })
					}
				}
				s.beforeHoldInstall = func() {
					holdOnce.Do(func() {
						close(holdPaused)
						<-releaseHold
					})
				}
			}
		},
	}
	if err := m.BindServer(srv); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(l) }()
	defer closeManager(t, m, srv)

	tcpConn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	write(t, tcpConn, capabilitiesExchangeRequest(t))
	serverConn := <-connCh
	write(t, tcpConn, handlerApplicationRequest(t))

	select {
	case <-holdPaused:
	case <-time.After(2 * time.Second):
		t.Fatal("did not reach beforeHoldInstall barrier")
	}

	// Trigger deterministic CEA write failure and session closure while Hold is
	// paused between trackConnectionWork and s.held installation.
	_ = tcpConn.Close()
	if s := m.getSession(serverConn); s != nil {
		// Simulate CEA writer failure calling s.close() while actor is paused.
		go s.close()
		select {
		case <-s.closed:
		case <-time.After(2 * time.Second):
			t.Fatal("session did not close")
		}
	}
	close(ceaGate)

	s := m.getSession(serverConn)

	// Resume Hold installation on the already-closed session.
	close(releaseHold)

	// Native DispatchDone MUST close promptly (proving c.hwg did not leak).
	dd, ok := diam.ConnAs[interface{ DispatchDone() <-chan struct{} }](serverConn)
	if !ok {
		t.Fatal("serverConn does not expose DispatchDone")
	}
	select {
	case <-dd.DispatchDone():
	case <-time.After(2 * time.Second):
		t.Fatal("native serve() hung on c.hwg.Wait() due to leaked held work token")
	}
	if s != nil {
		s.coreMu.Lock()
		nHeld := len(s.held)
		s.coreMu.Unlock()
		if nHeld != 0 {
			t.Fatalf("closed session retained %d held inputs", nHeld)
		}
	}
}

// blockingCloseAbortConn wraps a real net.Conn so graceful Close() blocks
// indefinitely until releaseClose is closed, while Abort() closes the physical
// transport immediately and records aborted=true.
type blockingCloseAbortConn struct {
	net.Conn
	releaseClose chan struct{}
	closeEntered atomic.Bool
	aborted      atomic.Bool
	abortOnce    sync.Once
}

func (c *blockingCloseAbortConn) Close() error {
	c.closeEntered.Store(true)
	<-c.releaseClose
	return c.Conn.Close()
}

func (c *blockingCloseAbortConn) Abort() error {
	var err error
	c.abortOnce.Do(func() {
		c.aborted.Store(true)
		err = c.Conn.Close()
	})
	return err
}

type blockingCloseAbortListener struct {
	net.Listener
	mu           sync.Mutex
	conns        []*blockingCloseAbortConn
	releaseClose chan struct{}
}

func (l *blockingCloseAbortListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	bc := &blockingCloseAbortConn{Conn: c, releaseClose: l.releaseClose}
	l.mu.Lock()
	l.conns = append(l.conns, bc)
	l.mu.Unlock()
	return bc, nil
}

func (l *blockingCloseAbortListener) firstConn() *blockingCloseAbortConn {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.conns) == 0 {
		return nil
	}
	return l.conns[0]
}

// TestHeldFatalReplyExpirationBoundsTransportClosure verifies that when a held
// fatal malformed request's Closing deadline expires—both before replay (CEA
// stalled) and after held replay transfers it to the writer (error reply write
// stalled)—the transport is aborted via generation-safe Abort() without
// entering blocking graceful Close(), releasing transport work ownership and
// finishing within Timers.Closing.
func TestHeldFatalReplyExpirationBoundsTransportClosure(t *testing.T) {
	for _, stage := range []string{"before-replay", "after-transfer-to-writer"} {
		t.Run(stage, func(t *testing.T) {
			testDict := newTestDictionary(creditcontrol.Dictionary())
			m, err := New(Config{
				Logger:   logtest.New().Logger(),
				Settings: testSettings("local.example.net", testDict),
				Timers:   Timers{CER: 5 * time.Second, Closing: 60 * time.Millisecond, Write: 5 * time.Second},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := m.AddPeer(PeerConfig{Host: "known.example.net", NoAutoReconnect: true}); err != nil {
				t.Fatal(err)
			}

			ceaEntered := make(chan struct{})
			releaseCEA := make(chan struct{})
			var releaseCEAOnce sync.Once
			unblockCEA := func() { releaseCEAOnce.Do(func() { close(releaseCEA) }) }
			answerEntered := make(chan struct{})
			releaseAnswer := make(chan struct{})
			var releaseAnswerOnce sync.Once
			unblockAnswer := func() { releaseAnswerOnce.Do(func() { close(releaseAnswer) }) }
			var ceaOnce, replyOnce sync.Once
			connCh := make(chan diam.Conn, 1)

			rawListener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			releaseGracefulClose := make(chan struct{})
			defer close(releaseGracefulClose)
			l := &blockingCloseAbortListener{Listener: rawListener, releaseClose: releaseGracefulClose}

			srv := &diam.Server{
				Dict: testDict,
				OnNewConnection: func(c diam.Conn) {
					connCh <- c
					if s := m.getSession(c); s != nil {
						s.beforePublication = func(msg *diam.Message) {
							if msg.Header.CommandCode == diam.CapabilitiesExchange && msg.Header.CommandFlags&diam.RequestFlag == 0 {
								ceaOnce.Do(func() {
									close(ceaEntered)
									<-releaseCEA
								})
								return
							}
							if stage == "after-transfer-to-writer" && msg.Header.CommandCode == diam.ReAuth && msg.Header.CommandFlags&diam.RequestFlag == 0 {
								replyOnce.Do(func() {
									close(answerEntered)
									<-releaseAnswer
								})
							}
						}
					}
				},
			}
			if err := m.BindServer(srv); err != nil {
				t.Fatal(err)
			}
			go func() { _ = srv.Serve(l) }()
			defer closeManager(t, m, srv)
			defer unblockCEA()
			defer unblockAnswer()

			tcpConn, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tcpConn.Close() }()

			write(t, tcpConn, capabilitiesExchangeRequest(t))
			serverConn := <-connCh
			<-ceaEntered

			s := m.getSession(serverConn)
			if s == nil {
				t.Fatal("server session missing")
			}

			bad := handlerApplicationRequest(t)
			bad.Header.HopByHopID = 8891
			wire, err := bad.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			wire[0] = 2 // UnsupportedVersion (5011) fatal decode error
			start := time.Now()
			if _, err := tcpConn.Write(wire); err != nil {
				t.Fatal(err)
			}

			// Confirm the fatal malformed request actually entered Hold while CEA is blocked.
			holdDeadline := time.Now().Add(time.Second)
			for {
				s.coreMu.Lock()
				nHeld := len(s.held)
				s.coreMu.Unlock()
				if nHeld == 1 {
					break
				}
				if time.Now().After(holdDeadline) {
					t.Fatalf("%s: fatal request did not enter s.held while CEA was gated", stage)
				}
				time.Sleep(time.Millisecond)
			}

			if stage == "after-transfer-to-writer" {
				// Now release CEA so replayHeld transfers the held fatal request
				// to s.coreWrites and stalls the 5011 error answer in the writer.
				unblockCEA()
				select {
				case <-answerEntered:
				case <-time.After(time.Second):
					t.Fatal("replayed held fatal error answer did not reach writer")
				}
			}

			// Transport MUST abort and DispatchDone MUST close promptly around
			// Timers.Closing (60ms), even though graceful Close() is permanently blocked.
			dd, ok := diam.ConnAs[interface{ DispatchDone() <-chan struct{} }](serverConn)
			if !ok {
				t.Fatal("serverConn missing DispatchDone")
			}
			select {
			case <-dd.DispatchDone():
			case <-time.After(600 * time.Millisecond):
				t.Fatalf("%s: fatal reply expiration did not bound transport closure (still open after 600ms)", stage)
			}
			if elapsed := time.Since(start); elapsed > 600*time.Millisecond {
				t.Fatalf("%s: transport closed after %v, want bounded by 60ms Closing", stage, elapsed)
			}
			bc := l.firstConn()
			if bc == nil || !bc.aborted.Load() {
				t.Fatalf("%s: physical transport was not aborted via Abort() (bc=%v)", stage, bc)
			}
			if bc.closeEntered.Load() {
				t.Fatalf("%s: expiration entered blocking graceful Close() instead of Abort()", stage)
			}
			unblockCEA()
			unblockAnswer()
		})
	}
}

type blockingSlogHandler struct {
	blockOn string
	entered chan struct{}
	gate    chan struct{}
	once    sync.Once
}

func (h *blockingSlogHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *blockingSlogHandler) Handle(_ context.Context, r slog.Record) error {
	if strings.Contains(r.Message, h.blockOn) {
		h.once.Do(func() { close(h.entered) })
		<-h.gate
	}
	return nil
}
func (h *blockingSlogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *blockingSlogHandler) WithGroup(string) slog.Handler      { return h }

// TestManagerCloseDeadlineNotBlockedBySlowLogger verifies that a blocked
// configured slog.Handler invoked when draining queued request handlers cannot
// stall Manager.Close past its context deadline or delay aborting other sessions.
func TestManagerCloseDeadlineNotBlockedBySlowLogger(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	logHandler := &blockingSlogHandler{
		blockOn: "request handler dropped",
		entered: make(chan struct{}),
		gate:    make(chan struct{}),
	}
	var releaseLogOnce sync.Once
	releaseLog := func() { releaseLogOnce.Do(func() { close(logHandler.gate) }) }

	m, err := New(Config{
		Logger:   slog.New(logHandler),
		Settings: testSettings("local.example.net", testDict),
		Timers:   Timers{Closing: 5 * time.Second},
		Limits:   Limits{HandlersPerConnection: 1, ApplicationQueue: 4},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []datatype.DiameterIdentity{"peer1.example.net", "peer2.example.net"} {
		if err := m.AddPeer(PeerConfig{Host: host, NoAutoReconnect: true}); err != nil {
			t.Fatal(err)
		}
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &diam.Server{Dict: testDict}
	if err := m.BindServer(srv); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(l) }()
	defer func() { _ = srv.Shutdown(context.Background()) }()

	handlerEntered := make(chan struct{})
	handlerRelease := make(chan struct{})
	var releaseHandlerOnce sync.Once
	releaseHandler := func() { releaseHandlerOnce.Do(func() { close(handlerRelease) }) }
	defer releaseHandler()
	defer releaseLog()
	m.HandleIdx(diam.CommandIndex{AppID: 4, Code: diam.ReAuth, Request: true}, diam.HandlerFunc(func(diam.Conn, *diam.Message) {
		close(handlerEntered)
		<-handlerRelease
	}))

	openPeer := func(host string) (net.Conn, *session) {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		cer := capabilitiesExchangeRequest(t)
		for _, a := range cer.AVP {
			if a.Code == avp.OriginHost {
				a.Data = datatype.DiameterIdentity(host)
			}
		}
		write(t, c, cer)
		if code(t, read(t, c)) != diam.Success {
			t.Fatalf("CEA failed for %s", host)
		}
		waitUntil := time.Now().Add(2 * time.Second)
		for {
			m.mu.RLock()
			s := m.peers[host].activeSession.Load()
			m.mu.RUnlock()
			if s != nil {
				return c, s
			}
			if time.Now().After(waitUntil) {
				t.Fatalf("peer %s activeSession was not published", host)
			}
			time.Sleep(time.Millisecond)
		}
	}

	c1, s1 := openPeer("peer1.example.net")
	defer func() { _ = c1.Close() }()
	c2, s2 := openPeer("peer2.example.net")
	defer func() { _ = c2.Close() }()

	// Occupy peer1's single handler slot and queue a second request.
	write(t, c1, handlerApplicationRequest(t))
	<-handlerEntered
	write(t, c1, handlerApplicationRequest(t))
	deadline := time.Now().Add(time.Second)
	for {
		exec := s1.appExecutor()
		exec.mu.Lock()
		q := exec.count
		exec.mu.Unlock()
		if q >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second request was not queued")
		}
		time.Sleep(time.Millisecond)
	}

	// Close with a 60ms context deadline while neither peer answers DPR and
	// logger blocks on dropped-handler records.
	closeCtx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	start := time.Now()
	closeErr := m.Close(closeCtx, sm.DisconnectRebooting)
	elapsed := time.Since(start)
	if !errors.Is(closeErr, context.DeadlineExceeded) {
		t.Fatalf("Manager.Close = %v, want DeadlineExceeded", closeErr)
	}
	if elapsed > 400*time.Millisecond {
		t.Fatalf("Manager.Close blocked %v on slow logger", elapsed)
	}
	// Both sessions MUST already be sealed/closed without waiting on the blocked logger.
	select {
	case <-s1.closed:
	default:
		t.Fatal("session 1 was not sealed on forceClose")
	}
	select {
	case <-s2.closed:
	default:
		t.Fatal("session 2 was not sealed on forceClose (delayed behind slow logger)")
	}
	// Verify async log goroutine was launched and releasing everything completes cleanly.
	select {
	case <-logHandler.entered:
	case <-time.After(time.Second):
		t.Fatal("async dropped-handler diagnostic did not run")
	}
	releaseHandler()
	releaseLog()
	select {
	case <-m.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Manager.closed did not finish after releasing handler and logger")
	}
	assertCleanAccounting(t, m)
}

// TestHeldInvalidCERDuringCEAPreventsTransientEligibility verifies that a
// pipelined CER with invalid header bits (which queues a terminal 3008 answer
// with CloseAfter=true) prevents responder routing eligibility from ever being
// published even while the 3008 rejection write is stalled.
func TestHeldInvalidCERDuringCEAPreventsTransientEligibility(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	var sawEligible atomic.Bool
	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: testSettings("local.example.net", testDict),
		Timers:   Timers{CER: 2 * time.Second, Closing: 500 * time.Millisecond},
		OnPeerEvent: func(ev PeerEvent) {
			if ev.Peer.Eligible {
				sawEligible.Store(true)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{Host: "known.example.net", NoAutoReconnect: true}); err != nil {
		t.Fatal(err)
	}
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"known.example.net"}}}); err != nil {
		t.Fatal(err)
	}

	ceaEntered := make(chan struct{})
	releaseCEA := make(chan struct{})
	rejectEntered := make(chan struct{})
	releaseReject := make(chan struct{})
	var ceaOnce, rejectOnce sync.Once
	var releaseRejectOnce sync.Once
	unblockReject := func() { releaseRejectOnce.Do(func() { close(releaseReject) }) }

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &diam.Server{
		Dict: testDict,
		OnNewConnection: func(c diam.Conn) {
			if s := m.getSession(c); s != nil {
				s.beforePublication = func(msg *diam.Message) {
					if msg.Header.CommandCode == diam.CapabilitiesExchange && msg.Header.CommandFlags&diam.RequestFlag == 0 {
						if answerCode(msg) == diam.Success {
							ceaOnce.Do(func() {
								close(ceaEntered)
								<-releaseCEA
							})
						} else {
							rejectOnce.Do(func() {
								close(rejectEntered)
								<-releaseReject
							})
						}
					}
				}
			}
		},
	}
	if err := m.BindServer(srv); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(l) }()
	defer closeManager(t, m, srv)
	defer unblockReject()

	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	write(t, conn, capabilitiesExchangeRequest(t))
	<-ceaEntered

	// Pipeline a second CER with invalid P-bit set (RFC 6733 §3/§5.3 -> 3008 with CloseAfter).
	badCER := capabilitiesExchangeRequest(t)
	badCER.Header.CommandFlags |= diam.ProxiableFlag
	badCER.Header.HopByHopID = 7301
	write(t, conn, badCER)

	m.mu.RLock()
	a := m.peers["known.example.net"]
	m.mu.RUnlock()
	deadline := time.Now().Add(time.Second)
	for {
		m.mu.RLock()
		var s *session
		for _, cand := range m.sessions {
			if owner, _ := cand.binding(); owner == a {
				s = cand
				break
			}
		}
		m.mu.RUnlock()
		if s != nil {
			s.coreMu.Lock()
			nHeld := len(s.held)
			s.coreMu.Unlock()
			if nHeld >= 1 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("invalid CER was not held during SendingCEA")
		}
		time.Sleep(time.Millisecond)
	}

	close(releaseCEA)
	if cea := read(t, conn); code(t, cea) != diam.Success {
		t.Fatalf("first CEA = %v", cea)
	}
	select {
	case <-rejectEntered:
	case <-time.After(time.Second):
		t.Fatal("3008 rejection answer did not reach writer")
	}

	// While the 3008 CloseAfter rejection is stalled in the writer, responder
	// MUST NOT be routable or eligible.
	if m.HasRoute("example.net", 4) || m.Peers()[0].Eligible || sawEligible.Load() {
		t.Fatalf("responder published routing eligibility despite queued terminal 3008 rejection: peers=%+v", m.Peers())
	}
	unblockReject()
	if rej := read(t, conn); code(t, rej) != diam.InvalidHDRBits {
		t.Fatalf("rejection answer code = %d, want 3008", code(t, rej))
	}
}

// TestDeferredShutdownPreservesManagerCauseOverListenerShutdown verifies that
// when CEA is already in ceaStatePublishing and Manager.Close defers DPR with
// DisconnectDoNotWantToTalkToYou (2), a subsequent listener shutdown request
// (DisconnectRebooting, 0) cannot overwrite Manager's disconnect cause.
func TestDeferredShutdownPreservesManagerCauseOverListenerShutdown(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: testSettings("local.example.net", testDict),
		Timers:   Timers{CER: 2 * time.Second, Closing: time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{Host: "known.example.net", NoAutoReconnect: true}); err != nil {
		t.Fatal(err)
	}

	ceaWriting := make(chan struct{})
	releaseCEA := make(chan struct{})
	var ceaOnce sync.Once

	c1, c2 := net.Pipe()
	defer func() { _ = c2.Close() }()
	gated := &gatedGateNetConn{
		Conn:        c1,
		blockFirst:  true,
		firstHeld:   ceaWriting,
		releaseGate: releaseCEA,
	}
	srv := &diam.Server{Dict: testDict}
	if err := m.BindServer(srv); err != nil {
		t.Fatal(err)
	}
	dconn, err := srv.NewConn(gated)
	if err != nil {
		t.Fatal(err)
	}
	s := m.acceptConnection(dconn)
	if s == nil {
		t.Fatal("acceptConnection returned nil")
	}

	// Drive CER -> CEA enters WriteTo (so ceaState == ceaStatePublishing!).
	write(t, c2, capabilitiesExchangeRequest(t))
	select {
	case <-ceaWriting:
	case <-time.After(time.Second):
		t.Fatal("CEA did not enter physical WriteTo")
	}
	if s.ceaState.Load() != ceaStatePublishing {
		t.Fatalf("ceaState = %d, want ceaStatePublishing", s.ceaState.Load())
	}

	// Issue Manager.Close with cause 2, then listener shutdown with cause 0.
	m.mu.RLock()
	a := m.peers["known.example.net"]
	m.mu.RUnlock()
	closeDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		closeDone <- m.Close(ctx, sm.DisconnectDoNotWantToTalkToYou)
	}()
	// Wait until actor has handled stopCh and set pendingStop.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-a.stopCh:
			time.Sleep(15 * time.Millisecond)
			goto sendListenerStop
		default:
			time.Sleep(time.Millisecond)
		}
	}
	t.Fatal("Manager.Close did not close stopCh")
sendListenerStop:
	a.requestStopSession(s)
	time.Sleep(15 * time.Millisecond)

	// Release CEA write and inspect the DPR emitted immediately afterward.
	ceaOnce.Do(func() { close(releaseCEA) })

	// First frame on gated.writes is CEA, second frame is DPR!
	deadline = time.Now().Add(time.Second)
	var dpr *diam.Message
	for time.Now().Before(deadline) {
		gated.mu.Lock()
		n := len(gated.writes)
		var frame []byte
		if n >= 2 {
			frame = append([]byte(nil), gated.writes[1]...)
		}
		gated.mu.Unlock()
		if frame != nil {
			var err error
			dpr, err = diam.ReadMessage(bytes.NewReader(frame), testDict)
			if err != nil {
				t.Fatalf("decode DPR: %v", err)
			}
			break
		}
		time.Sleep(time.Millisecond)
	}
	if dpr == nil {
		t.Fatal("DPR not emitted after deferred CEA write completed")
	}
	if dpr.Header.CommandCode != diam.DisconnectPeer {
		t.Fatalf("second frame cmd = %d, want DPR (282)", dpr.Header.CommandCode)
	}
	causeAVP, err := dpr.FindAVP(avp.DisconnectCause, 0)
	if err != nil {
		t.Fatalf("DPR missing Disconnect-Cause: %v", err)
	}
	if causeAVP.Data != datatype.Enumerated(sm.DisconnectDoNotWantToTalkToYou) {
		t.Fatalf("DPR Disconnect-Cause = %v, want DO_NOT_WANT_TO_TALK_TO_YOU (2)", causeAVP.Data)
	}
	// Answer DPR with DPA so Manager.Close returns cleanly.
	dpa := dpr.Answer(diam.Success)
	dpa.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("known.example.net")))
	dpa.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	write(t, c2, dpa)

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Manager.Close = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Manager.Close timed out")
	}
}

// TestHeldReplayNotificationsDeliveredDuringShutdown verifies that required-
// reply observer notifications (Queued -> Failed) produced by replaying held
// inputs are still delivered in order even when Manager.Close is already active.
func TestHeldReplayNotificationsDeliveredDuringShutdown(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	var mu sync.Mutex
	var statuses []diam.ProtocolReplyStatus
	failedDone := make(chan struct{})
	var failedOnce sync.Once

	settings := testSettings("local.example.net", testDict)
	settings.OnProtocolError = func(ev diam.ProtocolErrorEvent) {
		if ev.Reply == diam.ProtocolReplyQueued || ev.Reply == diam.ProtocolReplyFailed {
			mu.Lock()
			statuses = append(statuses, ev.Reply)
			mu.Unlock()
			if ev.Reply == diam.ProtocolReplyFailed {
				failedOnce.Do(func() { close(failedDone) })
			}
		}
	}

	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: settings,
		Timers:   Timers{CER: 2 * time.Second, Closing: 500 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{Host: "known.example.net", NoAutoReconnect: true}); err != nil {
		t.Fatal(err)
	}

	ceaWriting := make(chan struct{})
	releaseCEA := make(chan struct{})
	var writes atomic.Int32
	fc := newFakeConn(testDict)
	errConn := &scriptedWriteConn{
		fakeConn: fc,
		onWrite: func(b []byte) (int, error) {
			if writes.Add(1) == 1 {
				close(ceaWriting)
				<-releaseCEA
				return len(b), nil
			}
			return 0, errors.New("simulated held reply write failure during shutdown")
		},
	}
	s := m.acceptConnection(errConn)
	if s == nil {
		t.Fatal("acceptConnection returned nil")
	}

	// CER enters ceaStatePublishing; unhandled request enters Hold.
	m.ServeDIAM(errConn, capabilitiesExchangeRequest(t))
	select {
	case <-ceaWriting:
	case <-time.After(time.Second):
		t.Fatal("CEA did not reach writer")
	}
	req := handlerApplicationRequest(t)
	req.Header.HopByHopID = 9301
	m.ServeDIAM(errConn, req)

	deadline := time.Now().Add(time.Second)
	for {
		s.coreMu.Lock()
		nHeld := len(s.held)
		s.coreMu.Unlock()
		if nHeld >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("request not held")
		}
		time.Sleep(time.Millisecond)
	}

	// Start Manager.Close (m.closing = true, deferred pendingStop on actor!)
	// BEFORE releasing CEA so replayHeld runs while m.closing == true.
	closeDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		closeDone <- m.Close(ctx, sm.DisconnectRebooting)
	}()
	deadline = time.Now().Add(time.Second)
	for !m.isClosing() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(15 * time.Millisecond)
	close(releaseCEA)

	select {
	case <-failedDone:
	case <-time.After(2 * time.Second):
		t.Fatal("held replay notifications dropped during Manager.Close")
	}
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Manager.Close = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Manager.Close timed out")
	}

	mu.Lock()
	got := append([]diam.ProtocolReplyStatus(nil), statuses...)
	mu.Unlock()
	if len(got) < 2 || got[0] != diam.ProtocolReplyQueued || got[1] != diam.ProtocolReplyFailed {
		t.Fatalf("observer reply sequence during shutdown = %v, want [Queued Failed]", got)
	}
}

// TestOverload5012RefusesDeclaredEmptyAnswerCommand verifies that a command
// explicitly declared in the dictionary with an empty answer grammar is NOT
// treated as absent and does not bypass answer validation.
func TestOverload5012RefusesDeclaredEmptyAnswerCommand(t *testing.T) {
	d := newTestDictionary(dict.Base())
	if err := d.Load(strings.NewReader(`<diameter>
		<application id="778" type="auth" name="EmptyAnswerApp">
			<command name="Empty-Ans" short="EA" code="7780">
				<request proxiable="true">
					<rule avp="Session-Id" required="true" max="1"/>
					<rule avp="Origin-Host" required="true" max="1"/>
					<rule avp="Origin-Realm" required="true" max="1"/>
				</request>
				<answer proxiable="true"/>
			</command>
		</application>
	</diameter>`)); err != nil {
		t.Fatal(err)
	}
	records := logtest.New()
	m, err := New(Config{
		Logger:   records.Logger(),
		Settings: testSettings("local.example.net", d),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeManager(t, m, nil)

	var wrote atomic.Int32
	fc := &scriptedWriteConn{
		fakeConn: newFakeConn(d),
		onWrite: func(b []byte) (int, error) {
			wrote.Add(1)
			return len(b), nil
		},
	}
	s := &session{m: m, c: fc, closed: make(chan struct{})}

	req := diam.NewMessage(7780, diam.RequestFlag|diam.ProxiableFlag, 778, 55, 66, d)
	req.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("empty-ans-1")))
	req.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("remote.example.net")))
	req.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	s.rejectOverloadedRequest(req)

	if wrote.Load() != 0 {
		t.Fatalf("emitted %d answer(s) for declared command with empty answer grammar", wrote.Load())
	}
}

// TestSettledNotSentRacingSuspectAndRetire verifies that after a native write
// acquires the physical gate and settles with definitive NotSent, concurrent
// watchdog SUSPECT or generation retirement racing failure logging keeps T=0 on
// first physical transmission while still preserving T=1 when an earlier leg
// actually transmitted bytes (RFC 6733 §3).
func TestSettledNotSentRacingSuspectAndRetire(t *testing.T) {
	for _, tc := range []struct {
		name      string
		trigger   string
		priorSent bool
	}{
		{name: "suspect", trigger: "suspect"},
		{name: "retire", trigger: "retire"},
		{name: "prior-sent-preserved", trigger: "suspect", priorSent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testDict := newTestDictionary(creditcontrol.Dictionary())
			logHandler := &blockingSlogHandler{
				blockOn: "message-local write rejected",
				entered: make(chan struct{}),
				gate:    make(chan struct{}),
			}
			var releaseLogOnce sync.Once
			releaseLog := func() { releaseLogOnce.Do(func() { close(logHandler.gate) }) }
			defer releaseLog()

			// Native SCTP connection that settles definitive NotSent via
			// SCTPWriteTimeoutKeep immediately after acquiring the write gate.
			rawNotSent := newSyntheticTimeoutSCTPConn(4)
			srv := &diam.Server{
				Dict:                   testDict,
				WriteTimeout:           5 * time.Millisecond,
				SCTPWriteTimeoutPolicy: diam.SCTPWriteTimeoutKeep,
				Handler:                diam.HandlerFunc(func(diam.Conn, *diam.Message) {}),
			}
			notSentConn, err := srv.NewConn(rawNotSent)
			if err != nil {
				t.Fatal(err)
			}
			defer notSentConn.Close()

			m, err := New(Config{
				Logger:   slog.New(logHandler),
				Settings: testSettings("local.example.net", testDict),
				Timers:   Timers{Request: 2 * time.Second, Closing: 200 * time.Millisecond, Write: 500 * time.Millisecond},
				Limits:   Limits{Events: 8, WriteQueue: 4, PendingPerPeer: 16},
			})
			if err != nil {
				t.Fatal(err)
			}

			names := [3]datatype.DiameterIdentity{"a.example.net", "b.example.net", "c.example.net"}
			aSent := make(chan struct{})
			var aSentOnce sync.Once
			var actors [3]*actor
			var sessions [3]*session
			for i, name := range names {
				var c diam.Conn
				switch {
				case !tc.priorSent && i == 0:
					c = notSentConn
				case tc.priorSent && i == 0:
					c = &scriptedWriteConn{
						fakeConn: newFakeConn(testDict),
						onWrite: func(b []byte) (int, error) {
							aSentOnce.Do(func() { close(aSent) })
							return len(b), nil
						},
					}
				case tc.priorSent && i == 1:
					c = notSentConn
				default:
					c = newFakeConn(testDict)
				}
				a := &actor{
					m:      m,
					cfg:    PeerConfig{Host: name},
					events: make(chan event, 16),
					done:   make(chan struct{}),
					state:  IOpen,
					meta:   &smpeer.Metadata{OriginHost: name, OriginRealm: "example.net", Applications: []uint32{4}},
				}
				s := &session{
					m:             m,
					c:             c,
					actor:         a,
					gen:           1,
					writes:        make(chan writeRequest, 20),
					appWriteLimit: 4,
					ingress:       make(chan incoming, 8),
					closed:        make(chan struct{}),
				}
				if tracker, ok := diam.ConnAs[interface{ PendingRequests() *diam.PendingRequests }](c); ok {
					s.requests = tracker.PendingRequests()
				}
				a.i, a.active = s, s
				a.publishHealth(WatchdogOkay, nil)
				close(a.done)
				m.peers[identity(name)] = a
				m.sessions[c] = s
				actors[i] = a
				sessions[i] = s
				if c == notSentConn || (tc.priorSent && i == 0) {
					m.wg.Add(1)
					go s.writer()
				}
			}
			if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: names[:]}}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				releaseLog()
				for _, s := range sessions {
					s.close()
				}
				close(m.done)
				m.wg.Wait()
			})

			resCh := sendAsync(m, context.Background(), outboundRequest("", "example.net"))

			notSentIdx := 0
			targetIdx := 1
			if tc.priorSent {
				// Wait for Peer A to physically transmit the request, then
				// trigger SUSPECT on A so the request moves to B (which settles
				// definitive NotSent while p.everSent is already true).
				select {
				case <-aSent:
				case <-time.After(time.Second):
					t.Fatal("peer A did not transmit initial request")
				}
				actors[0].publishWatchdog(WatchdogSuspect, errors.New("a silent"))
				notSentIdx = 1
				targetIdx = 2
			}

			// Wait until the native NotSent attempt is settled and paused in failure logging
			// BEFORE failoverUnsentAttempt detaches p.entries[sessions[notSentIdx]].
			select {
			case <-logHandler.entered:
			case <-time.After(time.Second):
				t.Fatal("writer did not enter failure logging after native NotSent settlement")
			}

			switch tc.trigger {
			case "suspect":
				actors[notSentIdx].publishWatchdog(WatchdogSuspect, errors.New("silent"))
			case "retire":
				if err := m.HandleRetire(notSentConn, diam.SCTPAssociationRestart); err != nil {
					t.Fatalf("HandleRetire: %v", err)
				}
			}

			// Failover must proceed immediately to the next peer with exact T flag.
			nextReq := nextWrite(t, sessions[targetIdx])
			gotT := nextReq.Header.CommandFlags&diam.RetransmittedFlag != 0
			if gotT != tc.priorSent {
				t.Fatalf("%s: failover request T=%v, want %v (header=%+v)", tc.name, gotT, tc.priorSent, nextReq.Header)
			}

			releaseLog()
			m.receiveAnswer(sessions[targetIdx], nextReq.Answer(diam.Success))
			select {
			case res := <-resCh:
				if res.err != nil || res.answer == nil {
					t.Fatalf("Send = %+v", res)
				}
			case <-time.After(time.Second):
				t.Fatal("Send did not complete")
			}
			// Wait for the resumed writer to finish its deferred Hop-by-Hop release.
			dl := time.Now().Add(time.Second)
			for time.Now().Before(dl) {
				m.pendingMu.Lock()
				nCtrl := len(m.controls)
				m.pendingMu.Unlock()
				if nCtrl == 0 {
					break
				}
				time.Sleep(time.Millisecond)
			}
			assertCleanAccounting(t, m, sessions[0], sessions[1], sessions[2])
		})
	}
}

// TestOpenSessionFatalErrorImmediatelyVetoesRouting verifies that when a fatal
// malformed application request arrives on an already-open session (where
// closure is reader-owned and the error answer has CloseAfter=false), routing
// eligibility and PeerSnapshot.Eligible immediately turn false while the error
// answer write is still stalled, preventing Manager.Send from selecting it.
func TestOpenSessionFatalErrorImmediatelyVetoesRouting(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: testSettings("local.example.net", testDict),
		Timers:   Timers{CER: 2 * time.Second, Closing: 2 * time.Second, Write: 2 * time.Second, Request: 2 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{Host: "known.example.net", NoAutoReconnect: true}); err != nil {
		t.Fatal(err)
	}
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"known.example.net"}}}); err != nil {
		t.Fatal(err)
	}

	replyEntered := make(chan struct{})
	releaseReply := make(chan struct{})
	var replyOnce, releaseOnce sync.Once
	unblockReply := func() { releaseOnce.Do(func() { close(releaseReply) }) }
	defer unblockReply()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &diam.Server{
		Dict: testDict,
		OnNewConnection: func(c diam.Conn) {
			if s := m.getSession(c); s != nil {
				s.beforePublication = func(msg *diam.Message) {
					if msg.Header.CommandCode == diam.ReAuth && msg.Header.CommandFlags&diam.RequestFlag == 0 {
						replyOnce.Do(func() {
							close(replyEntered)
							<-releaseReply
						})
					}
				}
			}
		},
	}
	if err := m.BindServer(srv); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(l) }()
	defer closeManager(t, m, srv)

	tcpConn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tcpConn.Close() }()

	// Establish the session normally and verify it is eligible for routing.
	write(t, tcpConn, capabilitiesExchangeRequest(t))
	if code(t, read(t, tcpConn)) != diam.Success {
		t.Fatal("CEA did not succeed")
	}
	awaitEligible(t, m, true)
	if !m.HasRoute("example.net", 4) {
		t.Fatal("route not eligible after CEA")
	}

	// Send a fatal malformed application request (UnsupportedVersion 5011) on
	// the open session; the error answer write stalls in beforePublication.
	bad := handlerApplicationRequest(t)
	bad.Header.HopByHopID = 7711
	wire, err := bad.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	wire[0] = 2 // UnsupportedVersion (5011), fatal
	if _, err := tcpConn.Write(wire); err != nil {
		t.Fatal(err)
	}
	select {
	case <-replyEntered:
	case <-time.After(time.Second):
		t.Fatal("fatal 5011 error answer did not reach writer")
	}

	// While the fatal error answer is still stalled (CloseAfter=false, reader
	// waiting), the doomed session MUST immediately be ineligible for routing.
	awaitEligible(t, m, false)
	if m.HasRoute("example.net", 4) {
		t.Fatal("HasRoute remained true while open session was committed to fatal reader closure")
	}
	sendCtx, sendCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer sendCancel()
	if _, err := m.Send(sendCtx, outboundRequest("", "example.net")); !errors.Is(err, ErrUnableToDeliver) {
		t.Fatalf("Manager.Send during stalled fatal error answer = %v, want ErrUnableToDeliver", err)
	}

	// Release the stalled 5011 answer and verify it is delivered and the session closes cleanly.
	unblockReply()
	ans := read(t, tcpConn)
	if code(t, ans) != diam.UnsupportedVersion || ans.Header.HopByHopID != 7711 {
		t.Fatalf("unexpected fatal answer: code=%d h2h=%d", code(t, ans), ans.Header.HopByHopID)
	}
}

// TestPeerClosingTimeoutAppliesToFatalReplies verifies that PeerConfig.ClosingTimeout
// overrides Manager Timers.Closing for held fatal replies (both before replay and
// after transfer to the writer) as well as ordinary fatal replies on established
// sessions, while unbound sessions fall back to Timers.Closing.
func TestPeerClosingTimeoutAppliesToFatalReplies(t *testing.T) {
	t.Run("deterministic-clock", func(t *testing.T) {
		a, s, clock := newWatchdogTestActor(t, WatchdogOkay)
		a.cfg.NoAutoReconnect = true
		a.cfg.ClosingTimeout = 75 * time.Millisecond
		s.m.cfg.Timers.Closing = 5 * time.Second
		s.ingress = make(chan incoming, 8)
		s.m.sessions[s.c] = s
		reportingStartActor(t, a)
		s.m.wg.Add(1)
		go s.dispatch()

		msg := watchdogRequest(t)
		me := &diam.MessageError{ResultCode: diam.InvalidAVPLength, Fatal: true, Err: io.ErrUnexpectedEOF}
		mark := clock.timerCount()
		done := make(chan error, 1)
		go func() { done <- s.m.HandleMessageError(s.c, msg, me) }()
		clock.waitTimers(t, mark+1)
		w := requiredQueuedWrite(t, s)

		clock.mu.Lock()
		gotDur := clock.timers[len(clock.timers)-1].duration
		clock.mu.Unlock()
		if gotDur != 75*time.Millisecond {
			t.Fatalf("open-session fatal reply timer duration = %v, want peer override 75ms (manager Closing=5s)", gotDur)
		}
		s.abortProtocol()
		s.finishProtocolWriter(w, protocol.SkippedStage, 0, diam.ErrConnectionRetired)
		if err := <-done; err != nil {
			t.Fatalf("HandleMessageError: %v", err)
		}

		// Unbound session falls back to Manager Timers.Closing.
		unbound := &session{m: s.m, c: newFakeConn(s.m.dictionary()), closed: make(chan struct{})}
		if got := unbound.closingTimeout(); got != 5*time.Second {
			t.Fatalf("unbound session closingTimeout = %v, want manager default 5s", got)
		}
	})

	for _, mode := range []string{"held-before-replay", "held-after-transfer", "open-session"} {
		t.Run(mode, func(t *testing.T) {
			testDict := newTestDictionary(creditcontrol.Dictionary())
			m, err := New(Config{
				Logger:   logtest.New().Logger(),
				Settings: testSettings("local.example.net", testDict),
				Timers:   Timers{CER: 5 * time.Second, Closing: 5 * time.Second, Write: 5 * time.Second},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := m.AddPeer(PeerConfig{
				Host:            "known.example.net",
				ClosingTimeout:  60 * time.Millisecond,
				NoAutoReconnect: true,
			}); err != nil {
				t.Fatal(err)
			}

			ceaEntered := make(chan struct{})
			releaseCEA := make(chan struct{})
			var releaseCEAOnce sync.Once
			unblockCEA := func() { releaseCEAOnce.Do(func() { close(releaseCEA) }) }
			answerEntered := make(chan struct{})
			releaseAnswer := make(chan struct{})
			var releaseAnswerOnce sync.Once
			unblockAnswer := func() { releaseAnswerOnce.Do(func() { close(releaseAnswer) }) }
			var ceaOnce, replyOnce sync.Once
			connCh := make(chan diam.Conn, 1)

			rawListener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			releaseGracefulClose := make(chan struct{})
			defer close(releaseGracefulClose)
			l := &blockingCloseAbortListener{Listener: rawListener, releaseClose: releaseGracefulClose}

			srv := &diam.Server{
				Dict: testDict,
				OnNewConnection: func(c diam.Conn) {
					connCh <- c
					if s := m.getSession(c); s != nil {
						s.beforePublication = func(msg *diam.Message) {
							if msg.Header.CommandCode == diam.CapabilitiesExchange && msg.Header.CommandFlags&diam.RequestFlag == 0 {
								ceaOnce.Do(func() {
									close(ceaEntered)
									if mode != "open-session" {
										<-releaseCEA
									}
								})
								return
							}
							if mode != "held-before-replay" && msg.Header.CommandCode == diam.ReAuth && msg.Header.CommandFlags&diam.RequestFlag == 0 {
								replyOnce.Do(func() {
									close(answerEntered)
									<-releaseAnswer
								})
							}
						}
					}
				},
			}
			if err := m.BindServer(srv); err != nil {
				t.Fatal(err)
			}
			go func() { _ = srv.Serve(l) }()
			defer closeManager(t, m, srv)
			defer unblockCEA()
			defer unblockAnswer()

			tcpConn, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tcpConn.Close() }()

			write(t, tcpConn, capabilitiesExchangeRequest(t))
			serverConn := <-connCh
			<-ceaEntered
			if mode == "open-session" {
				if code(t, read(t, tcpConn)) != diam.Success {
					t.Fatal("CEA failed")
				}
				awaitEligible(t, m, true)
			}

			s := m.getSession(serverConn)
			if s == nil {
				t.Fatal("server session missing")
			}

			bad := handlerApplicationRequest(t)
			bad.Header.HopByHopID = 8901
			wire, err := bad.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			wire[0] = 2 // UnsupportedVersion (5011), fatal
			start := time.Now()
			if _, err := tcpConn.Write(wire); err != nil {
				t.Fatal(err)
			}

			if mode != "open-session" {
				holdDeadline := time.Now().Add(time.Second)
				for {
					s.coreMu.Lock()
					nHeld := len(s.held)
					s.coreMu.Unlock()
					if nHeld == 1 {
						break
					}
					if time.Now().After(holdDeadline) {
						t.Fatalf("%s: fatal request did not enter s.held while CEA was gated", mode)
					}
					time.Sleep(time.Millisecond)
				}
			}
			if mode == "held-after-transfer" {
				unblockCEA()
			}
			if mode != "held-before-replay" {
				select {
				case <-answerEntered:
				case <-time.After(time.Second):
					t.Fatalf("%s: fatal error answer did not reach writer", mode)
				}
			}

			dd, ok := diam.ConnAs[interface{ DispatchDone() <-chan struct{} }](serverConn)
			if !ok {
				t.Fatal("serverConn missing DispatchDone")
			}
			select {
			case <-dd.DispatchDone():
			case <-time.After(600 * time.Millisecond):
				t.Fatalf("%s: fatal reply did not expire within peer ClosingTimeout 60ms (manager Closing=5s)", mode)
			}
			if elapsed := time.Since(start); elapsed > 600*time.Millisecond {
				t.Fatalf("%s: closed after %v, want bounded by peer ClosingTimeout 60ms", mode, elapsed)
			}
			bc := l.firstConn()
			if bc == nil || !bc.aborted.Load() {
				t.Fatalf("%s: physical transport was not aborted via Abort()", mode)
			}
			if bc.closeEntered.Load() {
				t.Fatalf("%s: expiration entered blocking graceful Close() instead of Abort()", mode)
			}
			unblockCEA()
			unblockAnswer()
		})
	}
}
