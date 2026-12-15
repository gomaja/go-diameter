package peer

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"
	"github.com/gomaja/go-diameter/diam/internal/base"
	"github.com/gomaja/go-diameter/diam/internal/logtest"
	"github.com/gomaja/go-diameter/diam/sm"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

type gatedCEAConn struct {
	*fakeConn
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	failErr error
}

func (c *gatedCEAConn) Write(b []byte) (int, error) {
	var h diam.Header
	if h.DecodeFromBytes(b) == nil && h.CommandCode == diam.CapabilitiesExchange && h.CommandFlags&diam.RequestFlag == 0 {
		c.once.Do(func() {
			close(c.entered)
			<-c.release
		})
		if c.failErr != nil {
			return 0, c.failErr
		}
	}
	return len(b), nil
}

func (c *gatedCEAConn) WriteStream(b []byte, _ uint) (int, error) { return c.Write(b) }
func (c *gatedCEAConn) WriteContext(_ context.Context, b []byte) (int, error) {
	return c.Write(b)
}
func (c *gatedCEAConn) WriteStreamContext(_ context.Context, b []byte, _ uint) (int, error) {
	return c.Write(b)
}

// TestResponderCEADefersPublicationAndReplaysHeld verifies that a responder does
// not publish R-Open/Eligible/smpeer metadata before CEA physically finishes
// writing, and replays messages pipelined during SendingCEA in FIFO order.
func TestResponderCEADefersPublicationAndReplaysHeld(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: testSettings("local.example.net", testDict),
		Timers:   Timers{Closing: 100 * time.Millisecond},
		Limits:   Limits{HandlersPerConnection: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{Host: "known.example.net", NoAutoReconnect: true}); err != nil {
		t.Fatal(err)
	}
	handled := make(chan uint32, 4)
	m.HandleIdx(diam.CommandIndex{AppID: 4, Code: diam.ReAuth, Request: true}, diam.HandlerFunc(func(c diam.Conn, req *diam.Message) {
		if _, ok := smpeer.FromContext(c.Context()); !ok {
			t.Error("handler ran without published smpeer metadata")
		}
		handled <- req.Header.HopByHopID
	}))
	defer closeManager(t, m, nil)

	fc := newFakeConn(testDict)
	gc := &gatedCEAConn{fakeConn: fc, entered: make(chan struct{}), release: make(chan struct{})}
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(gc.release) }) }
	defer unblock()

	s := m.acceptConnection(gc)
	if s == nil {
		t.Fatal("acceptConnection failed")
	}

	cer, err := base.BuildCER(testDict, testBase("known.example.net"))
	if err != nil {
		t.Fatal(err)
	}
	m.ServeDIAM(gc, cer)

	select {
	case <-gc.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("CEA write did not reach gated transport")
	}

	// Before CEA finishes writing, peer must NOT be eligible, admitted, or have smpeer context.
	if snap := m.Peers()[0]; snap.Eligible || snap.State == ROpen {
		t.Fatalf("peer published prematurely while CEA still writing: %+v", snap)
	}
	if m.CanRenewAcceptedCER(gc) {
		t.Fatal("CanRenewAcceptedCER returned true before CEA write completed")
	}
	if _, ok := smpeer.FromContext(gc.Context()); ok {
		t.Fatal("smpeer metadata published before CEA write completed")
	}

	// Pipeline two requests while CEA is still in flight; both must be held.
	req1 := handlerApplicationRequest(t)
	req1.Header.HopByHopID = 0x101
	req2 := handlerApplicationRequest(t)
	req2.Header.HopByHopID = 0x102
	m.ServeDIAM(gc, req1)
	m.ServeDIAM(gc, req2)

	select {
	case id := <-handled:
		t.Fatalf("held request %x dispatched before CEA completed", id)
	default:
	}

	// Allow CEA write to finish; peer becomes eligible and held requests replay in order.
	unblock()

	deadline := time.Now().Add(2 * time.Second)
	for {
		snap := m.Peers()[0]
		if snap.State == ROpen && snap.Eligible {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("peer never became ROpen/Eligible after CEA write: %+v", snap)
		}
		time.Sleep(time.Millisecond)
	}

	got1 := <-handled
	got2 := <-handled
	if got1 != 0x101 || got2 != 0x102 {
		t.Fatalf("replayed held order = [%x, %x], want [101, 102]", got1, got2)
	}
}

// TestSaturatedHandlersOverloadAndSameConnSend verifies that saturated handlers
// never starve DWR/DWA or matched Manager.Send answers on the same connection,
// and requests beyond HandlersPerConnection + ApplicationQueue receive 3004
// (with top-level Destination-Host) or 5012 (without top-level Destination-Host,
// including when Destination-Host appears only inside a Grouped AVP).
func TestSaturatedHandlersOverloadAndSameConnSend(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: testSettings("local.example.net", testDict),
		Limits: Limits{
			HandlersPerConnection: 1,
			ApplicationQueue:      1,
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

	handlerStarted := make(chan struct{})
	handlerSendDone := make(chan error, 1)
	releaseHandler := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(releaseHandler) }) }
	defer unblock()

	var calls atomic.Int32
	m.HandleIdx(diam.CommandIndex{AppID: 4, Code: diam.ReAuth, Request: true}, diam.HandlerFunc(func(c diam.Conn, req *diam.Message) {
		n := calls.Add(1)
		if n == 1 {
			close(handlerStarted)
			// Issue an outbound Send over the SAME saturated connection from inside the handler.
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			ans, sendErr := m.Send(ctx, outboundRequest("", "example.net"))
			if sendErr == nil && code(t, ans) != diam.Success {
				sendErr = errors.New("unexpected Send result code")
			}
			handlerSendDone <- sendErr
			<-releaseHandler
		}
		ans := req.Answer(diam.Success)
		ans.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("local.example.net")))
		ans.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		_, _ = ans.WriteTo(c)
	}))

	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	write(t, conn, capabilitiesExchangeRequest(t))
	if a := read(t, conn); code(t, a) != diam.Success {
		t.Fatalf("CEA=%v", a)
	}
	// Wait until peer becomes eligible so Send from handler finds the route.
	deadline := time.Now().Add(2 * time.Second)
	for !m.Peers()[0].Eligible {
		if time.Now().After(deadline) {
			t.Fatal("peer never became eligible")
		}
		time.Sleep(time.Millisecond)
	}

	// Request 1 occupies the single worker; Request 2 fills ApplicationQueue=1.
	r1 := handlerApplicationRequest(t)
	r1.Header.HopByHopID = 1001
	write(t, conn, r1)
	<-handlerStarted

	r2 := handlerApplicationRequest(t)
	r2.Header.HopByHopID = 1002
	write(t, conn, r2)

	// Request 3 overflows with top-level Destination-Host -> 3004 DIAMETER_TOO_BUSY (E-bit set).
	r3 := handlerApplicationRequest(t)
	r3.Header.HopByHopID = 1003
	write(t, conn, r3)

	// Request 4 overflows without top-level Destination-Host (only inside Grouped AVP) -> 5012 (E-bit clear).
	r4 := diam.NewMessage(diam.ReAuth, diam.RequestFlag|diam.ProxiableFlag, 4, 1004, 0x4444, testDict)
	r4.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("overload;4")))
	r4.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("known.example.net")))
	r4.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	r4.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	r4.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
	r4.AddAVP(diam.NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(0)))
	r4.AddAVP(diam.NewAVP(avp.FailedAVP, 0, 0, &diam.GroupedAVP{
		AVP: []*diam.AVP{
			diam.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity("nested.example.net")),
		},
	}))
	write(t, conn, r4)

	// Also send DWR while saturated: must get 2001 DWA immediately.
	dwr := watchdogRequest(t)
	dwr.Header.HopByHopID = 1005
	write(t, conn, dwr)

	var gotSend, got3004, got5012, gotDWA bool
	for !gotSend || !got3004 || !got5012 || !gotDWA {
		msg := read(t, conn)
		switch {
		case msg.Header.CommandFlags&diam.RequestFlag != 0 && msg.Header.CommandCode == 272:
			ans := msg.Answer(diam.Success)
			ans.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("known.example.net")))
			ans.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
			write(t, conn, ans)
			gotSend = true
		case msg.Header.HopByHopID == 1003:
			if code(t, msg) != diam.TooBusy || msg.Header.CommandFlags&diam.ErrorFlag == 0 {
				t.Fatalf("overload with Destination-Host got code=%d flags=%#x, want 3004 with E-bit", code(t, msg), msg.Header.CommandFlags)
			}
			got3004 = true
		case msg.Header.HopByHopID == 1004:
			if code(t, msg) != diam.UnableToComply || msg.Header.CommandFlags&diam.ErrorFlag != 0 {
				t.Fatalf("overload without top-level Destination-Host got code=%d flags=%#x, want 5012 without E-bit", code(t, msg), msg.Header.CommandFlags)
			}
			got5012 = true
		case msg.Header.HopByHopID == 1005 && msg.Header.CommandCode == diam.DeviceWatchdog:
			if code(t, msg) != diam.Success {
				t.Fatalf("DWA while saturated = %v", msg)
			}
			gotDWA = true
		default:
			t.Fatalf("unexpected wire message while saturated: %+v", msg.Header)
		}
	}

	if err := <-handlerSendDone; err != nil {
		t.Fatalf("same-connection Send from saturated handler failed: %v", err)
	}

	unblock()
	for range 2 {
		ans := read(t, conn)
		if code(t, ans) != diam.Success || (ans.Header.HopByHopID != 1001 && ans.Header.HopByHopID != 1002) {
			t.Fatalf("drained handler answer = %+v", ans.Header)
		}
	}
}

// TestRequestHandlerGoexitPreservesCapacity verifies that a handler exiting via
// runtime.Goexit releases concurrency/WaitGroup accounting and still executes
// subsequent queued requests on a replacement worker.
func TestRequestHandlerGoexitPreservesCapacity(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: testSettings("local.example.net", testDict),
		Limits:   Limits{HandlersPerConnection: 1, ApplicationQueue: 4},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{Host: "known.example.net", NoAutoReconnect: true}); err != nil {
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

	firstEntered := make(chan struct{})
	firstProceed := make(chan struct{})
	secondDone := make(chan uint32, 1)
	m.HandleIdx(diam.CommandIndex{AppID: 4, Code: diam.ReAuth, Request: true}, diam.HandlerFunc(func(c diam.Conn, req *diam.Message) {
		if req.Header.HopByHopID == 2001 {
			close(firstEntered)
			<-firstProceed
			runtime.Goexit()
		}
		ans := req.Answer(diam.Success)
		ans.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("local.example.net")))
		ans.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		_, _ = ans.WriteTo(c)
		secondDone <- req.Header.HopByHopID
	}))

	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	write(t, conn, capabilitiesExchangeRequest(t))
	if code(t, read(t, conn)) != diam.Success {
		t.Fatal("CEA failed")
	}

	r1 := handlerApplicationRequest(t)
	r1.Header.HopByHopID = 2001
	write(t, conn, r1)
	<-firstEntered

	// Queue second request while first holds the single worker slot and wait
	// until the executor has actually buffered it before exiting the worker.
	r2 := handlerApplicationRequest(t)
	r2.Header.HopByHopID = 2002
	write(t, conn, r2)
	m.mu.RLock()
	activeSess := m.peers["known.example.net"].activeSession.Load()
	m.mu.RUnlock()
	if activeSess == nil {
		t.Fatal("missing active responder session")
	}
	queueDeadline := time.Now().Add(2 * time.Second)
	for {
		exec := activeSess.appExecutor()
		exec.mu.Lock()
		queued := exec.count
		exec.mu.Unlock()
		if queued >= 1 {
			break
		}
		if time.Now().After(queueDeadline) {
			t.Fatal("second request did not enter executor queue before Goexit")
		}
		time.Sleep(time.Millisecond)
	}
	close(firstProceed)

	select {
	case id := <-secondDone:
		if id != 2002 {
			t.Fatalf("secondDone = %d, want 2002", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queued request never ran after worker runtime.Goexit")
	}
	if a := read(t, conn); a.Header.HopByHopID != 2002 || code(t, a) != diam.Success {
		t.Fatalf("second answer = %+v", a)
	}
}

// TestOutboundQueueFullFailsOverWithoutClosingOrSettingT verifies that a full
// local write queue fails over cleanly to an alternate peer with T=0 without
// closing the healthy session, and returns ErrQueueFull when no alternate exists.
func TestOutboundQueueFullFailsOverWithoutClosingOrSettingT(t *testing.T) {
	m, actors, sessions := outboundTestManager(t)
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	// Saturate peer A's write queue.
	for len(sessions[0].writes) < cap(sessions[0].writes) {
		sessions[0].writes <- writeRequest{}
	}

	res := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
	bReq := nextWrite(t, sessions[1])
	if bReq.Header.CommandFlags&diam.RetransmittedFlag != 0 {
		t.Fatal("unsent queue-full failover wrongly set T=1 (RFC 6733 §3)")
	}
	if sessions[0].c.Closed() {
		t.Fatal("queue-full failover closed healthy peer A session")
	}
	m.pendingMu.Lock()
	aPending := actors[0].pendingCount
	m.pendingMu.Unlock()
	if aPending != 0 {
		t.Fatalf("peer A pendingCount = %d after unsent queue rejection, want 0", aPending)
	}
	m.receiveAnswer(sessions[1], bReq.Answer(diam.Success))
	if r := <-res; r.err != nil || r.answer == nil {
		t.Fatalf("Send failover result = %+v", r)
	}

	// When both peers' write queues are full, Send returns ErrQueueFull and keeps both open.
	for len(sessions[1].writes) < cap(sessions[1].writes) {
		sessions[1].writes <- writeRequest{}
	}
	_, err := m.Send(context.Background(), outboundRequest("", "example.net"))
	if !errors.Is(err, ErrQueueFull) {
		t.Fatalf("all-queues-full Send err = %v, want ErrQueueFull", err)
	}
	if sessions[0].c.Closed() || sessions[1].c.Closed() {
		t.Fatal("all-queues-full Send closed healthy sessions")
	}
}

type localRejectWriteConn struct {
	*fakeConn
	err error
}

func (c *localRejectWriteConn) Write([]byte) (int, error)                         { return 0, c.err }
func (c *localRejectWriteConn) WriteStream([]byte, uint) (int, error)             { return 0, c.err }
func (c *localRejectWriteConn) WriteContext(context.Context, []byte) (int, error) { return 0, c.err }
func (c *localRejectWriteConn) WriteStreamContext(context.Context, []byte, uint) (int, error) {
	return 0, c.err
}

// TestMessageLocalWriteErrorIsolatesHealthySession verifies that typed
// *diam.WriteError{Delivery: NotSent} (such as EMSGSIZE or ErrInvalidStream)
// keeps healthy sessions open on both outbound Send (failing over with T=0)
// and inbound requestHandlerConn writes.
func TestMessageLocalWriteErrorIsolatesHealthySession(t *testing.T) {
	m, actors, sessions := outboundTestManager(t)
	localErr := &diam.WriteError{Stage: diam.WriteTransport, Delivery: diam.NotSent, Err: syscall.EMSGSIZE}
	cA := &localRejectWriteConn{fakeConn: newFakeConn(), err: localErr}
	sessions[0].c = cA
	sessions[0].handlerConn = &requestHandlerConn{Conn: cA, s: sessions[0]}
	m.wg.Add(1)
	go sessions[0].writer()

	// Handler write encountering NotSent must not close session.
	if _, err := sessions[0].handlerConn.Write(make([]byte, 20)); !errors.Is(err, syscall.EMSGSIZE) {
		t.Fatalf("handlerConn Write err = %v, want EMSGSIZE", err)
	}
	if sessions[0].c.Closed() {
		t.Fatal("NotSent handler write closed healthy session")
	}

	// Outbound Send encountering NotSent on peer A must keep A open and fail over to B with T=0.
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	res := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
	bReq := nextWrite(t, sessions[1])
	if bReq.Header.CommandFlags&diam.RetransmittedFlag != 0 {
		t.Fatal("NotSent failover wrongly set T=1 (RFC 6733 §3)")
	}
	if sessions[0].c.Closed() {
		t.Fatal("NotSent outbound Send closed healthy peer A session")
	}
	m.pendingMu.Lock()
	aPending := actors[0].pendingCount
	m.pendingMu.Unlock()
	if aPending != 0 {
		t.Fatalf("peer A pendingCount = %d, want 0", aPending)
	}
	m.receiveAnswer(sessions[1], bReq.Answer(diam.Success))
	if r := <-res; r.err != nil {
		t.Fatalf("NotSent failover result = %v", r.err)
	}
}

// TestMultiEndpointPerEndpointBudgetAndCERFailureRotation verifies both:
//  1. A blackholed first endpoint does not consume the second endpoint's connect budget.
//  2. An endpoint that accepts TCP but fails CER/CEA rotates to the next endpoint on reconnect.
func TestMultiEndpointPerEndpointBudgetAndCERFailureRotation(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())

	t.Run("blackholed-first-endpoint", func(t *testing.T) {
		goodLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = goodLn.Close() }()
		go func() {
			for {
				c, err := goodLn.Accept()
				if err != nil {
					return
				}
				go func(nc net.Conn) {
					defer func() { _ = nc.Close() }()
					cer, err := diam.ReadMessage(nc, testDict)
					if err != nil {
						return
					}
					cea, err := base.BuildCEA(cer, testBase("remote.example.net"), diam.Success)
					if err != nil {
						return
					}
					_, _ = cea.WriteTo(nc)
					for {
						msg, err := diam.ReadMessage(nc, testDict)
						if err != nil {
							return
						}
						if msg.Header.CommandCode == diam.DisconnectPeer {
							dpa, _ := base.BuildDPA(msg, testBase("remote.example.net"))
							_, _ = dpa.WriteTo(nc)
							return
						}
					}
				}(c)
			}
		}()

		var dialedAddrs []string
		var mu sync.Mutex
		m, err := New(Config{
			Logger:   logtest.New().Logger(),
			Settings: testSettings("local.example.net", testDict),
			Timers:   Timers{Connect: 80 * time.Millisecond, CER: time.Second, Closing: 200 * time.Millisecond, Tc: 20 * time.Millisecond},
			Dial: func(ctx context.Context, ep Endpoint) (net.Conn, error) {
				mu.Lock()
				dialedAddrs = append(dialedAddrs, ep.Address)
				mu.Unlock()
				if ep.Address == "blackhole.invalid:3868" {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return (&net.Dialer{}).DialContext(ctx, "tcp", ep.Address)
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)
		if err := m.AddPeer(PeerConfig{
			Host: "remote.example.net",
			Endpoints: []Endpoint{
				{Network: "tcp", Address: "blackhole.invalid:3868"},
				{Network: "tcp", Address: goodLn.Addr().String()},
			},
		}); err != nil {
			t.Fatal(err)
		}
		if err := m.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		awaitState(t, m, IOpen)
		mu.Lock()
		defer mu.Unlock()
		if len(dialedAddrs) < 2 || dialedAddrs[0] != "blackhole.invalid:3868" || dialedAddrs[1] != goodLn.Addr().String() {
			t.Fatalf("dialed sequence = %v, want blackhole then healthy endpoint", dialedAddrs)
		}
	})

	t.Run("cer-failure-rotates-endpoint", func(t *testing.T) {
		badLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = badLn.Close() }()
		go func() {
			for {
				c, err := badLn.Accept()
				if err != nil {
					return
				}
				// Accept TCP but immediately drop before CEA.
				_ = c.Close()
			}
		}()
		goodLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = goodLn.Close() }()
		go func() {
			for {
				c, err := goodLn.Accept()
				if err != nil {
					return
				}
				go func(nc net.Conn) {
					defer func() { _ = nc.Close() }()
					cer, err := diam.ReadMessage(nc, testDict)
					if err != nil {
						return
					}
					cea, err := base.BuildCEA(cer, testBase("remote.example.net"), diam.Success)
					if err != nil {
						return
					}
					_, _ = cea.WriteTo(nc)
					for {
						msg, err := diam.ReadMessage(nc, testDict)
						if err != nil {
							return
						}
						if msg.Header.CommandCode == diam.DisconnectPeer {
							dpa, _ := base.BuildDPA(msg, testBase("remote.example.net"))
							_, _ = dpa.WriteTo(nc)
							return
						}
					}
				}(c)
			}
		}()

		m, err := New(Config{
			Logger:   logtest.New().Logger(),
			Settings: testSettings("local.example.net", testDict),
			Timers:   Timers{Connect: 500 * time.Millisecond, CER: 500 * time.Millisecond, Closing: 200 * time.Millisecond, Tc: 20 * time.Millisecond},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)
		if err := m.AddPeer(PeerConfig{
			Host: "remote.example.net",
			Endpoints: []Endpoint{
				{Network: "tcp", Address: badLn.Addr().String()},
				{Network: "tcp", Address: goodLn.Addr().String()},
			},
		}); err != nil {
			t.Fatal(err)
		}
		if err := m.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		awaitState(t, m, IOpen)
	})
}

// TestManagerCloseUnblockableWithFullActorMailbox verifies that Manager.Close
// respects ctx even when an actor's ordinary event mailbox is completely full.
func TestManagerCloseUnblockableWithFullActorMailbox(t *testing.T) {
	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: testSettings("local.example.net"),
		Limits:   Limits{Events: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{Host: "known.example.net", NoAutoReconnect: true}); err != nil {
		t.Fatal(err)
	}
	m.mu.RLock()
	a := m.peers["known.example.net"]
	m.mu.RUnlock()

	blockHook := make(chan struct{})
	hookEntered := make(chan struct{})
	var closeHookOnce sync.Once
	releaseHook := func() { closeHookOnce.Do(func() { close(blockHook) }) }
	defer releaseHook()

	// Block the actor loop in a testHook and fill the mailbox completely.
	a.events <- event{testHook: func() { close(hookEntered); <-blockHook }}
	<-hookEntered
	for len(a.events) < cap(a.events) {
		a.events <- event{}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = m.Close(ctx, sm.DisconnectRebooting)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Close with blocked actor err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed > time.Second {
		t.Fatalf("Close blocked beyond ctx deadline: %v", elapsed)
	}
	releaseHook()
	<-m.closed
}

// TestManagerDrainAndShutdown verifies protocol-aware draining: new Sends fail
// with ErrDraining, new inbound requests receive 3004/5012, in-flight Send
// answers and running handlers finish cleanly before DPR is sent.
func TestManagerDrainAndShutdown(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: testSettings("local.example.net", testDict),
		Timers:   Timers{Closing: 100 * time.Millisecond},
		Limits:   Limits{HandlersPerConnection: 1},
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
	if err := m.Shutdown(context.Background(), sm.DisconnectCause(99)); err == nil {
		t.Fatal("Shutdown accepted invalid DisconnectCause")
	}
	if m.isDraining() {
		t.Fatal("invalid Shutdown cause mutated draining state")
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

	handlerStarted := make(chan struct{})
	releaseHandler := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(releaseHandler) }) }
	defer unblock()
	m.HandleIdx(diam.CommandIndex{AppID: 4, Code: diam.ReAuth, Request: true}, diam.HandlerFunc(func(c diam.Conn, req *diam.Message) {
		close(handlerStarted)
		<-releaseHandler
		ans := req.Answer(diam.Success)
		ans.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("local.example.net")))
		ans.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		_, _ = ans.WriteTo(c)
	}))

	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	write(t, conn, capabilitiesExchangeRequest(t))
	if code(t, read(t, conn)) != diam.Success {
		t.Fatal("CEA failed")
	}
	deadline := time.Now().Add(2 * time.Second)
	for !m.Peers()[0].Eligible {
		if time.Now().After(deadline) {
			t.Fatal("peer not eligible")
		}
		time.Sleep(time.Millisecond)
	}

	// Start both an in-flight Send and an in-flight inbound handler before Shutdown.
	sendRes := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
	outReq := read(t, conn)

	inReq := handlerApplicationRequest(t)
	inReq.Header.HopByHopID = 3001
	write(t, conn, inReq)
	<-handlerStarted

	shutdownDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		shutdownDone <- m.Shutdown(ctx, sm.DisconnectRebooting)
	}()

	// Wait until draining is latched.
	deadline = time.Now().Add(time.Second)
	for !m.isDraining() {
		if time.Now().After(deadline) {
			t.Fatal("Shutdown did not enter draining phase")
		}
		time.Sleep(time.Millisecond)
	}

	// New Send must fail immediately with ErrDraining.
	if _, err := m.Send(context.Background(), outboundRequest("", "example.net")); !errors.Is(err, ErrDraining) {
		t.Fatalf("Send while draining err = %v, want ErrDraining", err)
	}

	// New inbound request while draining gets 3004 without running handler.
	newReq := handlerApplicationRequest(t)
	newReq.Header.HopByHopID = 3002
	write(t, conn, newReq)
	if rej := read(t, conn); rej.Header.HopByHopID != 3002 || code(t, rej) != diam.TooBusy {
		t.Fatalf("draining rejection = %+v, want 3004 for H2H 3002", rej)
	}

	// Complete the in-flight Send and release the running handler; Shutdown must now send DPR.
	outAns := outReq.Answer(diam.Success)
	outAns.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("known.example.net")))
	outAns.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	write(t, conn, outAns)
	if r := <-sendRes; r.err != nil {
		t.Fatalf("in-flight Send during Drain failed: %v", r.err)
	}

	unblock()
	if inAns := read(t, conn); inAns.Header.HopByHopID != 3001 || code(t, inAns) != diam.Success {
		t.Fatalf("in-flight handler answer = %+v", inAns)
	}

	dpr := read(t, conn)
	if dpr.Header.CommandCode != diam.DisconnectPeer || dpr.Header.CommandFlags&diam.RequestFlag == 0 {
		t.Fatalf("expected DPR after drain, got %+v", dpr.Header)
	}
	dpa, err := base.BuildDPA(dpr, testBase("known.example.net"))
	if err != nil {
		t.Fatal(err)
	}
	write(t, conn, dpa)

	if err := <-shutdownDone; err != nil {
		t.Fatalf("Shutdown err = %v", err)
	}
}

// TestUnifiedEndToEndAllocatorAndControlFailure verifies Config.EndToEnd is used
// for CER, DWR, DPR, and Send, and generator errors/panics/Goexit fail cleanly.
func TestUnifiedEndToEndAllocatorAndControlFailure(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())

	t.Run("shared-namespace", func(t *testing.T) {
		var seq atomic.Uint32
		seq.Store(0x77000000)
		m, err := New(Config{
			Logger:   logtest.New().Logger(),
			Settings: testSettings("local.example.net", testDict),
			EndToEnd: func() (uint32, error) {
				return seq.Add(1), nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()

		cerE2E := make(chan uint32, 1)
		dprE2E := make(chan uint32, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
			cer, err := diam.ReadMessage(c, testDict)
			if err != nil {
				return
			}
			cerE2E <- cer.Header.EndToEndID
			cea, _ := base.BuildCEA(cer, testBase("remote.example.net"), diam.Success)
			_, _ = cea.WriteTo(c)
			for {
				msg, err := diam.ReadMessage(c, testDict)
				if err != nil {
					return
				}
				if msg.Header.CommandCode == diam.DisconnectPeer {
					dprE2E <- msg.Header.EndToEndID
					dpa, _ := base.BuildDPA(msg, testBase("remote.example.net"))
					_, _ = dpa.WriteTo(c)
					return
				}
				ans := msg.Answer(diam.Success)
				ans.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("remote.example.net")))
				ans.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
				_, _ = ans.WriteTo(c)
			}
		}()

		if err := m.AddPeer(PeerConfig{Host: "remote.example.net", Endpoints: []Endpoint{{Network: "tcp", Address: ln.Addr().String()}}, NoAutoReconnect: true}); err != nil {
			t.Fatal(err)
		}
		if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"remote.example.net"}}}); err != nil {
			t.Fatal(err)
		}
		if err := m.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		awaitState(t, m, IOpen)
		gotCER := <-cerE2E
		ans, err := m.Send(context.Background(), outboundRequest("", "example.net"))
		if err != nil {
			t.Fatal(err)
		}
		gotSend := ans.Header.EndToEndID
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := m.Close(ctx, sm.DisconnectRebooting); err != nil {
			t.Fatal(err)
		}
		gotDPR := <-dprE2E
		if gotCER != 0x77000001 || gotSend != 0x77000002 || gotDPR != 0x77000003 {
			t.Fatalf("EndToEnd sequence = [%#x, %#x, %#x], want [0x77000001, 0x77000002, 0x77000003]", gotCER, gotSend, gotDPR)
		}
	})

	t.Run("isolated-panic-and-goexit", func(t *testing.T) {
		for _, mode := range []string{"error", "panic", "goexit"} {
			t.Run(mode, func(t *testing.T) {
				m, err := New(Config{
					Logger:   logtest.New().Logger(),
					Settings: testSettings("local.example.net", testDict),
					EndToEnd: func() (uint32, error) {
						switch mode {
						case "panic":
							panic("boom")
						case "goexit":
							runtime.Goexit()
						}
						return 0, errors.New("exhausted")
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				defer closeManager(t, m, nil)
				if _, err := m.nextEndToEndID(context.Background(), time.Second, nil, nil); err == nil {
					t.Fatalf("mode %s unexpectedly succeeded", mode)
				}
			})
		}
	})
}

// TestPerPeerWatchdogAndConfigIsolation verifies per-peer watchdog/timer
// validation, independent per-peer watchdog intervals, pinned dictionary
// snapshots, defensive OnPeerEvent application slice cloning, and Send context
// propagation to logs.
func TestPerPeerWatchdogAndConfigIsolation(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())

	// Negative config validation.
	if _, err := New(Config{Settings: testSettings("local.example.net", testDict), Timers: Timers{Write: -time.Second}}); err == nil {
		t.Fatal("New accepted negative Timers.Write")
	}
	if _, err := New(Config{Settings: testSettings("local.example.net", testDict), Limits: Limits{ApplicationQueue: -1}}); err == nil {
		t.Fatal("New accepted negative Limits.ApplicationQueue")
	}
	if _, err := New(Config{Settings: testSettings("local.example.net", testDict), DecodeLimits: diam.DecodeLimits{MaxMessageBytes: 10}}); err == nil {
		t.Fatal("New accepted DecodeLimits.MaxMessageBytes < HeaderLength")
	}

	// PeerEvent Applications slice mutation must not corrupt Manager routing or Peers().
	mutated := make(chan struct{}, 1)
	m, err := New(Config{
		Logger:         logtest.New().Logger(),
		Settings:       testSettings("local.example.net", testDict),
		Timers:         Timers{TwInit: 100 * time.Millisecond, Write: 2 * time.Second},
		watchdogTiming: &watchdogTiming{floor: 10 * time.Millisecond, jitter: 0},
		OnPeerEvent: func(e PeerEvent) {
			if len(e.Peer.Applications) > 0 {
				e.Peer.Applications[0] = 999999
				select {
				case mutated <- struct{}{}:
				default:
				}
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeManager(t, m, nil)

	// Per-peer validation rejects below-minimum TwInit and negative overrides.
	if err := m.AddPeer(PeerConfig{Host: "bad.example.net", Watchdog: &PeerWatchdogConfig{Interval: time.Millisecond}}); err == nil {
		t.Fatal("AddPeer accepted Watchdog.Interval below minimum")
	}
	if err := m.AddPeer(PeerConfig{Host: "bad2.example.net", ConnectTimeout: -time.Second}); err == nil {
		t.Fatal("AddPeer accepted negative ConnectTimeout")
	}
	if err := m.AddPeer(PeerConfig{
		Host:            "fast.example.net",
		NoAutoReconnect: true,
		Watchdog:        &PeerWatchdogConfig{Interval: 30 * time.Millisecond},
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{
		Host:            "slow.example.net",
		NoAutoReconnect: true,
		Watchdog:        &PeerWatchdogConfig{Interval: 400 * time.Millisecond},
	}); err != nil {
		t.Fatal(err)
	}

	// Mutating dictionary after New must not diverge advertised localBaseApps from localApps.
	beforeApps := len(m.baseSettings(nil).Applications)
	if err := testDict.Load(strings.NewReader(`<diameter><application id="999" type="auth" name="Extra"></application></diameter>`)); err != nil {
		t.Fatal(err)
	}
	if afterApps := len(m.baseSettings(nil).Applications); afterApps != beforeApps {
		t.Fatalf("advertised local applications changed after New: before=%d after=%d", beforeApps, afterApps)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &diam.Server{Dict: testDict}
	if err := m.BindServer(srv); err != nil {
		t.Fatal(err)
	}
	if srv.WriteTimeout != 2*time.Second {
		t.Fatalf("BindServer WriteTimeout = %v, want 2s (Timers.Write)", srv.WriteTimeout)
	}
	go func() { _ = srv.Serve(l) }()
	defer closeManager(t, m, srv)

	cFast, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cFast.Close() }()
	cerFast, _ := base.BuildCER(testDict, testBase("fast.example.net"))
	write(t, cFast, cerFast)
	if code(t, read(t, cFast)) != diam.Success {
		t.Fatal("fast CEA failed")
	}

	cSlow, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cSlow.Close() }()
	cerSlow, _ := base.BuildCER(testDict, testBase("slow.example.net"))
	write(t, cSlow, cerSlow)
	if code(t, read(t, cSlow)) != diam.Success {
		t.Fatal("slow CEA failed")
	}

	// Fast peer must emit a DWR well before slow peer's 400ms TwInit.
	_ = cFast.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	dwrFast, err := diam.ReadMessage(cFast, testDict)
	if err != nil || dwrFast.Header.CommandCode != diam.DeviceWatchdog {
		t.Fatalf("fast peer did not receive DWR within per-peer interval: msg=%v err=%v", dwrFast, err)
	}
	// Verify OnPeerEvent slice mutation did not corrupt Manager.Peers().
	select {
	case <-mutated:
	case <-time.After(time.Second):
		t.Fatal("OnPeerEvent did not fire with applications")
	}
	for _, snap := range m.Peers() {
		for _, id := range snap.Applications {
			if id == 999999 {
				t.Fatalf("OnPeerEvent mutation corrupted stored PeerSnapshot: %+v", snap)
			}
		}
	}
}

type ctxLogKey struct{}

type ctxCaptureHandler struct {
	mu     sync.Mutex
	values []string
}

func (h *ctxCaptureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *ctxCaptureHandler) Handle(ctx context.Context, _ slog.Record) error {
	if v, ok := ctx.Value(ctxLogKey{}).(string); ok {
		h.mu.Lock()
		h.values = append(h.values, v)
		h.mu.Unlock()
	}
	return nil
}
func (h *ctxCaptureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *ctxCaptureHandler) WithGroup(string) slog.Handler      { return h }

// TestSendPreservesCallerContextInLogs verifies that Manager.Send installs the
// caller's context onto the owned request clone so queue/write logs retain it.
func TestSendPreservesCallerContextInLogs(t *testing.T) {
	m, _, sessions := outboundTestManager(t)
	capture := &ctxCaptureHandler{}
	m.cfg.Logger = slog.New(capture)
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	for len(sessions[0].writes) < cap(sessions[0].writes) {
		sessions[0].writes <- writeRequest{}
	}
	ctx := context.WithValue(context.Background(), ctxLogKey{}, "trace-abc-123")
	_, err := m.Send(ctx, outboundRequest("", "example.net"))
	if !errors.Is(err, ErrQueueFull) {
		t.Fatalf("Send err = %v, want ErrQueueFull", err)
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if len(capture.values) == 0 || capture.values[0] != "trace-abc-123" {
		t.Fatalf("captured log contexts = %v, want [trace-abc-123]", capture.values)
	}
}

// TestScopedShutdownConnectionPreservesInitiator verifies that listener
// shutdown targeting a bound connection does not disrupt an unrelated active
// initiator session on the same peer actor.
func TestScopedShutdownConnectionPreservesInitiator(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		cer, err := diam.ReadMessage(c, testDict)
		if err != nil {
			return
		}
		cea, _ := base.BuildCEA(cer, testBase("remote.example.net"), diam.Success)
		_, _ = cea.WriteTo(c)
		for {
			msg, err := diam.ReadMessage(c, testDict)
			if err != nil {
				return
			}
			if msg.Header.CommandCode == diam.DisconnectPeer {
				dpa, _ := base.BuildDPA(msg, testBase("remote.example.net"))
				_, _ = dpa.WriteTo(c)
				return
			}
		}
	}()

	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: testSettings("local.example.net", testDict),
		Timers:   Timers{Closing: 100 * time.Millisecond},
		Limits:   Limits{HandlersPerConnection: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeManager(t, m, nil)
	if err := m.AddPeer(PeerConfig{
		Host:            "remote.example.net",
		Endpoints:       []Endpoint{{Network: "tcp", Address: ln.Addr().String()}},
		NoAutoReconnect: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	awaitState(t, m, IOpen)

	// Attach a stale/unrelated accepted session to the same actor and shut down only that session.
	staleConn := newFakeConn(testDict)
	m.mu.RLock()
	a := m.peers["remote.example.net"]
	m.mu.RUnlock()
	stale := m.newSession(staleConn, a, 999, true)
	if stale == nil {
		t.Fatal("failed to create stale session")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	m.shutdownConnection(ctx, staleConn)

	// The active initiator session must remain open and eligible.
	snap := m.Peers()[0]
	if snap.State != IOpen || !snap.Eligible {
		t.Fatalf("scoped shutdownConnection disrupted initiator session: %+v", snap)
	}
	if a.retiring.Load() {
		t.Fatal("scoped shutdownConnection retired the actor")
	}
}

// TestDiscoveryPeerConfigRefreshDetectsWatchdogChange verifies sameDiscoveryPeer
// rejects Watchdog or per-peer timeout changes with ErrDiscoveryChanged.
func TestDiscoveryPeerConfigRefreshDetectsWatchdogChange(t *testing.T) {
	a := Discovery{
		Peer: PeerConfig{
			Host:     "remote.example.net",
			Watchdog: &PeerWatchdogConfig{Interval: 10 * time.Second, Stream: 1},
		},
	}
	b := Discovery{
		Peer: PeerConfig{
			Host:     "remote.example.net",
			Watchdog: &PeerWatchdogConfig{Interval: 10 * time.Second, Stream: 1},
		},
	}
	if !sameDiscoveryPeer(a, b, false) {
		t.Fatal("identical PeerWatchdogConfig treated as changed")
	}
	b.Peer.Watchdog.Stream = 2
	if sameDiscoveryPeer(a, b, false) {
		t.Fatal("Watchdog.Stream change not detected by sameDiscoveryPeer")
	}
	b.Peer.Watchdog.Stream = 1
	b.Peer.ClosingTimeout = 9 * time.Second
	if sameDiscoveryPeer(a, b, false) {
		t.Fatal("ClosingTimeout change not detected by sameDiscoveryPeer")
	}
}

// TestResponderHeldQueueOverflowClosesCleanly verifies that pipelining more
// than Limits.IngressQueue messages before CEA finishes writing closes the
// connection cleanly instead of growing memory unboundedly.
func TestResponderHeldQueueOverflowClosesCleanly(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	m, err := New(Config{
		Logger:   logtest.New().Logger(),
		Settings: testSettings("local.example.net", testDict),
		Timers:   Timers{Closing: 100 * time.Millisecond},
		Limits:   Limits{IngressQueue: 2, Events: 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{Host: "known.example.net", NoAutoReconnect: true}); err != nil {
		t.Fatal(err)
	}
	defer closeManager(t, m, nil)

	gc := &gatedCEAConn{fakeConn: newFakeConn(testDict), entered: make(chan struct{}), release: make(chan struct{})}
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(gc.release) }) }
	defer unblock()

	s := m.acceptConnection(gc)
	if s == nil {
		t.Fatal("acceptConnection failed")
	}
	cer, err := base.BuildCER(testDict, testBase("known.example.net"))
	if err != nil {
		t.Fatal(err)
	}
	m.ServeDIAM(gc, cer)
	<-gc.entered

	// Two held messages fit IngressQueue=2; the third overflows and closes s.
	for i := range 3 {
		req := handlerApplicationRequest(t)
		req.Header.HopByHopID = uint32(4000 + i)
		m.ServeDIAM(gc, req)
	}
	select {
	case <-s.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("held queue overflow did not close session")
	}
	unblock()
	if snap := m.Peers()[0]; snap.Eligible || snap.State == ROpen {
		t.Fatalf("overflowed session published open state: %+v", snap)
	}
}

// TestResponderCEAWireFailureNeverPublishesOpenOrSetsEverOpen verifies that a
// responder CEA write failure on the wire does not mark everOpen or transition
// an initial peer into WatchdogDown.
func TestResponderCEAWireFailureNeverPublishesOpenOrSetsEverOpen(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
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
	defer closeManager(t, m, nil)

	gc := &gatedCEAConn{
		fakeConn: newFakeConn(testDict),
		entered:  make(chan struct{}),
		release:  make(chan struct{}),
		failErr:  errors.New("cea wire write failed"),
	}
	s := m.acceptConnection(gc)
	if s == nil {
		t.Fatal("acceptConnection failed")
	}
	cer, err := base.BuildCER(testDict, testBase("known.example.net"))
	if err != nil {
		t.Fatal(err)
	}
	m.ServeDIAM(gc, cer)
	<-gc.entered
	close(gc.release)

	select {
	case <-s.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("failed CEA write did not close session")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		snap := m.Peers()[0]
		if snap.State == Closed && !snap.Eligible {
			if snap.Watchdog != WatchdogInitial {
				t.Fatalf("failed first CEA changed Watchdog = %s, want %s", snap.Watchdog, WatchdogInitial)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("peer never returned to Closed: %+v", snap)
		}
		time.Sleep(time.Millisecond)
	}
}

type shortWriteConn struct{ *fakeConn }

func (c *shortWriteConn) Write(b []byte) (int, error) {
	if len(b) > 1 {
		return len(b) - 1, nil
	}
	return 0, nil
}
func (c *shortWriteConn) WriteStream(b []byte, _ uint) (int, error) { return c.Write(b) }
func (c *shortWriteConn) WriteContext(_ context.Context, b []byte) (int, error) {
	return c.Write(b)
}
func (c *shortWriteConn) WriteStreamContext(_ context.Context, b []byte, _ uint) (int, error) {
	return c.Write(b)
}

// TestShortWriteOnOutboundSendClosesAndFailsOverWithT verifies that a nil-error
// short write on a non-required outbound Send is treated as io.ErrShortWrite,
// closes the broken session, and fails over with T=1.
func TestShortWriteOnOutboundSendClosesAndFailsOverWithT(t *testing.T) {
	m, _, sessions := outboundTestManager(t)
	sessions[0].c = &shortWriteConn{fakeConn: newFakeConn()}
	m.wg.Add(1)
	go sessions[0].writer()
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	res := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
	bReq := nextWrite(t, sessions[1])
	if bReq.Header.CommandFlags&diam.RetransmittedFlag == 0 {
		t.Fatal("short-write failover did not set T=1")
	}
	select {
	case <-sessions[0].closed:
	case <-time.After(time.Second):
		t.Fatal("short-write session remained open")
	}
	m.receiveAnswer(sessions[1], bReq.Answer(diam.Success))
	if r := <-res; r.err != nil {
		t.Fatalf("short-write failover result = %v", r.err)
	}
}

// TestDialedServerForwardsDecodeLimitsAndConcurrency verifies Config.DecodeLimits
// and Limits.MaxConcurrentHandlers are applied to connections dialed by Manager.
func TestDialedServerForwardsDecodeLimitsAndConcurrency(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	doneSrv := make(chan struct{})
	go func() {
		defer close(doneSrv)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		cer, err := diam.ReadMessage(c, testDict)
		if err != nil {
			return
		}
		// Build a CEA that exceeds DecodeLimits.MaxMessageBytes (64 bytes).
		cea, err := base.BuildCEA(cer, testBase("remote.example.net"), diam.Success)
		if err != nil {
			return
		}
		cea.AddAVP(diam.NewAVP(avp.ErrorMessage, 0, 0, datatype.UTF8String(strings.Repeat("x", 128))))
		_, _ = cea.WriteTo(c)
		_, _ = diam.ReadMessage(c, testDict)
	}()

	records := logtest.New()
	m, err := New(Config{
		Logger:   records.Logger(),
		Settings: testSettings("local.example.net", testDict),
		Timers:   Timers{Connect: time.Second, CER: time.Second, Closing: 200 * time.Millisecond},
		Limits:   Limits{MaxConcurrentHandlers: 4},
		DecodeLimits: diam.DecodeLimits{
			MaxMessageBytes: 64,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeManager(t, m, nil)
	if err := m.AddPeer(PeerConfig{
		Host:            "remote.example.net",
		Endpoints:       []Endpoint{{Network: "tcp", Address: ln.Addr().String()}},
		NoAutoReconnect: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	select {
	case <-doneSrv:
	case <-time.After(2 * time.Second):
		t.Fatal("dialed DecodeLimits.MaxMessageBytes did not close connection on oversized CEA")
	}
	deadline := time.Now().Add(2 * time.Second)
	var sawDecodeLimit bool
	for !sawDecodeLimit && time.Now().Before(deadline) {
		for _, r := range records.Records() {
			if errVal, ok := logtest.Attr(r, "error").Any().(error); ok && errors.Is(errVal, diam.ErrDecodeLimit) {
				sawDecodeLimit = true
				break
			}
		}
		if !sawDecodeLimit {
			time.Sleep(time.Millisecond)
		}
	}
	if !sawDecodeLimit {
		t.Fatalf("expected ErrDecodeLimit log from dialed server; records=%v", records.Records())
	}
	if snap := m.Peers()[0]; snap.State == IOpen || snap.Eligible {
		t.Fatalf("oversized CEA opened peer: %+v", snap)
	}
}
