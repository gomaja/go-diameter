package sm

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/diamtest"
	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
	"github.com/gomaja/go-diameter/diam/sm/smparser"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

// TestSaturatedLimitPlusOneAnswerDWRAndOverload verifies that with
// MaxConcurrentHandlers = 1, sending limit+1 application requests while the
// sole request worker awaits its own answer does not stall DWR/DWA or answer
// delivery, and that excess requests beyond MaxQueuedHandlers receive RFC 6733
// §7.1.3/§7.1.5 overload answers (3004 with Destination-Host, 5012 without).
func TestSaturatedLimitPlusOneAnswerDWRAndOverload(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	cfg := &Settings{
		OriginHost:      "srv.example.net",
		OriginRealm:     "example.net",
		VendorID:        13,
		ProductName:     "overload-srv",
		HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:            d,
		AuthApplicationID: []*diam.AVP{
			diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)),
		},
	}
	machine := mustNewStateMachine(t, cfg, d)
	const reqCode = uint32(0xee41)
	const subReqCode = uint32(0xee42)

	reqAEntered := make(chan struct{})
	ansAReceived := make(chan struct{}, 1)
	reqBEntered := make(chan struct{}, 1)
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32

	machine.HandleIdx(diam.CommandIndex{AppID: 4, Code: reqCode, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)
		if m.Header.HopByHopID == 1001 {
			// Originate a nested request on the same connection and wait for its answer.
			sub := diam.NewMessage(subReqCode, diam.RequestFlag, 4, 2001, 2002, d)
			if _, err := sub.WriteTo(c); err != nil {
				t.Errorf("sub-request write failed: %v", err)
				return
			}
			close(reqAEntered)
			<-ansAReceived
			return
		}
		reqBEntered <- struct{}{}
	}))
	machine.HandleIdx(diam.CommandIndex{AppID: 4, Code: subReqCode, Request: false}, diam.HandlerFunc(func(diam.Conn, *diam.Message) {
		ansAReceived <- struct{}{}
	}))

	srv := diamtest.NewUnstartedServer(machine, d)
	srv.Config.MaxConcurrentHandlers = 1
	srv.Config.MaxQueuedHandlers = 1
	srv.Start()
	defer srv.Close()

	peer, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	_ = peer.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := selectorCER(t, d, "peer.example.net", 1).WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	if cea, err := diam.ReadMessage(peer, d); err != nil || !testResultCode(cea, diam.Success) {
		t.Fatalf("CEA = %v, err = %v", cea, err)
	}

	// 1. Send Request A (occupies the sole request worker).
	if _, err := diam.NewMessage(reqCode, diam.RequestFlag, 4, 1001, 1001, d).WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	<-reqAEntered
	subReq, err := diam.ReadMessage(peer, d)
	if err != nil || subReq.Header.CommandCode != subReqCode {
		t.Fatalf("sub-request = %v, err = %v", subReq, err)
	}

	// 2. Send Request B (limit+1, fills MaxQueuedHandlers=1).
	if _, err := diam.NewMessage(reqCode, diam.RequestFlag, 4, 1002, 1002, d).WriteTo(peer); err != nil {
		t.Fatal(err)
	}

	// 3. Send Request C WITH Destination-Host (overflow -> 3004 DIAMETER_TOO_BUSY with E-bit).
	reqC := diam.NewMessage(reqCode, diam.RequestFlag, 4, 1003, 1003, d)
	reqC.AddAVP(diam.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity("srv.example.net")))
	if _, err := reqC.WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	ansC, err := diam.ReadMessage(peer, d)
	if err != nil || ansC.Header.HopByHopID != 1003 || !testResultCode(ansC, diam.TooBusy) || ansC.Header.CommandFlags&diam.ErrorFlag == 0 {
		t.Fatalf("overload with Destination-Host = %v, err = %v, want 3004 with E-bit", ansC, err)
	}

	// 4. Send Request D WITHOUT Destination-Host (overflow -> 5012 DIAMETER_UNABLE_TO_COMPLY without E-bit).
	reqD := diam.NewMessage(reqCode, diam.RequestFlag, 4, 1004, 1004, d)
	if _, err := reqD.WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	ansD, err := diam.ReadMessage(peer, d)
	if err != nil || ansD.Header.HopByHopID != 1004 || !testResultCode(ansD, diam.UnableToComply) || ansD.Header.CommandFlags&diam.ErrorFlag != 0 {
		t.Fatalf("overload without Destination-Host = %v, err = %v, want 5012 without E-bit", ansD, err)
	}

	// 5. Send DWR while Request A is still blocked and Request B is queued -> must answer immediately!
	dwr := diam.NewRequest(diam.DeviceWatchdog, 0, d)
	dwr.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example.net")))
	dwr.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	if _, err := dwr.WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	dwa, err := diam.ReadMessage(peer, d)
	if err != nil || dwa.Header.CommandCode != diam.DeviceWatchdog || !testResultCode(dwa, diam.Success) {
		t.Fatalf("DWA while saturated = %v, err = %v", dwa, err)
	}

	// 6. Send answer to subReq -> unblocks A -> Request B now executes!
	if _, err := subReq.Answer(diam.Success).WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reqBEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("queued Request B did not run after Request A completed")
	}
	if got := maxInFlight.Load(); got != 1 {
		t.Fatalf("max concurrent request handlers = %d, want 1", got)
	}
}

// TestAnswerConcurrencyBoundAndControlIsolation verifies that with
// MaxConcurrentHandlers = 1, matched application answers are strictly bounded
// to 1 concurrent callback and cannot starve base protocol controls (DWR/DPR).
func TestAnswerConcurrencyBoundAndControlIsolation(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	cfg := &Settings{
		OriginHost:      "srv.example.net",
		OriginRealm:     "example.net",
		VendorID:        13,
		ProductName:     "ans-bound-srv",
		HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:            d,
		AuthApplicationID: []*diam.AVP{
			diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)),
		},
	}
	machine := mustNewStateMachine(t, cfg, d)
	const code = uint32(0xee45)
	firstEntered := make(chan struct{})
	signalFirst := sync.OnceFunc(func() { close(firstEntered) })
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()

	var running atomic.Int32
	var maxRunning atomic.Int32
	doneCount := make(chan struct{}, 4)
	machine.HandleIdx(diam.CommandIndex{AppID: 4, Code: code, Request: false}, diam.HandlerFunc(func(diam.Conn, *diam.Message) {
		cur := running.Add(1)
		for {
			prev := maxRunning.Load()
			if cur <= prev || maxRunning.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer func() {
			running.Add(-1)
			doneCount <- struct{}{}
		}()
		signalFirst()
		<-release
	}))

	accepted := make(chan diam.Conn, 1)
	cfg.OnHandshake = func(c diam.Conn, _ *smpeer.Metadata) { accepted <- c }
	srv := diamtest.NewUnstartedServer(machine, d)
	srv.Config.MaxConcurrentHandlers = 1
	srv.Start()
	defer srv.Close()

	peer, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	_ = peer.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := selectorCER(t, d, "peer.example.net", 1).WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	if cea, err := diam.ReadMessage(peer, d); err != nil || !testResultCode(cea, diam.Success) {
		t.Fatalf("CEA = %v, err = %v", cea, err)
	}
	srvConn := <-accepted

	// Originate 4 tracked requests and return all 4 answers back-to-back.
	var wireReqs []*diam.Message
	for i := range 4 {
		req := diam.NewMessage(code, diam.RequestFlag, 4, uint32(3000+i), uint32(4000+i), d)
		if _, err := req.WriteTo(srvConn); err != nil {
			t.Fatal(err)
		}
		w, err := diam.ReadMessage(peer, d)
		if err != nil {
			t.Fatal(err)
		}
		wireReqs = append(wireReqs, w)
	}
	for _, w := range wireReqs {
		if _, err := w.Answer(diam.Success).WriteTo(peer); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-firstEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for first answer callback to start")
	}

	// While answer handler #1 is blocked and #2..#4 are queued, DWR must still succeed immediately!
	dwr := diam.NewRequest(diam.DeviceWatchdog, 0, d)
	dwr.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example.net")))
	dwr.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	if _, err := dwr.WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	dwa, err := diam.ReadMessage(peer, d)
	if err != nil || dwa.Header.CommandCode != diam.DeviceWatchdog || !testResultCode(dwa, diam.Success) {
		t.Fatalf("DWA while answer callbacks blocked = %v, err = %v", dwa, err)
	}

	unblock()
	for range 4 {
		select {
		case <-doneCount:
		case <-time.After(5 * time.Second):
			t.Fatal("queued answer callbacks did not drain")
		}
	}
	if got := maxRunning.Load(); got != 1 {
		t.Fatalf("max concurrent answer callbacks = %d, want 1", got)
	}
}

// TestEarlyCEADelayedCERWriteKeepsOnHandshakeOnReceiveAndSequential verifies
// that when a peer returns CEA before the initial CER Write() call returns:
//   - OnHandshake runs on the receive goroutine (not the dialing goroutine)
//   - Blocking OnHandshake does not prevent DialContext cancellation
//   - Panicking or Goexit-ing OnHandshake fails DialContext cleanly without
//     crashing or killing the dialing goroutine
//   - Subsequent messages preserve sequential dispatch order
func TestEarlyCEADelayedCERWriteKeepsOnHandshakeOnReceiveAndSequential(t *testing.T) {
	for _, mode := range []string{"sequential", "cancel-blocked-handshake", "panic-handshake", "goexit-handshake"} {
		t.Run(mode, func(t *testing.T) {
			releaseCER := make(chan struct{})
			unblockCER := sync.OnceFunc(func() { close(releaseCER) })
			defer unblockCER()

			hsEntered := make(chan struct{})
			hsRelease := make(chan struct{})
			unblockHS := sync.OnceFunc(func() { close(hsRelease) })
			defer unblockHS()

			var seqRunning atomic.Int32
			var seqMax atomic.Int32
			var seqCount atomic.Int32
			seqDone := make(chan struct{})

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			p := newClientCoreTCPDial(t, func(c *Client) {
				c.MaxConcurrentHandlers = 0 // sequential
				c.Handler.cfg.OnHandshake = func(diam.Conn, *smpeer.Metadata) {
					close(hsEntered)
					switch mode {
					case "cancel-blocked-handshake":
						<-hsRelease
					case "panic-handshake":
						panic("synthetic OnHandshake panic")
					case "goexit-handshake":
						runtime.Goexit()
					}
				}
				c.Handler.HandleFunc("ALL", func(diam.Conn, *diam.Message) {
					cur := seqRunning.Add(1)
					for {
						prev := seqMax.Load()
						if cur <= prev || seqMax.CompareAndSwap(prev, cur) {
							break
						}
					}
					runtime.Gosched()
					seqRunning.Add(-1)
					if seqCount.Add(1) == 2 {
						close(seqDone)
					}
				})
			}, func(c *Client, addr string) (diam.Conn, error) {
				rw, err := net.Dial("tcp", addr)
				if err != nil {
					return nil, err
				}
				wrapped := &clientPublishedCERFailureConn{Conn: rw, release: releaseCER, failure: nil}
				return c.dialContext(ctx, func(activity *watchdogActivity) (diam.Conn, error) {
					return c.server("", addr, nil, activity).NewConn(wrapped)
				})
			})

			p.send(t, protocolClientCEA(p.cer, diam.Success))
			if mode == "sequential" {
				// Send two application requests immediately after CEA while CER Write is still held.
				p.send(t, diam.NewRequest(999, 4, p.client.Dict))
				p.send(t, diam.NewRequest(999, 4, p.client.Dict))
			}

			// Release the delayed successful CER write.
			unblockCER()

			select {
			case <-hsEntered:
			case <-time.After(5 * time.Second):
				t.Fatal("OnHandshake did not run after delayed CER write completed")
			}

			if mode == "cancel-blocked-handshake" {
				cancel()
				result := p.dialResult(t)
				if !errors.Is(result.err, context.Canceled) {
					t.Fatalf("DialContext after cancel during blocked OnHandshake = %v, want context.Canceled", result.err)
				}
				unblockHS()
				return
			}

			result := p.dialResult(t)
			if result.conn != nil {
				defer result.conn.Close()
			}
			switch mode {
			case "sequential":
				if result.err != nil {
					t.Fatalf("sequential early CEA dial failed: %v", result.err)
				}
				select {
				case <-seqDone:
				case <-time.After(5 * time.Second):
					t.Fatal("both post-CEA requests did not run")
				}
				if got := seqMax.Load(); got != 1 {
					t.Fatalf("max concurrent sequential handlers after early CEA = %d, want 1", got)
				}
			case "panic-handshake", "goexit-handshake":
				if result.err == nil {
					t.Fatalf("%s: Dial unexpectedly succeeded", mode)
				}
			}
		})
	}
}

// TestOnCEAZeroOrMissingResultCodeDoesNotOpen verifies RFC 6733 §5.3.2: a CEA
// whose Result-Code is rewritten to 0, removed, or duplicated in OnCEA closes
// the connection without publishing peer metadata or invoking OnHandshake.
func TestOnCEAZeroOrMissingResultCodeDoesNotOpen(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	for _, mutation := range []string{"zero", "missing", "duplicate"} {
		t.Run(mutation, func(t *testing.T) {
			var handshakes atomic.Int32
			cfg := &Settings{
				OriginHost:      "server.example.net",
				OriginRealm:     "example.net",
				VendorID:        13,
				ProductName:     "oncea-bad-rc",
				HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
				Dict:            d,
				OnCEA: func(_ diam.Conn, m *diam.Message) {
					switch mutation {
					case "zero":
						if rc, err := m.FindAVP(avp.ResultCode, 0); err == nil {
							rc.Data = datatype.Unsigned32(0)
						}
					case "missing":
						filtered := m.AVP[:0]
						for _, a := range m.AVP {
							if a.Code != avp.ResultCode || a.VendorID != 0 {
								filtered = append(filtered, a)
							}
						}
						m.AVP = filtered
					case "duplicate":
						m.AddAVP(diam.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(diam.Success)))
					}
				},
				OnHandshake: func(diam.Conn, *smpeer.Metadata) { handshakes.Add(1) },
			}
			machine := mustNewStateMachine(t, cfg, d)
			accepted := make(chan diam.Conn, 1)
			srv := diamtest.NewUnstartedServer(machine, d)
			srv.Config.OnNewConnection = func(c diam.Conn) { accepted <- c }
			srv.Start()
			defer srv.Close()

			peer, err := net.Dial("tcp", srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = peer.Close() }()
			_ = peer.SetDeadline(time.Now().Add(5 * time.Second))
			srvConn := <-accepted

			if _, err := selectorCER(t, d, "peer.example.net", 1).WriteTo(peer); err != nil {
				t.Fatal(err)
			}
			if _, err := diam.ReadMessage(peer, d); err != nil {
				t.Fatalf("failed reading mutated CEA: %v", err)
			}
			if _, err := diam.ReadMessage(peer, d); err == nil {
				t.Fatalf("%s: connection remained open", mutation)
			} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatalf("%s: timed out instead of closing: %v", mutation, err)
			}
			if handshakes.Load() != 0 {
				t.Fatalf("%s: OnHandshake ran %d times", mutation, handshakes.Load())
			}
			if _, ok := smpeer.FromContext(srvConn.Context()); ok {
				t.Fatalf("%s: peer metadata published despite invalid CEA Result-Code", mutation)
			}
		})
	}
}

// TestBeginDisconnectOnTerminalCoreAndWatchdogGoexit verifies that:
//   - BeginDisconnect returns ErrDisconnectClosed immediately if the core has
//     already committed Closed while a WatchdogTimedOut observer is blocked.
//   - Calling runtime.Goexit inside OnWatchdogConnEvent(WatchdogTimedOut)
//     still closes the connection transport cleanly.
func TestBeginDisconnectOnTerminalCoreAndWatchdogGoexit(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	for _, goexit := range []bool{false, true} {
		name := "blocked-observer"
		if goexit {
			name = "goexit-observer"
		}
		t.Run(name, func(t *testing.T) {
			entered := make(chan struct{})
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			accepted := make(chan diam.Conn, 1)

			cfg := &Settings{
				OriginHost:       "server.example.net",
				OriginRealm:      "example.net",
				VendorID:         13,
				ProductName:      "wd-terminal",
				HostIPAddresses:  []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
				Dict:             d,
				EnableWatchdog:   true,
				WatchdogInterval: 15 * time.Millisecond,
				watchdogTiming:   &watchdogTiming{floor: 10 * time.Millisecond},
				OnHandshake:      func(c diam.Conn, _ *smpeer.Metadata) { accepted <- c },
				OnWatchdogConnEvent: func(_ diam.Conn, ev WatchdogEvent) {
					if ev == WatchdogTimedOut {
						close(entered)
						if goexit {
							runtime.Goexit()
						}
						<-release
					}
				},
			}
			machine := mustNewStateMachine(t, cfg, d)
			srv := diamtest.NewServer(machine, d)
			defer srv.Close()

			peer, err := net.Dial("tcp", srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = peer.Close() }()
			_ = peer.SetDeadline(time.Now().Add(5 * time.Second))

			if _, err := selectorCER(t, d, "peer.example.net", 1).WriteTo(peer); err != nil {
				t.Fatal(err)
			}
			if cea, err := diam.ReadMessage(peer, d); err != nil || !testResultCode(cea, diam.Success) {
				t.Fatalf("CEA = %v, err = %v", cea, err)
			}
			srvConn := <-accepted

			// Let watchdog expire through SUSPECT -> DOWN without answering DWR.
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("WatchdogTimedOut did not fire")
			}

			if !goexit {
				// Core is already Closed even though transport Close hasn't run yet.
				doneCh, err := machine.BeginDisconnect(srvConn, DisconnectBusy, time.Hour)
				if !errors.Is(err, ErrDisconnectClosed) {
					t.Fatalf("BeginDisconnect on terminal core = (%v, %v), want ErrDisconnectClosed", doneCh, err)
				}
				unblock()
			}
			// Verify transport still closes even when WatchdogTimedOut called runtime.Goexit.
			awaitReadCondition(t, func() bool { return srvConn.Closed() }, "connection did not close after WatchdogTimedOut")
		})
	}
}

type gatedDPAWriteConn struct {
	net.Conn
	entered chan struct{}
	release <-chan struct{}
	once    sync.Once
}

func (c *gatedDPAWriteConn) Write(b []byte) (int, error) {
	if len(b) >= diam.HeaderLength {
		code := uint32(b[5])<<16 | uint32(b[6])<<8 | uint32(b[7])
		flags := b[4]
		if code == diam.DisconnectPeer && flags&diam.RequestFlag == 0 {
			c.once.Do(func() { close(c.entered) })
			<-c.release
		}
	}
	return c.Conn.Write(b)
}

// TestCrossedDPRPeerCloseWritePreservesMatchedDPA verifies that during a
// crossed DPR/DPA exchange, a peer half-close (TCP CloseWrite) right after
// sending its DPA for our DPR does not abort our in-flight DPA reply or fail
// Disconnect with ErrDisconnectClosed.
func TestCrossedDPRPeerCloseWritePreservesMatchedDPA(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	dpaWriteEntered := make(chan struct{})
	dpaWriteRelease := make(chan struct{})
	unblockDPA := sync.OnceFunc(func() { close(dpaWriteRelease) })
	defer unblockDPA()

	cfg := &Settings{
		OriginHost:      "cli.example.net",
		OriginRealm:     "example.net",
		VendorID:        13,
		ProductName:     "crossed-closewrite",
		HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:            d,
	}
	cliSM := mustNewStateMachine(t, cfg, d)
	cli := &Client{
		Dict:                  d,
		Handler:               cliSM,
		MaxConcurrentHandlers: 4,
		RetransmitInterval:    time.Second,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	dialDone := make(chan struct {
		c   diam.Conn
		err error
	}, 1)
	go func() {
		raw, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			dialDone <- struct {
				c   diam.Conn
				err error
			}{nil, err}
			return
		}
		gated := &gatedDPAWriteConn{Conn: raw, entered: dpaWriteEntered, release: dpaWriteRelease}
		c, err := cli.NewConn(gated, ln.Addr().String())
		dialDone <- struct {
			c   diam.Conn
			err error
		}{c, err}
	}()

	peerRaw, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peerRaw.Close() }()
	peerTCP := peerRaw.(*net.TCPConn)
	_ = peerTCP.SetDeadline(time.Now().Add(5 * time.Second))

	cer, err := diam.ReadMessage(peerTCP, d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := protocolClientCEA(cer, diam.Success).WriteTo(peerTCP); err != nil {
		t.Fatal(err)
	}
	res := <-dialDone
	if res.err != nil {
		t.Fatal(res.err)
	}
	defer res.c.Close()

	// 1. Initiate local Disconnect (sends our DPR).
	discDone := make(chan error, 1)
	go func() { discDone <- cliSM.Disconnect(res.c, DisconnectBusy, 5*time.Second) }()

	localDPR, err := diam.ReadMessage(peerTCP, d)
	if err != nil || localDPR.Header.CommandCode != diam.DisconnectPeer {
		t.Fatalf("local DPR = %v, err = %v", localDPR, err)
	}

	// 2. Peer sends its crossed DPR -> triggers our gated peer-DPA write.
	peerDPR := diam.NewRequest(diam.DisconnectPeer, 0, d)
	peerDPR.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example")))
	peerDPR.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	peerDPR.AddAVP(diam.NewAVP(avp.DisconnectCause, avp.Mbit, 0, datatype.Enumerated(0)))
	if _, err := peerDPR.WriteTo(peerTCP); err != nil {
		t.Fatal(err)
	}
	select {
	case <-dpaWriteEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("crossed peer DPA writer did not enter")
	}

	// 3. Peer sends valid DPA for our local DPR AND half-closes its write side!
	localDPA := finalDPAnswer(localDPR)
	if _, err := localDPA.WriteTo(peerTCP); err != nil {
		t.Fatal(err)
	}
	if err := peerTCP.CloseWrite(); err != nil {
		t.Fatal(err)
	}

	// Verify Disconnect stays alive while our peer-DPA write is still gated.
	select {
	case err := <-discDone:
		t.Fatalf("Disconnect prematurely aborted on peer CloseWrite before our DPA finished: %v", err)
	case <-time.After(40 * time.Millisecond):
	}

	// 4. Release our gated peer-DPA write -> peer receives DPA, Disconnect returns nil!
	unblockDPA()
	peerDPA, err := diam.ReadMessage(peerTCP, d)
	if err != nil || peerDPA.Header.CommandCode != diam.DisconnectPeer || !testResultCode(peerDPA, diam.Success) {
		t.Fatalf("peer did not receive our crossed DPA = %v, err = %v", peerDPA, err)
	}
	select {
	case err := <-discDone:
		if err != nil {
			t.Fatalf("Disconnect after crossed CloseWrite = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Disconnect did not complete after crossed peer DPA finished")
	}
}

// TestExplicitLocalCloseWakesDisconnectDuringSequentialHandler verifies that
// calling Conn.Close() explicitly terminates an active Disconnect immediately
// even while a sequential handler holds the reader loop without CloseNotify.
func TestExplicitLocalCloseWakesDisconnectDuringSequentialHandler(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()

	p := newClientReadPair(t, "tcp", true, 0, func(c *Client) {
		c.Handler.Handle("ALL", diam.HandlerFunc(func(diam.Conn, *diam.Message) {
			close(entered)
			<-release
		}))
	})
	p.admit(t)

	if _, err := diam.NewMessage(999, diam.RequestFlag, 4, 123, 456, p.client.Dict).WriteTo(p.peer); err != nil {
		t.Fatal(err)
	}
	protocolGenerationAwait(t, entered)

	discDone := make(chan error, 1)
	go func() { discDone <- p.client.Handler.Disconnect(p.conn, DisconnectBusy, time.Hour) }()

	select {
	case req := <-p.requests:
		if req.Header.CommandCode != diam.DisconnectPeer {
			t.Fatalf("expected DPR, got %+v", req.Header)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Disconnect did not write DPR")
	}

	// Explicit local Close() must wake Disconnect immediately (not wait for 1h timeout).
	p.conn.Close()
	select {
	case err := <-discDone:
		if !errors.Is(err, ErrDisconnectClosed) {
			t.Fatalf("Disconnect after explicit Close = %v, want ErrDisconnectClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("explicit local Close() did not wake Disconnect while sequential handler held reader")
	}
}

// TestEndToEndCallbackPanicAndGoexitContainment verifies that a panicking or
// Goexit-ing Settings.EndToEnd callback during watchdog probe reservation does
// not crash the process, releases the Hop-by-Hop reservation, and settles cleanly.
func TestEndToEndCallbackPanicAndGoexitContainment(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	for _, mode := range []string{"panic", "goexit"} {
		t.Run(mode, func(t *testing.T) {
			called := make(chan struct{}, 1)
			cfg := &Settings{
				OriginHost:       "server.example.net",
				OriginRealm:      "example.net",
				VendorID:         13,
				ProductName:      "e2e-contain",
				HostIPAddresses:  []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
				Dict:             d,
				EnableWatchdog:   true,
				WatchdogInterval: 15 * time.Millisecond,
				watchdogTiming:   &watchdogTiming{floor: 10 * time.Millisecond},
				EndToEnd: func() (uint32, error) {
					select {
					case called <- struct{}{}:
					default:
					}
					if mode == "goexit" {
						runtime.Goexit()
					}
					panic("synthetic EndToEnd panic")
				},
			}
			machine := mustNewStateMachine(t, cfg, d)
			accepted := make(chan diam.Conn, 1)
			cfg.OnHandshake = func(c diam.Conn, _ *smpeer.Metadata) { accepted <- c }
			srv := diamtest.NewServer(machine, d)
			defer srv.Close()

			peer, err := net.Dial("tcp", srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = peer.Close() }()
			_ = peer.SetDeadline(time.Now().Add(5 * time.Second))

			if _, err := selectorCER(t, d, "peer.example.net", 1).WriteTo(peer); err != nil {
				t.Fatal(err)
			}
			if cea, err := diam.ReadMessage(peer, d); err != nil || !testResultCode(cea, diam.Success) {
				t.Fatalf("CEA = %v, err = %v", cea, err)
			}
			srvConn := <-accepted

			select {
			case <-called:
			case <-time.After(5 * time.Second):
				t.Fatal("Settings.EndToEnd was not called for DWR")
			}
			// ReserveResult error terminates the watchdog connection cleanly without crashing.
			awaitReadCondition(t, func() bool { return srvConn.Closed() }, "connection did not close after failing EndToEnd callback")
		})
	}
}

// TestDefaultAcceptedWatchdogRejectsOutOfRangeSCTPStream verifies that even
// without Settings.SelectWatchdog, an accepted connection rejects a CER with
// 5012 when Settings.WatchdogStream >= OutboundStreams().
func TestDefaultAcceptedWatchdogRejectsOutOfRangeSCTPStream(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	cfg := &Settings{
		OriginHost:       "server.example.net",
		OriginRealm:      "example.net",
		VendorID:         13,
		ProductName:      "default-stream-check",
		HostIPAddresses:  []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:             d,
		EnableWatchdog:   true,
		WatchdogInterval: 20 * time.Millisecond,
		WatchdogStream:   4, // out of range for 4 negotiated streams (0..3)
		watchdogTiming:   &watchdogTiming{floor: 10 * time.Millisecond},
	}
	machine := mustNewStateMachine(t, cfg, d)
	c := &boundedStreamHandshakeConn{handshakeConn: newHandshakeConn(), outStreams: 4}
	cleanup := machine.HandleAccept(c)
	defer cleanup()

	machine.ServeDIAM(c, selectorCER(t, d, "peer.example.net", 1))
	select {
	case raw := <-c.writes:
		m, err := diam.ReadMessage(bytes.NewReader(raw), d)
		if err != nil || !testResultCode(m, diam.UnableToComply) {
			t.Fatalf("CEA = %v, err = %v, want 5012", m, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("default WatchdogStream rejection did not write 5012 CEA")
	}
	if !c.Closed() {
		t.Fatal("connection stayed open after default WatchdogStream rejection")
	}
}

// TestSettingsValidateRejectsTypedNilAndCyclicAVPWithoutPanic verifies that
// Settings.Validate and sm.New return errors instead of panicking on typed-nil
// datatype pointers or cyclic GroupedAVPs.
func TestSettingsValidateRejectsTypedNilAndCyclicAVPWithoutPanic(t *testing.T) {
	t.Run("typed nil Unsigned32", func(t *testing.T) {
		cfg := &Settings{
			OriginHost:  "host.example.net",
			OriginRealm: "example.net",
			AuthApplicationID: []*diam.AVP{
				{Code: avp.AuthApplicationID, Flags: avp.Mbit, Data: (*datatype.Unsigned32)(nil)},
			},
		}
		if err := cfg.Validate(); err == nil {
			t.Fatal("Validate accepted typed-nil AuthApplicationID")
		}
		if _, err := New(cfg); err == nil {
			t.Fatal("New accepted typed-nil AuthApplicationID")
		}
	})
	t.Run("cyclic GroupedAVP", func(t *testing.T) {
		cyclic := &diam.AVP{Code: avp.VendorSpecificApplicationID, Flags: avp.Mbit}
		cyclic.Data = &diam.GroupedAVP{AVP: []*diam.AVP{cyclic}}
		cfg := &Settings{
			OriginHost:                  "host.example.net",
			OriginRealm:                 "example.net",
			VendorSpecificApplicationID: []*diam.AVP{cyclic},
		}
		if err := cfg.Validate(); err == nil {
			t.Fatal("Validate accepted cyclic VendorSpecificApplicationID")
		}
		if _, err := New(cfg); err == nil {
			t.Fatal("New accepted cyclic VendorSpecificApplicationID")
		}
	})
	t.Run("cyclic GroupedAVP with valid required children", func(t *testing.T) {
		cyclic := &diam.AVP{Code: avp.VendorSpecificApplicationID, Flags: avp.Mbit}
		cyclic.Data = &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(10415)),
			diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(16777251)),
			cyclic,
		}}
		cfg := &Settings{
			OriginHost:                  "host.example.net",
			OriginRealm:                 "example.net",
			VendorSpecificApplicationID: []*diam.AVP{cyclic},
		}
		if err := cfg.Validate(); err == nil {
			t.Fatal("Validate accepted cyclic VendorSpecificApplicationID with valid required children")
		}
		if _, err := New(cfg); err == nil {
			t.Fatal("New accepted cyclic VendorSpecificApplicationID with valid required children")
		}
		cliSM := mustNewStateMachine(t, &Settings{
			OriginHost:  "host.example.net",
			OriginRealm: "example.net",
		}, newSMTestDictionary(creditcontrol.Dictionary()))
		cli := &Client{
			Handler:                     cliSM,
			VendorSpecificApplicationID: []*diam.AVP{cyclic},
		}
		if err := cli.validate(); err == nil {
			t.Fatal("Client.validate accepted cyclic VendorSpecificApplicationID with valid required children")
		}
	})
}

type renewalVetoWrapper struct {
	inner diam.Handler
	vetos atomic.Int32
}

func (w *renewalVetoWrapper) Unwrap() diam.Handler                   { return w.inner }
func (w *renewalVetoWrapper) ServeDIAM(c diam.Conn, m *diam.Message) { w.inner.ServeDIAM(c, m) }
func (w *renewalVetoWrapper) CanRenewAcceptedCER(diam.Conn) bool {
	w.vetos.Add(1)
	return false
}

// TestOuterAcceptedCERMiddlewareVetoPreserved verifies that an outer middleware
// implementing AcceptedCERHandler (CanRenewAcceptedCER returning false) is not
// bypassed by an inner StateMachine implementing AcceptedRenewalHandler.
func TestOuterAcceptedCERMiddlewareVetoPreserved(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	cfg := &Settings{
		OriginHost:      "server.example.net",
		OriginRealm:     "example.net",
		VendorID:        13,
		ProductName:     "veto-srv",
		HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:            d,
	}
	machine := mustNewStateMachine(t, cfg, d)
	wrapper := &renewalVetoWrapper{inner: machine}
	srv := diamtest.NewUnstartedServer(wrapper, d)
	srv.Config.RenewAcceptedCER = true
	srv.Start()
	defer srv.Close()

	peer, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	_ = peer.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := selectorCER(t, d, "peer.example.net", 1).WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	if cea, err := diam.ReadMessage(peer, d); err != nil || !testResultCode(cea, diam.Success) {
		t.Fatalf("gen1 CEA = %v, err = %v", cea, err)
	}
	// Second CER must consult wrapper.CanRenewAcceptedCER (false) and NOT renew.
	if _, err := selectorCER(t, d, "peer.example.net", 2).WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	// Follow with DWR to confirm generation 1 is still active and second CER was ignored.
	dwr := diam.NewRequest(diam.DeviceWatchdog, 0, d)
	dwr.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example.net")))
	dwr.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	if _, err := dwr.WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	ans, err := diam.ReadMessage(peer, d)
	if err != nil || ans.Header.CommandCode != diam.DeviceWatchdog || !testResultCode(ans, diam.Success) {
		t.Fatalf("expected DWA (no renewal CEA), got %v, err = %v", ans, err)
	}
	if wrapper.vetos.Load() == 0 {
		t.Fatal("outer CanRenewAcceptedCER veto was bypassed")
	}
}

// TestSMParserValidateAndParseChecksVersionAndLength verifies that
// ValidateAndParse rejects invalid Diameter versions (5011) and invalid
// MessageLength values (5015) per RFC 6733 §3.
func TestSMParserValidateAndParseChecksVersionAndLength(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	makeDWR := func() *diam.Message {
		m := diam.NewRequest(diam.DeviceWatchdog, 0, d)
		m.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example.net")))
		m.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		return m
	}

	badVer := makeDWR()
	badVer.Header.Version = 2
	var parsed smparser.DWR
	err := parsed.ValidateAndParse(badVer)
	var me *diam.MessageError
	if !errors.As(err, &me) || me.ResultCode != diam.UnsupportedVersion {
		t.Fatalf("Version=2 err = %v, want MessageError 5011", err)
	}

	badLen := makeDWR()
	badLen.Header.MessageLength = 19
	err = parsed.ValidateAndParse(badLen)
	if !errors.As(err, &me) || me.ResultCode != diam.InvalidMessageLength {
		t.Fatalf("MessageLength=19 err = %v, want MessageError 5015", err)
	}

	// Declared length 20 with populated AVPs violates RFC 6733 §3 (Verified Erratum 3805).
	mismatchLen := makeDWR()
	mismatchLen.Header.MessageLength = diam.HeaderLength
	err = parsed.ValidateAndParse(mismatchLen)
	if !errors.As(err, &me) || me.ResultCode != diam.InvalidMessageLength {
		t.Fatalf("mismatched MessageLength=20 err = %v, want MessageError 5015", err)
	}
}

// TestExecutorWorkerGoexitPreservesCapacityAndDrainsQueue verifies that a
// handler calling runtime.Goexit inside a bounded executor spawns a replacement
// worker for queued items and never leaks capacity or Server.Shutdown work.
func TestExecutorWorkerGoexitPreservesCapacityAndDrainsQueue(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	cfg := &Settings{
		OriginHost:      "srv.example.net",
		OriginRealm:     "example.net",
		VendorID:        13,
		ProductName:     "goexit-exec-srv",
		HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:            d,
		AuthApplicationID: []*diam.AVP{
			diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)),
		},
	}
	machine := mustNewStateMachine(t, cfg, d)
	const reqCode = uint32(0xee51)

	reqAEntered := make(chan struct{})
	allowGoexit := make(chan struct{})
	reqBRan := make(chan struct{}, 1)
	reqCRan := make(chan struct{}, 1)
	machine.HandleIdx(diam.CommandIndex{AppID: 4, Code: reqCode, Request: true}, diam.HandlerFunc(func(_ diam.Conn, m *diam.Message) {
		switch m.Header.HopByHopID {
		case 1:
			close(reqAEntered)
			<-allowGoexit
			runtime.Goexit()
		case 2:
			reqBRan <- struct{}{}
		case 3:
			reqCRan <- struct{}{}
		}
	}))

	srv := diamtest.NewUnstartedServer(machine, d)
	srv.Config.MaxConcurrentHandlers = 1
	srv.Config.MaxQueuedHandlers = 4
	srv.Start()
	defer srv.Close()

	peer, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	_ = peer.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := selectorCER(t, d, "peer.example.net", 1).WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	if cea, err := diam.ReadMessage(peer, d); err != nil || !testResultCode(cea, diam.Success) {
		t.Fatalf("CEA = %v, err = %v", cea, err)
	}

	if _, err := diam.NewMessage(reqCode, diam.RequestFlag, 4, 1, 1, d).WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reqAEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("Request A did not enter worker")
	}
	// Enqueue Request B behind A, then send a DWR/DWA round-trip as a
	// deterministic read-loop fence proving Request B was already admitted into
	// reqExec's queue before A calls runtime.Goexit().
	if _, err := diam.NewMessage(reqCode, diam.RequestFlag, 4, 2, 2, d).WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	fenceDWR := diam.NewRequest(diam.DeviceWatchdog, 0, d)
	fenceDWR.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example.net")))
	fenceDWR.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	if _, err := fenceDWR.WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	if dwa, err := diam.ReadMessage(peer, d); err != nil || !testResultCode(dwa, diam.Success) {
		t.Fatalf("admission fence DWA = %v, err = %v", dwa, err)
	}
	close(allowGoexit)

	select {
	case <-reqBRan:
	case <-time.After(5 * time.Second):
		t.Fatal("queued Request B never ran after Request A called runtime.Goexit()")
	}
	// Verify future submission C also runs (capacity was not permanently lost).
	if _, err := diam.NewMessage(reqCode, diam.RequestFlag, 4, 3, 3, d).WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reqCRan:
	case <-time.After(5 * time.Second):
		t.Fatal("subsequent Request C never ran after Goexit recovery")
	}
	// Verify graceful Server.Shutdown completes cleanly without hanging on leaked work.
	_ = peer.Close()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Config.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Server.Shutdown after worker Goexit = %v, want nil", err)
	}
}

// TestNestedDestinationHostGets5012Not3004 verifies RFC 6733 §§6.5 and 7.1.3:
// overload classification inspects top-level Destination-Host and Session-Id
// AVPs only, never descending into Grouped AVPs.
func TestNestedDestinationHostGets5012Not3004(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	cfg := &Settings{
		OriginHost:      "srv.example.net",
		OriginRealm:     "example.net",
		VendorID:        13,
		ProductName:     "nested-avp-srv",
		HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:            d,
		AuthApplicationID: []*diam.AVP{
			diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)),
		},
	}
	machine := mustNewStateMachine(t, cfg, d)
	const reqCode = uint32(0xee52)
	entered := make(chan struct{})
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	first := sync.OnceFunc(func() { close(entered) })
	machine.HandleIdx(diam.CommandIndex{AppID: 4, Code: reqCode, Request: true}, diam.HandlerFunc(func(diam.Conn, *diam.Message) {
		first()
		<-release
	}))

	srv := diamtest.NewUnstartedServer(machine, d)
	srv.Config.MaxConcurrentHandlers = 1
	srv.Config.MaxQueuedHandlers = 1
	srv.Start()
	defer srv.Close()

	peer, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	_ = peer.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := selectorCER(t, d, "peer.example.net", 1).WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	if cea, err := diam.ReadMessage(peer, d); err != nil || !testResultCode(cea, diam.Success) {
		t.Fatalf("CEA = %v, err = %v", cea, err)
	}
	// Saturate worker (1) and queue (1).
	for i := uint32(1); i <= 2; i++ {
		if _, err := diam.NewMessage(reqCode, diam.RequestFlag, 4, i, i, d).WriteTo(peer); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not start")
	}

	// Send overloaded request containing Destination-Host and Session-Id ONLY
	// nested inside a Grouped AVP (Proxy-Info / custom grouped AVP).
	nested := diam.NewMessage(reqCode, diam.RequestFlag, 4, 3, 3, d)
	nested.AddAVP(diam.NewAVP(avp.ProxyInfo, avp.Mbit, 0, &diam.GroupedAVP{
		AVP: []*diam.AVP{
			diam.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity("srv.example.net")),
			diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("nested-session-id")),
		},
	}))
	if _, err := nested.WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	ans, err := diam.ReadMessage(peer, d)
	if err != nil {
		t.Fatalf("ReadMessage overload answer: %v", err)
	}
	if !testResultCode(ans, diam.UnableToComply) || ans.Header.CommandFlags&diam.ErrorFlag != 0 {
		t.Fatalf("nested Destination-Host answer = %v, want 5012 without E-bit", ans)
	}
	if findTopLevelAVP(ans, avp.SessionID) != nil {
		t.Fatalf("overload answer echoed nested Session-Id: %v", ans)
	}
	unblock()
}

// TestWriteStalledOverloadDoesNotBlockControlReads verifies that when the
// transport is write-stalled under overload, excess overload responses AND
// non-closing control replies (DWA) are decoupled from admSem and ctrlSem so
// blasting beyond both semaphore capacities never blocks inbound reads of
// additional DWRs or matched application answers.
func TestWriteStalledOverloadDoesNotBlockControlReads(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	cfg := &Settings{
		OriginHost:      "srv.example.net",
		OriginRealm:     "example.net",
		VendorID:        13,
		ProductName:     "stall-srv",
		HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:            d,
		AuthApplicationID: []*diam.AVP{
			diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)),
		},
	}
	const wantDWRs = 25
	var dwrCount atomic.Int32
	allDWRsSeen := make(chan struct{})
	signalAllDWRs := sync.OnceFunc(func() { close(allDWRsSeen) })
	cfg.OnDWR = func(diam.Conn, *diam.Message) {
		if dwrCount.Add(1) >= wantDWRs {
			signalAllDWRs()
		}
	}
	accepted := make(chan diam.Conn, 1)
	cfg.OnHandshake = func(c diam.Conn, _ *smpeer.Metadata) { accepted <- c }
	machine := mustNewStateMachine(t, cfg, d)
	const reqCode = uint32(0xee53)
	const trackedCode = uint32(0xee55)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	machine.HandleIdx(diam.CommandIndex{AppID: 4, Code: reqCode, Request: true}, diam.HandlerFunc(func(diam.Conn, *diam.Message) {
		<-release
	}))
	matchedAnswerSeen := make(chan uint32, 1)
	machine.HandleIdx(diam.CommandIndex{AppID: 4, Code: trackedCode, Request: false}, diam.HandlerFunc(func(_ diam.Conn, m *diam.Message) {
		matchedAnswerSeen <- m.Header.HopByHopID
	}))

	// Wrap listener with a pipe-backed net.Conn whose server->peer writes stall
	// once blockWrites is enabled, simulating TCP send-buffer exhaustion.
	rawServer, rawPeer := net.Pipe()
	defer func() { _ = rawPeer.Close() }()
	stall := &blockingWriteNetConn{Conn: rawServer, gate: make(chan struct{})}
	unstall := sync.OnceFunc(func() { close(stall.gate) })
	defer unstall()

	srv := &diam.Server{
		Handler:               machine,
		Dict:                  d,
		MaxConcurrentHandlers: 1,
		MaxQueuedHandlers:     1,
	}
	c, err := srv.NewConn(stall)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		unstall()
		unblock()
		c.Close()
	}()

	_ = rawPeer.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := selectorCER(t, d, "peer.example.net", 1).WriteTo(rawPeer); err != nil {
		t.Fatal(err)
	}
	if cea, err := diam.ReadMessage(rawPeer, d); err != nil || !testResultCode(cea, diam.Success) {
		t.Fatalf("CEA = %v, err = %v", cea, err)
	}
	srvConn := <-accepted

	// Originate a tracked server->peer application request before stalling writes
	// so we can deliver its matched answer AFTER exhausting admSem & ctrlSem sizes.
	trackedReq := diam.NewMessage(trackedCode, diam.RequestFlag, 4, 9001, 9002, d)
	writeDone := make(chan error, 1)
	go func() {
		_, werr := trackedReq.WriteTo(srvConn)
		writeDone <- werr
	}()
	peerSawTracked, err := diam.ReadMessage(rawPeer, d)
	if err != nil || peerSawTracked.Header.HopByHopID != 9001 {
		t.Fatalf("tracked req = %v, err = %v", peerSawTracked, err)
	}
	if werr := <-writeDone; werr != nil {
		t.Fatalf("tracked req write: %v", werr)
	}

	// Enable write stall, blast 40 overloaded requests (> admSem=16), then
	// blast 25 valid DWRs (> ctrlSem=16), and finally send the matched
	// application answer!
	stall.blockWrites.Store(true)
	for i := uint32(1); i <= 40; i++ {
		req := diam.NewMessage(reqCode, diam.RequestFlag, 4, i, i, d)
		if _, err := req.WriteTo(rawPeer); err != nil {
			t.Fatalf("write req %d: %v", i, err)
		}
	}
	for i := range wantDWRs {
		dwr := diam.NewRequest(diam.DeviceWatchdog, 0, d)
		dwr.Header.HopByHopID = uint32(5000 + i)
		dwr.Header.EndToEndID = uint32(6000 + i)
		dwr.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example.net")))
		dwr.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		if _, err := dwr.WriteTo(rawPeer); err != nil {
			t.Fatalf("write DWR %d: %v", i, err)
		}
	}
	if _, err := peerSawTracked.Answer(diam.Success).WriteTo(rawPeer); err != nil {
		t.Fatalf("write matched answer: %v", err)
	}

	select {
	case <-allDWRsSeen:
	case <-time.After(5 * time.Second):
		t.Fatalf("only %d/%d DWRs admitted while write-stalled (ctrlSem stalled)", dwrCount.Load(), wantDWRs)
	}
	select {
	case hop := <-matchedAnswerSeen:
		if hop != 9001 {
			t.Fatalf("matched answer hop = %d, want 9001", hop)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("matched application answer after 40 overloaded requests and 25 DWRs was stalled")
	}
}

type blockingWriteNetConn struct {
	net.Conn
	blockWrites atomic.Bool
	gate        chan struct{}
}

func (c *blockingWriteNetConn) Write(p []byte) (int, error) {
	if c.blockWrites.Load() {
		<-c.gate
	}
	return c.Conn.Write(p)
}

// TestMatchedAnswerOverflowPreservesOwnership verifies that when the bounded
// answer executor queue is full, an excess matched answer is discarded WITHOUT
// consuming its PendingRequests ownership.
func TestMatchedAnswerOverflowPreservesOwnership(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	cfg := &Settings{
		OriginHost:      "srv.example.net",
		OriginRealm:     "example.net",
		VendorID:        13,
		ProductName:     "ans-overflow-srv",
		HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:            d,
		AuthApplicationID: []*diam.AVP{
			diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)),
		},
	}
	accepted := make(chan diam.Conn, 1)
	cfg.OnHandshake = func(c diam.Conn, _ *smpeer.Metadata) { accepted <- c }
	machine := mustNewStateMachine(t, cfg, d)
	const code = uint32(0xee54)
	entered := make(chan struct{})
	signalEntered := sync.OnceFunc(func() { close(entered) })
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	handledHops := make(chan uint32, 4)
	machine.HandleIdx(diam.CommandIndex{AppID: 4, Code: code, Request: false}, diam.HandlerFunc(func(_ diam.Conn, m *diam.Message) {
		signalEntered()
		<-release
		handledHops <- m.Header.HopByHopID
	}))

	srv := diamtest.NewUnstartedServer(machine, d)
	srv.Config.MaxConcurrentHandlers = 1
	srv.Config.MaxQueuedHandlers = 1
	srv.Start()
	defer srv.Close()

	peer, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	_ = peer.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := selectorCER(t, d, "peer.example.net", 1).WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	if cea, err := diam.ReadMessage(peer, d); err != nil || !testResultCode(cea, diam.Success) {
		t.Fatalf("CEA = %v, err = %v", cea, err)
	}
	srvConn := <-accepted

	// Originate 3 tracked requests: ans1 runs, ans2 fills queue (1), ans3 overflows!
	var wireReqs []*diam.Message
	for i := uint32(1); i <= 3; i++ {
		req := diam.NewMessage(code, diam.RequestFlag, 4, 7000+i, 8000+i, d)
		if _, err := req.WriteTo(srvConn); err != nil {
			t.Fatal(err)
		}
		w, err := diam.ReadMessage(peer, d)
		if err != nil {
			t.Fatal(err)
		}
		wireReqs = append(wireReqs, w)
	}
	// Deliver ans1, wait for worker to block, then deliver ans2 (queues) and ans3 (overflows).
	if _, err := wireReqs[0].Answer(diam.Success).WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("answer 1 did not start")
	}
	if _, err := wireReqs[1].Answer(diam.Success).WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	if _, err := wireReqs[2].Answer(diam.Success).WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	// Use a DWR/DWA round-trip as a read-loop fence so ans2 and ans3 are guaranteed processed.
	dwr := diam.NewRequest(diam.DeviceWatchdog, 0, d)
	dwr.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example.net")))
	dwr.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	if _, err := dwr.WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	if dwa, err := diam.ReadMessage(peer, d); err != nil || !testResultCode(dwa, diam.Success) {
		t.Fatalf("fence DWA = %v, err = %v", dwa, err)
	}

	// Unblock ans1 and ans2.
	unblock()
	for range 2 {
		select {
		case <-handledHops:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for admitted answers 1 and 2")
		}
	}

	// Ownership for request 3 MUST still be intact, so re-delivering ans3 now succeeds!
	pr := pendingRequests(srvConn)
	if pr == nil || !pr.HasHopByHop(7003) {
		t.Fatal("PendingRequests ownership for overflowed answer 3 was silently consumed")
	}
	if _, err := wireReqs[2].Answer(diam.Success).WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	select {
	case hop := <-handledHops:
		if hop != 7003 {
			t.Fatalf("retried answer hop = %d, want 7003", hop)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("retried answer 3 was not dispatched after preserving ownership")
	}
}

// TestCancellationBetweenPrepareCEAAndRunNeverInvokesStaleOnHandshake verifies
// both cancellation intervals:
// 1. Abort before Publish leaves peer metadata unpublished and skips OnHandshake.
// 2. Abort between Publish and HandshakeReady skips OnHandshake and watchdog attach.
func TestCancellationBetweenPrepareCEAAndRunNeverInvokesStaleOnHandshake(t *testing.T) {
	setupPreparedCEA := func(t *testing.T, onHandshake func(diam.Conn, *smpeer.Metadata)) (diam.Conn, *acceptedHandshake, acceptedBatch, func()) {
		t.Helper()
		d := newSMTestDictionary(creditcontrol.Dictionary())
		cliSM := mustNewStateMachine(t, &Settings{
			OriginHost:      "cli.example.net",
			OriginRealm:     "example.net",
			VendorID:        13,
			ProductName:     "cancel-cea-cli",
			HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
			Dict:            d,
			OnHandshake:     onHandshake,
		}, d)

		rawA, rawB := net.Pipe()
		srv := &diam.Server{Handler: cliSM, Dict: d}
		c, err := srv.NewConn(rawA)
		if err != nil {
			_ = rawA.Close()
			_ = rawB.Close()
			t.Fatal(err)
		}
		cleanup := func() {
			c.Close()
			_ = rawA.Close()
			_ = rawB.Close()
		}

		cli := &Client{Dict: d, Handler: cliSM, RetransmitInterval: time.Second}
		if err := cli.validate(); err != nil {
			cleanup()
			t.Fatal(err)
		}
		caps := cli.capabilitySettings([]datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))})
		state, startBatch, err := cli.newCore(c, caps)
		if err != nil {
			cleanup()
			t.Fatal(err)
		}

		cerCh := make(chan *diam.Message, 1)
		go func() {
			m, _ := diam.ReadMessage(rawB, d)
			cerCh <- m
		}()
		state.run(startBatch)
		state.finishInitialCERWrite()
		cer := <-cerCh
		if cer == nil {
			cleanup()
			t.Fatal("did not receive CER")
		}

		cea := cer.Answer(diam.Success)
		cea.Header.CommandFlags = 0
		cea.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example.net")))
		cea.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		cea.AddAVP(diam.NewAVP(avp.HostIPAddress, avp.Mbit, 0, datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))))
		cea.AddAVP(diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(13)))
		cea.AddAVP(diam.NewAVP(avp.ProductName, 0, 0, datatype.UTF8String("peer")))
		cea.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))

		ceaBatch := state.prepare(protocol.Input{Kind: protocol.Receive, Message: cea})
		return c, state, ceaBatch, cleanup
	}

	t.Run("abort before Publish leaves metadata unpublished and skips OnHandshake", func(t *testing.T) {
		var handshakeCalls atomic.Int32
		c, state, ceaBatch, cleanup := setupPreparedCEA(t, func(diam.Conn, *smpeer.Metadata) {
			handshakeCalls.Add(1)
		})
		defer cleanup()

		state.apply(protocol.Input{Kind: protocol.Abort})
		state.run(ceaBatch)

		if meta, ok := smpeer.FromContext(c.Context()); ok || meta != nil {
			t.Fatalf("peer metadata was published despite Abort before Publish: %+v", meta)
		}
		if got := handshakeCalls.Load(); got != 0 {
			t.Fatalf("stale OnHandshake invoked %d times after Abort before Publish", got)
		}
	})

	t.Run("abort between Publish and HandshakeReady skips OnHandshake", func(t *testing.T) {
		var handshakeCalls atomic.Int32
		c, state, ceaBatch, cleanup := setupPreparedCEA(t, func(diam.Conn, *smpeer.Metadata) {
			handshakeCalls.Add(1)
		})
		defer cleanup()

		var publishOnly, readyOnly acceptedBatch
		publishOnly.input = ceaBatch.input
		readyOnly.input = ceaBatch.input
		for _, e := range ceaBatch.effects {
			if e.Kind == protocol.Publish {
				publishOnly.effects = append(publishOnly.effects, e)
			} else {
				readyOnly.effects = append(readyOnly.effects, e)
			}
		}
		if len(publishOnly.effects) == 0 || len(readyOnly.effects) == 0 {
			t.Fatalf("expected both Publish and HandshakeReady effects, got %+v", ceaBatch.effects)
		}

		// Execute Publish while still Open, then Abort BEFORE HandshakeReady runs.
		state.run(publishOnly)
		if _, ok := smpeer.FromContext(c.Context()); !ok {
			t.Fatal("Publish did not install metadata while Open")
		}
		state.apply(protocol.Input{Kind: protocol.Abort})
		state.run(readyOnly)

		if got := handshakeCalls.Load(); got != 0 {
			t.Fatalf("stale OnHandshake invoked %d times after Abort between Publish and HandshakeReady", got)
		}
		if state.watchdogState() != nil {
			t.Fatal("watchdog attached despite Abort before HandshakeReady")
		}
	})
}

// TestCrossedDPRCommittedBeforeRunSurvivesOrderedEOF verifies that when a
// crossed peer-DPA WriteResult commits Closed+DisconnectNotice in s.prepare()
// but pauses before s.run() publishes to waiter, orderedEOF overtaking it still
// returns the committed nil outcome instead of ErrDisconnectClosed.
func TestCrossedDPRCommittedBeforeRunSurvivesOrderedEOF(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	cfg := &Settings{
		OriginHost:      "srv.example.net",
		OriginRealm:     "example.net",
		VendorID:        13,
		ProductName:     "crossed-commit-srv",
		HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:            d,
	}
	machine := mustNewStateMachine(t, cfg, d)
	accepted := make(chan diam.Conn, 1)
	cfg.OnHandshake = func(c diam.Conn, _ *smpeer.Metadata) { accepted <- c }
	srv := diamtest.NewUnstartedServer(machine, d)
	srv.Start()
	defer srv.Close()

	peer, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	_ = peer.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := selectorCER(t, d, "peer.example.net", 1).WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	if cea, err := diam.ReadMessage(peer, d); err != nil || !testResultCode(cea, diam.Success) {
		t.Fatalf("CEA = %v, err = %v", cea, err)
	}
	srvConn := <-accepted

	// Start disconnect on srvConn and run its initial DPR send batch directly.
	s, batch, waiter, token, err := machine.startDisconnect(srvConn, DisconnectRebooting, 5*time.Second)
	if err != nil {
		t.Fatalf("startDisconnect: %v", err)
	}
	s.run(batch)

	// Peer reads our DPR, sends a crossed peer DPR, AND prepares to reply DPA.
	srvDPR, err := diam.ReadMessage(peer, d)
	if err != nil || srvDPR.Header.CommandCode != diam.DisconnectPeer {
		t.Fatalf("server DPR = %v, err = %v", srvDPR, err)
	}
	peerDPR := diam.NewRequest(diam.DisconnectPeer, 0, d)
	peerDPR.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example.net")))
	peerDPR.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	peerDPR.AddAVP(diam.NewAVP(avp.DisconnectCause, avp.Mbit, 0, datatype.Enumerated(DisconnectRebooting)))

	// Drive crossed peer DPR -> pending peer DPA write token in s.core without
	// completing its WriteResult yet.
	peerDPRBatch := s.prepare(protocol.Input{Kind: protocol.Receive, Message: peerDPR})
	var peerDPASend protocol.Effect
	foundSend := false
	for _, e := range peerDPRBatch.effects {
		if e.Kind == protocol.Send {
			peerDPASend = e
			foundSend = true
			break
		}
	}
	if !foundSend {
		t.Fatalf("crossed peer DPR did not emit Send effect: %+v", peerDPRBatch.effects)
	}

	// Peer sends DPA(2001) for our DPR -> core marks localDPADone=true while
	// remaining Closing because pendingPeerDPAs == 1.
	peerDPA := srvDPR.Answer(diam.Success)
	peerDPA.Header.CommandFlags = 0
	peerDPA.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example.net")))
	peerDPA.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	s.apply(protocol.Input{Kind: protocol.Receive, Message: peerDPA})
	if got := s.snapshot().Phase(); got != protocol.Closing {
		t.Fatalf("phase after local DPA with pending peer DPA = %v, want Closing", got)
	}

	// Commit peer-DPA WriteResult in s.prepare() (transitions core to Closed and
	// commits DisconnectNotice{Completed, 2001} under s.mu), intentionally
	// pausing BEFORE s.run(writeBatch) publishes to waiter!
	writeBatch := s.prepare(protocol.Input{
		Kind:          protocol.WriteResult,
		Token:         peerDPASend.Token,
		Stage:         protocol.WrittenStage,
		Bytes:         int64(peerDPASend.Message.Len()),
		ExpectedBytes: int64(peerDPASend.Message.Len()),
		ReplyCode:     diam.Success,
	})
	if got := s.snapshot().Phase(); got != protocol.Closed {
		t.Fatalf("phase after peer-DPA WriteResult = %v, want Closed", got)
	}

	// Now peer closes TCP -> orderedEOF fires while waiter channel is still empty!
	_ = peer.Close()
	if err := machine.waitDisconnect(s, acceptedBatch{}, waiter, token); err != nil {
		t.Fatalf("waitDisconnect with committed crossed-DPR outcome + orderedEOF = %v, want nil", err)
	}
	s.run(writeBatch)
}

// TestInitialDialSurvivesEndToEndGoexitAndReleasesHopLease verifies that when
// Settings.EndToEnd calls runtime.Goexit() during initial CER allocation, the
// synchronous DialContext caller survives, receives an error, and releases its
// Hop-by-Hop lease cleanly.
func TestInitialDialSurvivesEndToEndGoexitAndReleasesHopLease(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	srvMachine := mustNewStateMachine(t, &Settings{
		OriginHost:      "srv.example.net",
		OriginRealm:     "example.net",
		VendorID:        13,
		ProductName:     "srv",
		HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:            d,
	}, d)
	srv := diamtest.NewServer(srvMachine, d)
	defer srv.Close()

	var endToEndCalled atomic.Int32
	cliSM := mustNewStateMachine(t, &Settings{
		OriginHost:      "cli.example.net",
		OriginRealm:     "example.net",
		VendorID:        13,
		ProductName:     "cli",
		HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:            d,
		EndToEnd: func() (uint32, error) {
			endToEndCalled.Add(1)
			runtime.Goexit()
			return 0, nil
		},
	}, d)
	cli := &Client{
		Dict:               d,
		Handler:            cliSM,
		RetransmitInterval: time.Second,
	}

	var observedConn atomic.Pointer[diam.Conn]
	var expectedLeasedHop atomic.Uint32
	var seeded atomic.Bool
	prevHook := testHookClientBeforeStart
	testHookClientBeforeStart = func(s *acceptedHandshake) {
		c := s.conn
		observedConn.Store(&c)
		if pr := pendingRequests(c); pr != nil {
			// Seed PendingRequests so the very next ReserveControlHopByHop()
			// allocates seed+1, letting us assert exact lease release after Goexit.
			if seed, err := pr.ReserveControlHopByHop(); err == nil {
				pr.ReleaseControlHopByHop(seed)
				expectedLeasedHop.Store(seed + 1)
				seeded.Store(true)
			}
		}
	}
	defer func() { testHookClientBeforeStart = prevHook }()

	// Run DialContext in a child goroutine with explicit completion channel so
	// we fail the test cleanly if DialContext ever died via Goexit.
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, err := cli.DialContext(ctx, "tcp", srv.Addr, nil)
		if c != nil {
			c.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("DialContext succeeded despite EndToEnd calling runtime.Goexit()")
		}
		if !strings.Contains(err.Error(), "EndToEnd terminated without returning") {
			t.Fatalf("DialContext err = %v, want EndToEnd termination error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("DialContext goroutine terminated without returning after EndToEnd Goexit")
	}
	if endToEndCalled.Load() == 0 {
		t.Fatal("Settings.EndToEnd was never invoked during initial dial")
	}
	cp := observedConn.Load()
	if cp == nil {
		t.Fatal("testHookClientBeforeStart did not capture dialed connection")
	}
	pr := pendingRequests(*cp)
	if pr == nil {
		t.Fatal("native dialed connection missing PendingRequests tracker")
	}
	if !seeded.Load() {
		t.Fatal("failed to seed PendingRequests Hop-by-Hop generator")
	}
	if pr.HasPending() {
		t.Fatal("PendingRequests still has pending entries after EndToEnd Goexit")
	}
	if hop := expectedLeasedHop.Load(); pr.HasHopByHop(hop) {
		t.Fatalf("Hop-by-Hop lease %#x was NOT released after EndToEnd Goexit", hop)
	}
}
