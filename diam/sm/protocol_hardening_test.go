package sm

import (
	"bytes"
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
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"
	"github.com/gomaja/go-diameter/diam/internal/base"
	"github.com/gomaja/go-diameter/diam/sm/smparser"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

func TestAnswerOwnershipDiscardsUnownedAndDeduplicatesOwned(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	events := make(chan diam.ProtocolErrorEvent, 16)
	cfg := &Settings{
		OriginHost:      "server.example.net",
		OriginRealm:     "example.net",
		VendorID:        13,
		ProductName:     "ownership-test",
		HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:            d,
		OnProtocolError: func(e diam.ProtocolErrorEvent) { events <- e },
	}
	machine := mustNewStateMachine(t, cfg, d)
	var dispatched atomic.Int32
	handled := make(chan struct{}, 4)
	machine.HandleIdx(diam.CommandIndex{AppID: 4, Code: 0xee30, Request: false}, diam.HandlerFunc(func(diam.Conn, *diam.Message) {
		dispatched.Add(1)
		handled <- struct{}{}
	}))
	accepted := make(chan diam.Conn, 1)
	srv := diamtest.NewUnstartedServer(machine, d)
	srv.Config.MaxConcurrentHandlers = 8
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
	if cea, err := diam.ReadMessage(peer, d); err != nil || !testResultCode(cea, diam.Success) {
		t.Fatalf("CEA = %v, err = %v", cea, err)
	}

	// 1. Unowned answer must be discarded with ProtocolUnexpectedMessage.
	unowned := diam.NewMessage(0xee30, 0, 4, 0x1111, 0x2222, d)
	if _, err := unowned.WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-events:
		if ev.Err.Kind() != diam.ProtocolUnexpectedMessage {
			t.Fatalf("unowned answer event = %+v, want unexpected_message", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("unowned answer did not report ProtocolUnexpectedMessage")
	}
	if dispatched.Load() != 0 {
		t.Fatalf("unowned answer dispatched %d times", dispatched.Load())
	}

	// 2. Originate one real request, send TWO duplicate answers back-to-back:
	//    the first MUST dispatch once, and the second MUST be discarded.
	req := diam.NewRequest(0xee30, 4, d)
	if _, err := req.WriteTo(srvConn); err != nil {
		t.Fatal(err)
	}
	wireReq, err := diam.ReadMessage(peer, d)
	if err != nil {
		t.Fatal(err)
	}
	ans1 := wireReq.Answer(diam.Success)
	ans2 := wireReq.Answer(diam.Success)
	if _, err := ans1.WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	if _, err := ans2.WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	select {
	case <-handled:
	case <-time.After(5 * time.Second):
		t.Fatal("owned answer did not invoke handler")
	}
	select {
	case ev := <-events:
		if ev.Err.Kind() != diam.ProtocolUnexpectedMessage {
			t.Fatalf("duplicate answer event = %+v, want unexpected_message", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("duplicate answer did not report ProtocolUnexpectedMessage")
	}
	if dispatched.Load() != 1 {
		t.Fatalf("owned answer dispatched %d times, want 1", dispatched.Load())
	}
}

func TestOnCEANonSuccessResultCodeClosesWithoutOpening(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	var handshakes atomic.Int32
	events := make(chan diam.ProtocolErrorEvent, 4)
	cfg := &Settings{
		OriginHost:       "server.example.net",
		OriginRealm:      "example.net",
		VendorID:         13,
		ProductName:      "oncea-reject",
		HostIPAddresses:  []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:             d,
		EnableWatchdog:   true,
		WatchdogInterval: 20 * time.Millisecond,
		watchdogTiming:   &watchdogTiming{floor: 10 * time.Millisecond},
		OnCEA: func(_ diam.Conn, m *diam.Message) {
			if rc, err := m.FindAVP(avp.ResultCode, 0); err == nil {
				rc.Data = datatype.Unsigned32(diam.UnableToComply)
			}
		},
		OnHandshake:     func(diam.Conn, *smpeer.Metadata) { handshakes.Add(1) },
		OnProtocolError: func(e diam.ProtocolErrorEvent) { events <- e },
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
	cea, err := diam.ReadMessage(peer, d)
	if err != nil || !testResultCode(cea, diam.UnableToComply) {
		t.Fatalf("modified CEA = %v, err = %v, want 5012", cea, err)
	}
	if _, err := diam.ReadMessage(peer, d); err == nil {
		t.Fatal("connection remained open after OnCEA rewrote Result-Code to 5012")
	}
	if handshakes.Load() != 0 {
		t.Fatalf("OnHandshake fired %d times on non-success CEA", handshakes.Load())
	}
	if _, ok := smpeer.FromContext(srvConn.Context()); ok {
		t.Fatal("smpeer.Metadata published on non-success CEA")
	}
	select {
	case ev := <-events:
		if ev.Err.Kind() != diam.ProtocolCERRejected || ev.Err.ResultCode() != diam.UnableToComply || !ev.Closing {
			t.Fatalf("event = %+v, want cer_rejected/5012 closing", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("missing ProtocolCERRejected event for non-success OnCEA")
	}
}

func TestCEAFailedWriteDoesNotPublishMetadataOrHandshake(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	var handshakes atomic.Int32
	cfg := &Settings{
		OriginHost:      "server.example.net",
		OriginRealm:     "example.net",
		VendorID:        13,
		ProductName:     "cea-fail-write",
		HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:            d,
		OnHandshake:     func(diam.Conn, *smpeer.Metadata) { handshakes.Add(1) },
	}
	machine := mustNewStateMachine(t, cfg, d)
	c := newHandshakeConn()
	c.writeErr = errors.New("injected CEA write failure")
	machine.ServeDIAM(c, selectorCER(t, d, "peer.example.net", 1))
	if handshakes.Load() != 0 {
		t.Fatal("OnHandshake ran after failed CEA write")
	}
	if _, ok := smpeer.FromContext(c.Context()); ok {
		t.Fatal("smpeer.Metadata published despite failed CEA write")
	}
	if !c.Closed() {
		t.Fatal("connection not closed after failed CEA write")
	}
}

func TestHookPanicAndGoexitAbortConnection(t *testing.T) {
	for _, hookName := range []string{"OnCER", "OnCEA", "OnDWR", "OnDWA"} {
		for _, mode := range []string{"panic", "goexit"} {
			t.Run(hookName+"/"+mode, func(t *testing.T) {
				d := newSMTestDictionary(creditcontrol.Dictionary())
				cfg := &Settings{
					OriginHost:      "server.example.net",
					OriginRealm:     "example.net",
					VendorID:        13,
					ProductName:     "hook-abort",
					HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
					Dict:            d,
				}
				trigger := func(diam.Conn, *diam.Message) {
					if mode == "goexit" {
						runtime.Goexit()
					}
					panic("synthetic hook panic")
				}
				switch hookName {
				case "OnCER":
					cfg.OnCER = trigger
				case "OnCEA":
					cfg.OnCEA = trigger
				case "OnDWR":
					cfg.OnDWR = trigger
				case "OnDWA":
					cfg.OnDWA = trigger
				}
				machine := mustNewStateMachine(t, cfg, d)
				c := newHandshakeConn()
				if hookName == "OnDWR" || hookName == "OnDWA" {
					machine.ServeDIAM(c, selectorCER(t, d, "peer.example.net", 1))
					<-c.writes // CEA
				}
				done := make(chan struct{})
				go func() {
					defer close(done)
					defer func() { _ = recover() }()
					if hookName == "OnCER" || hookName == "OnCEA" {
						machine.ServeDIAM(c, selectorCER(t, d, "peer.example.net", 1))
					} else {
						dwr := diam.NewRequest(diam.DeviceWatchdog, 0, d)
						dwr.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example.net")))
						dwr.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
						machine.ServeDIAM(c, dwr)
					}
				}()
				<-done
				if !c.Closed() {
					t.Fatalf("%s/%s left connection open", hookName, mode)
				}
			})
		}
	}
}

func TestBeginAcceptedCERRenewalRacesDisconnectAtomically(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	for range 32 {
		cfg := &Settings{
			OriginHost:      "server.example.net",
			OriginRealm:     "example.net",
			VendorID:        13,
			ProductName:     "renewal-race",
			HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
			Dict:            d,
		}
		machine := mustNewStateMachine(t, cfg, d)
		c := &acceptedAdapterNotifyConn{handshakeConn: newHandshakeConn(), closed: make(chan struct{})}
		cleanup := machine.HandleAccept(c)
		machine.ServeDIAM(c, selectorCER(t, d, "peer.example.net", 1))
		<-c.writes // CEA

		start := make(chan struct{})
		var renewWon atomic.Bool
		var discErr atomic.Value
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			if release, ok := machine.BeginAcceptedCERRenewal(c); ok {
				renewWon.Store(true)
				release(true)
				_ = machine.HandleRetire(c, diam.AcceptedCERRenewal)
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			err := machine.Disconnect(c, DisconnectBusy, 50*time.Millisecond)
			if err != nil {
				discErr.Store(err)
			}
		}()
		close(start)
		wg.Wait()
		cleanup()
		// Both cannot win simultaneously: if renewal won, Disconnect MUST have
		// returned ErrDisconnectClosed (never nil).
		if renewWon.Load() {
			got, _ := discErr.Load().(error)
			if !errors.Is(got, ErrDisconnectClosed) {
				t.Fatalf("renewal won, but Disconnect returned %v (want ErrDisconnectClosed)", got)
			}
		}
	}
}

func TestSettingsCapabilitySnapshotIsolationAndSupportedVendorZero(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	// Supported-Vendor-Id == 0 must be rejected (RFC 6733 §5.3.6).
	bad := &Settings{
		OriginHost:        "server.example.net",
		OriginRealm:       "example.net",
		SupportedVendorID: []*diam.AVP{diam.NewAVP(avp.SupportedVendorID, avp.Mbit, 0, datatype.Unsigned32(0))},
	}
	if _, err := New(bad); err == nil {
		t.Fatal("New accepted Supported-Vendor-Id == 0")
	}

	// Mutating caller's Settings slices after sm.New must not affect handshakes.
	cfg := &Settings{
		OriginHost:        "server.example.net",
		OriginRealm:       "example.net",
		VendorID:          13,
		ProductName:       "immutable-caps",
		HostIPAddresses:   []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		AuthApplicationID: []*diam.AVP{diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4))},
		Dict:              d,
	}
	machine := mustNewStateMachine(t, cfg, d)
	// Mutate caller slices after sm.New.
	cfg.HostIPAddresses[0] = datatype.AddressFromIP(netip.MustParseAddr("192.0.2.99"))
	cfg.AuthApplicationID[0].Data = datatype.Unsigned32(9999)

	c := newHandshakeConn()
	machine.ServeDIAM(c, selectorCER(t, d, "peer.example.net", 1))
	raw := <-c.writes
	cea, err := diam.ReadMessage(bytes.NewReader(raw), d)
	if err != nil || !testResultCode(cea, diam.Success) {
		t.Fatalf("CEA = %v, err = %v", cea, err)
	}
	hostIP, err := cea.FindAVP(avp.HostIPAddress, 0)
	if err != nil {
		t.Fatal(err)
	}
	ip, ok := hostIP.Data.(datatype.Address).IP()
	if !ok || ip != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("CEA Host-IP-Address mutated to %v, want 127.0.0.1", ip)
	}
}

func TestCustomEndToEndAllocatorUsedForControlRequests(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	var seq atomic.Uint32
	seq.Store(0x0abc0000)
	cfg := &Settings{
		OriginHost:      "client.example.net",
		OriginRealm:     "example.net",
		VendorID:        13,
		ProductName:     "e2e-test",
		HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:            d,
		EndToEnd:        func() (uint32, error) { return seq.Add(1), nil },
	}
	cliSM := mustNewStateMachine(t, cfg, d)
	cerSeen := make(chan uint32, 1)
	srvSM := mustNewStateMachine(t, &Settings{
		OriginHost:      "server.example.net",
		OriginRealm:     "example.net",
		VendorID:        13,
		ProductName:     "e2e-srv",
		HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:            d,
		OnCER:           func(_ diam.Conn, m *diam.Message) { cerSeen <- m.Header.EndToEndID },
	}, d)
	srv := diamtest.NewServer(srvSM, d)
	defer srv.Close()

	cli := &Client{Dict: d, Handler: cliSM}
	c, err := cli.Dial(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := <-cerSeen; got != 0x0abc0001 {
		t.Fatalf("CER EndToEndID = %#08x, want 0x0abc0001", got)
	}
}

func TestSMParserReuseAndVSAIStrictness(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	// 1. Reusing smparser.CER must not leak Origin-State-Id or Applications().
	var p smparser.CER
	first := selectorCER(t, d, "peer1.example.net", 555)
	if _, err := p.ValidateAndParse(first, smparser.ParseOptions{Role: smparser.Server, Dictionary: d}); err != nil {
		t.Fatalf("first CER ValidateAndParse: %v", err)
	}
	if p.OriginStateID == nil || len(p.Applications()) != 1 {
		t.Fatalf("first CER missing fields: osid=%v apps=%v", p.OriginStateID, p.Applications())
	}
	// Second CER omits Origin-State-Id and offers unsupported app -> fails and clears state.
	second := diam.NewRequest(diam.CapabilitiesExchange, 0, d)
	second.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer2.example.net")))
	second.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	second.AddAVP(diam.NewAVP(avp.HostIPAddress, avp.Mbit, 0, datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))))
	second.AddAVP(diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(13)))
	second.AddAVP(diam.NewAVP(avp.ProductName, 0, 0, datatype.UTF8String("p2")))
	second.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(99999)))
	if _, err := p.ValidateAndParse(second, smparser.ParseOptions{Role: smparser.Server, Dictionary: d}); err == nil {
		t.Fatal("unsupported CER unexpectedly succeeded")
	}
	if p.OriginStateID != nil || len(p.Applications()) != 0 {
		t.Fatalf("reused CER retained stale fields after failed parse: osid=%v apps=%v", p.OriginStateID, p.Applications())
	}
	// ValidateAndParse rejects CER missing mandatory Host-IP-Address.
	noIP := diam.NewRequest(diam.CapabilitiesExchange, 0, d)
	noIP.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer3.example.net")))
	noIP.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	noIP.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
	if _, err := p.ValidateAndParse(noIP, smparser.ParseOptions{Role: smparser.Server, Dictionary: d}); err == nil {
		t.Fatal("ValidateAndParse accepted CER without Host-IP-Address")
	}

	// 2. VSAI with Vendor-Id followed by unsupported Auth-Application-Id must FAIL
	//    (previously Vendor-Id set success=true because err started nil).
	vsaiUnsupported := diam.NewAVP(avp.VendorSpecificApplicationID, avp.Mbit, 0, &diam.GroupedAVP{
		AVP: []*diam.AVP{
			diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(10415)),
			diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(888888)),
		},
	})
	app := &base.Application{VendorSpecificApplicationID: []*diam.AVP{vsaiUnsupported}}
	if _, err := app.ParseWithApplicationIDs(d, base.Server, []uint32{4}); err == nil {
		t.Fatal("VSAI with Vendor-Id + unsupported app erroneously succeeded")
	}

	// 3. VSAI with vendor-namespaced child AVP (V-bit set) must NOT match IETF Auth-Application-Id.
	vsaiVendorChild := diam.NewAVP(avp.VendorSpecificApplicationID, avp.Mbit, 0, &diam.GroupedAVP{
		AVP: []*diam.AVP{
			diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(10415)),
			diam.NewAVP(avp.AuthApplicationID, avp.Mbit|avp.Vbit, 10415, datatype.Unsigned32(4)),
		},
	})
	app2 := &base.Application{VendorSpecificApplicationID: []*diam.AVP{vsaiVendorChild}}
	if _, err := app2.ParseWithApplicationIDs(d, base.Server, []uint32{4}); err == nil {
		t.Fatal("VSAI with vendor-namespaced Auth-Application-Id erroneously succeeded")
	}
}

// TestSMOverload5012RefusesDeclaredEmptyAnswerCommand verifies that StateMachine's
// overload rejection refuses to emit an unvalidated E-clear answer for a command
// explicitly declared in the dictionary with an empty answer grammar.
func TestSMOverload5012RefusesDeclaredEmptyAnswerCommand(t *testing.T) {
	d := newSMTestDictionary(dict.Base())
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
	smObj, err := New(&Settings{
		OriginHost:  "local.example.net",
		OriginRealm: "example.net",
		VendorID:    13,
		ProductName: "sm-test",
		Dict:        d,
	})
	if err != nil {
		t.Fatal(err)
	}
	p1, p2 := net.Pipe()
	defer func() { _ = p1.Close(); _ = p2.Close() }()
	srv := &diam.Server{Dict: d, Handler: smObj}
	dconn, err := srv.NewConn(p1)
	if err != nil {
		t.Fatal(err)
	}
	defer dconn.Close()

	// Drain peer pipe to detect any unexpected bytes.
	gotCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 128)
		n, _ := p2.Read(buf)
		if n > 0 {
			gotCh <- buf[:n]
		}
	}()

	hs := &acceptedHandshake{sm: smObj, conn: dconn}
	req := diam.NewMessage(7780, diam.RequestFlag|diam.ProxiableFlag, 778, 55, 66, d)
	req.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("empty-ans-sm-1")))
	req.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("remote.example.net")))
	req.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	hs.rejectOverloadedRequest(req)

	select {
	case b := <-gotCh:
		t.Fatalf("sm emitted %d bytes for declared command with empty answer grammar", len(b))
	case <-time.After(30 * time.Millisecond):
	}
}
