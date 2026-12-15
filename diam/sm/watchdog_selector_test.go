package sm

import (
	"errors"
	"net"
	"net/netip"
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
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

func selectorCER(t *testing.T, d *dict.Parser, host string, osid uint32) *diam.Message {
	t.Helper()
	m := diam.NewRequest(diam.CapabilitiesExchange, 0, d)
	for _, a := range []*diam.AVP{
		diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(host)),
		diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")),
		diam.NewAVP(avp.HostIPAddress, avp.Mbit, 0, datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))),
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(13)),
		diam.NewAVP(avp.ProductName, 0, 0, datatype.UTF8String("selector-test")),
		diam.NewAVP(avp.OriginStateID, avp.Mbit, 0, datatype.Unsigned32(osid)),
		diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)),
	} {
		m.AddAVP(a)
	}
	return m
}

func TestSelectWatchdogHeterogeneousPeersOnSingleListener(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	cfg := &Settings{
		OriginHost:       "server.example.net",
		OriginRealm:      "example.net",
		VendorID:         13,
		ProductName:      "selector-srv",
		OriginStateID:    1,
		FirmwareRevision: 1,
		HostIPAddresses:  []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:             d,
		EnableWatchdog:   true,
		WatchdogInterval: 50 * time.Millisecond,
		watchdogTiming:   &watchdogTiming{floor: 10 * time.Millisecond, jitter: 0},
	}

	fastEvents := make(chan WatchdogEvent, 8)
	defaultEvents := make(chan string, 8)
	var handshakes sync.Map
	cfg.OnWatchdogConnEvent = func(c diam.Conn, e WatchdogEvent) {
		if meta, ok := smpeer.FromContext(c.Context()); ok {
			defaultEvents <- string(meta.OriginHost) + ":" + string(e)
		}
	}
	cfg.OnHandshake = func(_ diam.Conn, peer *smpeer.Metadata) {
		handshakes.Store(string(peer.OriginHost), true)
	}
	cfg.SelectWatchdog = func(peer WatchdogPeer, base WatchdogConfig) (WatchdogConfig, error) {
		switch peer.OriginHost {
		case "fast.example.net":
			if !peer.HasOriginStateID || peer.OriginStateID != 77 {
				return WatchdogConfig{}, errors.New("unexpected Origin-State-Id")
			}
			return WatchdogConfig{
				Enabled:  true,
				Interval: 20 * time.Millisecond,
				OnEvent: func(_ diam.Conn, e WatchdogEvent) {
					fastEvents <- e
				},
			}, nil
		case "nowd.example.net":
			base.Enabled = false
			return base, nil
		case "reject.example.net":
			return WatchdogConfig{}, errors.New("peer denied by policy")
		case "invalid-interval.example.net":
			return WatchdogConfig{Enabled: true, Interval: time.Millisecond}, nil
		case "invalid-stream.example.net":
			return WatchdogConfig{Enabled: true, Interval: 20 * time.Millisecond, Stream: 70000}, nil
		case "panic.example.net":
			panic("selector boom")
		default:
			return base, nil
		}
	}

	machine := mustNewStateMachine(t, cfg, d)
	srv := diamtest.NewUnstartedServer(machine, d)
	srv.Config.MaxConcurrentHandlers = 8
	srv.Start()
	defer srv.Close()

	// 1. fast.example.net gets watchdog with per-peer OnEvent callback.
	fastConn, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fastConn.Close() }()
	_ = fastConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := selectorCER(t, d, "fast.example.net", 77).WriteTo(fastConn); err != nil {
		t.Fatal(err)
	}
	cea, err := diam.ReadMessage(fastConn, d)
	if err != nil || !testResultCode(cea, diam.Success) {
		t.Fatalf("fast peer CEA = %v, err = %v", cea, err)
	}
	dwr, err := diam.ReadMessage(fastConn, d)
	if err != nil || dwr.Header.CommandCode != diam.DeviceWatchdog || dwr.Header.CommandFlags&diam.RequestFlag == 0 {
		t.Fatalf("fast peer did not receive DWR: %v, %v", dwr, err)
	}
	select {
	case ev := <-fastEvents:
		if ev != WatchdogRequestSent {
			t.Fatalf("fast peer event = %v, want %v", ev, WatchdogRequestSent)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fast peer custom OnEvent did not fire")
	}

	// 2. nowd.example.net has watchdog disabled on the same listener.
	nowdConn, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nowdConn.Close() }()
	_ = nowdConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := selectorCER(t, d, "nowd.example.net", 1).WriteTo(nowdConn); err != nil {
		t.Fatal(err)
	}
	cea, err = diam.ReadMessage(nowdConn, d)
	if err != nil || !testResultCode(cea, diam.Success) {
		t.Fatalf("nowd peer CEA = %v, err = %v", cea, err)
	}
	_ = nowdConn.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	if unexpected, err := diam.ReadMessage(nowdConn, d); err == nil {
		t.Fatalf("nowd peer unexpectedly received message %+v", unexpected.Header)
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("nowd peer closed instead of remaining idle: %v", err)
	}
	// Verify the disabled-watchdog connection is still open and serving traffic.
	_ = nowdConn.SetDeadline(time.Now().Add(5 * time.Second))
	dwrReq := diam.NewRequest(diam.DeviceWatchdog, 0, d)
	dwrReq.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("nowd.example.net")))
	dwrReq.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	if _, err := dwrReq.WriteTo(nowdConn); err != nil {
		t.Fatalf("nowd DWR write failed: %v", err)
	}
	if dwa, err := diam.ReadMessage(nowdConn, d); err != nil || !testResultCode(dwa, diam.Success) {
		t.Fatalf("nowd DWA = %v, err = %v", dwa, err)
	}

	// 3. Rejection, invalid configs, and panics all return CEA 5012, close the
	//    connection, and never invoke OnHandshake.
	for _, host := range []string{
		"reject.example.net",
		"invalid-interval.example.net",
		"invalid-stream.example.net",
		"panic.example.net",
	} {
		t.Run(host, func(t *testing.T) {
			c, err := net.Dial("tcp", srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := selectorCER(t, d, host, 1).WriteTo(c); err != nil {
				t.Fatal(err)
			}
			ans, err := diam.ReadMessage(c, d)
			if err != nil || !testResultCode(ans, diam.UnableToComply) {
				t.Fatalf("%s: CEA = %v, err = %v, want 5012", host, ans, err)
			}
			if _, err := diam.ReadMessage(c, d); err == nil {
				t.Fatalf("%s: expected server to close connection after 5012 CEA", host)
			} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatalf("%s: timed out instead of observing server close: %v", host, err)
			}
			if _, ok := handshakes.Load(host); ok {
				t.Fatalf("%s: OnHandshake ran despite rejected SelectWatchdog", host)
			}
		})
	}

	// 4. Server remains healthy after a panicking selector.
	afterConn, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = afterConn.Close() }()
	_ = afterConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := selectorCER(t, d, "healthy.example.net", 2).WriteTo(afterConn); err != nil {
		t.Fatal(err)
	}
	cea, err = diam.ReadMessage(afterConn, d)
	if err != nil || !testResultCode(cea, diam.Success) {
		t.Fatalf("healthy peer after panic CEA = %v, err = %v", cea, err)
	}
}

func TestSelectWatchdogReEvaluatedOnAcceptedRenewal(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	cfg := &Settings{
		OriginHost:       "server.example.net",
		OriginRealm:      "example.net",
		VendorID:         13,
		ProductName:      "renewal-srv",
		OriginStateID:    1,
		FirmwareRevision: 1,
		HostIPAddresses:  []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:             d,
		EnableWatchdog:   true,
		WatchdogInterval: 20 * time.Millisecond,
		watchdogTiming:   &watchdogTiming{floor: 10 * time.Millisecond, jitter: 0},
	}
	var calls atomic.Int32
	cfg.SelectWatchdog = func(peer WatchdogPeer, base WatchdogConfig) (WatchdogConfig, error) {
		n := calls.Add(1)
		if n == 1 {
			return WatchdogConfig{Enabled: true, Interval: 20 * time.Millisecond}, nil
		}
		// Second generation disables watchdog!
		return WatchdogConfig{Enabled: false}, nil
	}
	machine := mustNewStateMachine(t, cfg, d)
	srv := diamtest.NewUnstartedServer(machine, d)
	srv.Config.RenewAcceptedCER = true
	srv.Start()
	defer srv.Close()

	c, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	// Generation 1: watchdog enabled -> receives DWR.
	if _, err := selectorCER(t, d, "peer.example.net", 1).WriteTo(c); err != nil {
		t.Fatal(err)
	}
	cea1, err := diam.ReadMessage(c, d)
	if err != nil || !testResultCode(cea1, diam.Success) {
		t.Fatalf("gen1 CEA = %v, err = %v", cea1, err)
	}
	dwr, err := diam.ReadMessage(c, d)
	if err != nil || dwr.Header.CommandCode != diam.DeviceWatchdog {
		t.Fatalf("gen1 did not receive DWR: %v, %v", dwr, err)
	}

	// Generation 2 (accepted CER renewal): SelectWatchdog disables watchdog.
	if _, err := selectorCER(t, d, "peer.example.net", 2).WriteTo(c); err != nil {
		t.Fatal(err)
	}
	cea2, err := diam.ReadMessage(c, d)
	if err != nil || !testResultCode(cea2, diam.Success) {
		t.Fatalf("gen2 CEA = %v, err = %v", cea2, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("SelectWatchdog calls = %d, want 2", calls.Load())
	}
	_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if unexpected, err := diam.ReadMessage(c, d); err == nil {
		t.Fatalf("gen2 unexpectedly sent message after watchdog disabled: %+v", unexpected.Header)
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("gen2 closed instead of staying open without watchdog: %v", err)
	}
	// Confirm gen2 connection remains healthy and answers peer DWR.
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	gen2DWR := diam.NewRequest(diam.DeviceWatchdog, 0, d)
	gen2DWR.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example.net")))
	gen2DWR.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	if _, err := gen2DWR.WriteTo(c); err != nil {
		t.Fatalf("gen2 DWR write failed: %v", err)
	}
	if gen2DWA, err := diam.ReadMessage(c, d); err != nil || !testResultCode(gen2DWA, diam.Success) {
		t.Fatalf("gen2 DWA = %v, err = %v", gen2DWA, err)
	}
}

type boundedStreamHandshakeConn struct {
	*handshakeConn
	outStreams uint16
}

func (c *boundedStreamHandshakeConn) OutboundStreams() uint16 { return c.outStreams }

func TestSelectWatchdogRejectsOutOfRangeSCTPStream(t *testing.T) {
	d := newSMTestDictionary(creditcontrol.Dictionary())
	cfg := &Settings{
		OriginHost:      "server.example.net",
		OriginRealm:     "example.net",
		VendorID:        13,
		ProductName:     "sctp-stream-test",
		HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:            d,
		watchdogTiming:  &watchdogTiming{floor: 10 * time.Millisecond, jitter: 0},
		SelectWatchdog: func(peer WatchdogPeer, base WatchdogConfig) (WatchdogConfig, error) {
			return WatchdogConfig{Enabled: true, Interval: 20 * time.Millisecond, Stream: 4}, nil
		},
	}
	machine := mustNewStateMachine(t, cfg, d)
	c := &boundedStreamHandshakeConn{handshakeConn: newHandshakeConn(), outStreams: 4}
	machine.ServeDIAM(c, selectorCER(t, d, "peer.example.net", 1))
	raw := <-c.writes
	ans, err := diam.ReadMessage(newBytesReader(raw), d)
	if err != nil || !testResultCode(ans, diam.UnableToComply) {
		t.Fatalf("out-of-range SCTP stream CEA = %v, err = %v, want 5012", ans, err)
	}
	if !c.Closed() {
		t.Fatal("connection not closed after out-of-range SCTP stream rejection")
	}
}

func newBytesReader(b []byte) *bytesReader { return &bytesReader{b: b} }

type bytesReader struct{ b []byte }

func (r *bytesReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, errors.New("EOF")
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}
