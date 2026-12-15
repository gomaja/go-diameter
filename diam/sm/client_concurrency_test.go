package sm_test

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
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
	"github.com/gomaja/go-diameter/diam/sm"
)

func concurrencyTestDict(t *testing.T) *dict.Parser {
	t.Helper()
	d, err := dict.New(dict.Base(), creditcontrol.Dictionary())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func concurrencySettings(host string, d *dict.Parser) *sm.Settings {
	return &sm.Settings{
		OriginHost:       datatype.DiameterIdentity(host),
		OriginRealm:      datatype.DiameterIdentity("example.net"),
		VendorID:         13,
		ProductName:      "concurrency-test",
		OriginStateID:    1,
		FirmwareRevision: 1,
		HostIPAddresses:  []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		Dict:             d,
	}
}

func TestClientMaxConcurrentHandlersModes(t *testing.T) {
	for _, tc := range []struct {
		name        string
		concurrency int
		wantMax     int32
	}{
		{"sequential", 0, 1},
		{"bounded-1", 1, 1},
		{"bounded-2", 2, 2},
		{"bounded-64", 64, 4},
		{"unbounded", -1, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := concurrencyTestDict(t)
			srvSM, err := sm.New(concurrencySettings("server.example.net", d))
			if err != nil {
				t.Fatal(err)
			}
			accepted := make(chan diam.Conn, 1)
			srv := diamtest.NewUnstartedServer(srvSM, d)
			srv.Config.MaxConcurrentHandlers = 8
			srv.Config.OnNewConnection = func(c diam.Conn) { accepted <- c }
			srv.Start()
			defer srv.Close()

			cliSM, err := sm.New(concurrencySettings("client.example.net", d))
			if err != nil {
				t.Fatal(err)
			}
			var active, peak atomic.Int32
			entered := make(chan struct{}, 8)
			release := make(chan struct{})
			var done sync.WaitGroup
			done.Add(4)
			cliSM.HandleIdx(diam.CommandIndex{AppID: 4, Code: 0xee01, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
				defer done.Done()
				cur := active.Add(1)
				for {
					p := peak.Load()
					if cur <= p || peak.CompareAndSwap(p, cur) {
						break
					}
				}
				entered <- struct{}{}
				<-release
				active.Add(-1)
				_, _ = m.Answer(diam.Success).WriteTo(c)
			}))

			cli := &sm.Client{
				Dict:                  d,
				Handler:               cliSM,
				MaxConcurrentHandlers: tc.concurrency,
			}
			conn, err := cli.Dial(srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			peerConn := <-accepted

			for i := range 4 {
				req := diam.NewMessage(0xee01, diam.RequestFlag, 4, uint32(100+i), uint32(200+i), d)
				if _, err := req.WriteTo(peerConn); err != nil {
					t.Fatal(err)
				}
			}
			// Wait until the expected parallel slots fill up.
			for range tc.wantMax {
				select {
				case <-entered:
				case <-time.After(5 * time.Second):
					t.Fatalf("concurrency=%d: expected %d concurrent handlers, peak=%d", tc.concurrency, tc.wantMax, peak.Load())
				}
			}
			// Brief pause to prove bounded modes do not exceed wantMax.
			time.Sleep(30 * time.Millisecond)
			if got := peak.Load(); got != tc.wantMax {
				close(release)
				t.Fatalf("concurrency=%d: peak active handlers = %d, want %d", tc.concurrency, got, tc.wantMax)
			}
			close(release)
			done.Wait()
		})
	}
}

func TestProtocolControlPriorityPreventsStarvation(t *testing.T) {
	for _, side := range []string{"client", "server"} {
		for _, limit := range []int{1, 2} {
			t.Run(fmt.Sprintf("%s/limit=%d", side, limit), func(t *testing.T) {
				d := concurrencyTestDict(t)
				srvSM, err := sm.New(concurrencySettings("server.example.net", d))
				if err != nil {
					t.Fatal(err)
				}
				cliSM, err := sm.New(concurrencySettings("client.example.net", d))
				if err != nil {
					t.Fatal(err)
				}

				saturated := make(chan struct{}, limit)
				release := make(chan struct{})
				var releaseOnce sync.Once
				unblock := func() { releaseOnce.Do(func() { close(release) }) }
				defer unblock()

				blockedHandler := diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
					saturated <- struct{}{}
					<-release
					_, _ = m.Answer(diam.Success).WriteTo(c)
				})
				answerCh := make(chan *diam.Message, 1)
				answerHandler := diam.HandlerFunc(func(_ diam.Conn, m *diam.Message) {
					answerCh <- m
				})
				dwrSeen := make(chan struct{}, 2)

				if side == "client" {
					cliSM.HandleIdx(diam.CommandIndex{AppID: 4, Code: 0xee10, Request: true}, blockedHandler)
					cliSM.HandleIdx(diam.CommandIndex{AppID: 4, Code: 0xee11, Request: false}, answerHandler)
					cliSM.Settings().OnDWR = func(diam.Conn, *diam.Message) { dwrSeen <- struct{}{} }
					srvSM.HandleIdx(diam.CommandIndex{AppID: 4, Code: 0xee11, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
						_, _ = m.Answer(diam.Success).WriteTo(c)
					}))
				} else {
					srvSM.HandleIdx(diam.CommandIndex{AppID: 4, Code: 0xee10, Request: true}, blockedHandler)
					srvSM.HandleIdx(diam.CommandIndex{AppID: 4, Code: 0xee11, Request: false}, answerHandler)
					srvSM.Settings().OnDWR = func(diam.Conn, *diam.Message) { dwrSeen <- struct{}{} }
					cliSM.HandleIdx(diam.CommandIndex{AppID: 4, Code: 0xee11, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
						_, _ = m.Answer(diam.Success).WriteTo(c)
					}))
				}

				accepted := make(chan diam.Conn, 1)
				srv := diamtest.NewUnstartedServer(srvSM, d)
				srv.Config.MaxConcurrentHandlers = limit
				srv.Config.OnNewConnection = func(c diam.Conn) { accepted <- c }
				srv.Start()
				defer srv.Close()

				cli := &sm.Client{
					Dict:                  d,
					Handler:               cliSM,
					MaxConcurrentHandlers: limit,
				}
				cliConn, err := cli.Dial(srv.Addr)
				if err != nil {
					t.Fatal(err)
				}
				defer cliConn.Close()
				srvConn := <-accepted

				senderConn, targetConn, targetSM := srvConn, cliConn, cliSM
				senderHost := datatype.DiameterIdentity("server.example.net")
				if side == "server" {
					senderConn, targetConn, targetSM = cliConn, srvConn, srvSM
					senderHost = datatype.DiameterIdentity("client.example.net")
				}

				// 1. Saturate ALL application handler slots on target.
				for i := range limit {
					req := diam.NewMessage(0xee10, diam.RequestFlag, 4, uint32(1000+i), uint32(2000+i), d)
					if _, err := req.WriteTo(senderConn); err != nil {
						t.Fatal(err)
					}
				}
				for range limit {
					select {
					case <-saturated:
					case <-time.After(5 * time.Second):
						t.Fatal("failed to saturate application handler slots")
					}
				}

				// 2. While every application slot is blocked, target originates an
				//    outbound request and MUST receive its matching answer without
				//    being starved behind the blocked application workers.
				outReq := diam.NewRequest(0xee11, 4, d)
				if _, err := outReq.WriteTo(targetConn); err != nil {
					t.Fatal(err)
				}
				select {
				case ans := <-answerCh:
					if ans.Header.HopByHopID != outReq.Header.HopByHopID {
						t.Fatalf("matched wrong answer hop=%d want=%d", ans.Header.HopByHopID, outReq.Header.HopByHopID)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("pending answer starved while application slots were saturated")
				}

				// 3. Peer sends DWR while application slots are still blocked;
				//    target MUST process DWR and return DWA immediately.
				dwr := diam.NewRequest(diam.DeviceWatchdog, 0, d)
				_, _ = dwr.NewAVP(avp.OriginHost, avp.Mbit, 0, senderHost)
				_, _ = dwr.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net"))
				if _, err := dwr.WriteTo(senderConn); err != nil {
					t.Fatal(err)
				}
				select {
				case <-dwrSeen:
				case <-time.After(5 * time.Second):
					t.Fatal("DWR starved while application slots were saturated")
				}

				// 4. Target initiates Disconnect while application slots are still
				//    blocked; DPR/DPA MUST complete promptly without waiting for
				//    unblock. Because sender still has unanswered 0xee10 requests
				//    in flight, RFC 6733 §5.4 causes sender to answer DPA 5012.
				disconnectErr := make(chan error, 1)
				go func() {
					disconnectErr <- targetSM.Disconnect(targetConn, sm.DisconnectBusy, 5*time.Second)
				}()
				select {
				case err := <-disconnectErr:
					if err == nil || !strings.Contains(err.Error(), "DPA Result-Code 5012") {
						t.Fatalf("Disconnect under application saturation = %v, want DPA Result-Code 5012", err)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("Disconnect/DPA starved while application slots were saturated")
				}
				unblock()
			})
		}
	}
}

func TestBeginDisconnectSafeFromSequentialHandler(t *testing.T) {
	d := concurrencyTestDict(t)
	srvSM, err := sm.New(concurrencySettings("server.example.net", d))
	if err != nil {
		t.Fatal(err)
	}
	cliSM, err := sm.New(concurrencySettings("client.example.net", d))
	if err != nil {
		t.Fatal(err)
	}
	disconnectResult := make(chan (<-chan error), 1)
	cliSM.HandleIdx(diam.CommandIndex{AppID: 4, Code: 0xee20, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		if _, err := m.Answer(diam.Success).WriteTo(c); err != nil {
			t.Errorf("answer write failed: %v", err)
			return
		}
		ch, err := cliSM.BeginDisconnect(c, sm.DisconnectRebooting, 5*time.Second)
		if err != nil {
			t.Errorf("BeginDisconnect returned error: %v", err)
			return
		}
		// Sequential handler returns immediately without blocking on ch.
		disconnectResult <- ch
	}))

	accepted := make(chan diam.Conn, 1)
	srv := diamtest.NewUnstartedServer(srvSM, d)
	srv.Config.OnNewConnection = func(c diam.Conn) { accepted <- c }
	srv.Start()
	defer srv.Close()

	cli := &sm.Client{
		Dict:                  d,
		Handler:               cliSM,
		MaxConcurrentHandlers: 0, // sequential!
	}
	cliConn, err := cli.Dial(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer cliConn.Close()
	srvConn := <-accepted

	req := diam.NewRequest(0xee20, 4, d)
	if _, err := req.WriteTo(srvConn); err != nil {
		t.Fatal(err)
	}
	var ch <-chan error
	select {
	case ch = <-disconnectResult:
	case <-time.After(5 * time.Second):
		t.Fatal("sequential handler did not initiate BeginDisconnect")
	}
	select {
	case err := <-ch:
		if err != nil {
			t.Fatalf("BeginDisconnect completed with error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("BeginDisconnect deadlocked or timed out on sequential connection")
	}
	if !cliConn.Closed() {
		t.Fatal("connection not closed after BeginDisconnect completed")
	}
}

func TestClientConfigValidation(t *testing.T) {
	d := concurrencyTestDict(t)
	cliSM, err := sm.New(concurrencySettings("client.example.net", d))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		client  *sm.Client
		wantErr string
	}{
		{
			name:    "negative retransmit interval",
			client:  &sm.Client{Dict: d, Handler: cliSM, RetransmitInterval: -time.Second},
			wantErr: "RetransmitInterval",
		},
		{
			name:    "invalid InbandSecurityID",
			client:  &sm.Client{Dict: d, Handler: cliSM, InbandSecurityID: 2},
			wantErr: "InbandSecurityID",
		},
		{
			name:    "WatchdogStream exceeds uint16",
			client:  &sm.Client{Dict: d, Handler: cliSM, WatchdogStream: math.MaxUint16 + 1},
			wantErr: "exceeds SCTP maximum",
		},
		{
			name: "Watchdog struct below minimum",
			client: &sm.Client{
				Dict:     d,
				Handler:  cliSM,
				Watchdog: &sm.WatchdogConfig{Enabled: true, Interval: time.Second},
			},
			wantErr: "below RFC 3539",
		},
		{
			name: "Watchdog struct negative write timeout",
			client: &sm.Client{
				Dict:     d,
				Handler:  cliSM,
				Watchdog: &sm.WatchdogConfig{Enabled: true, Interval: 6 * time.Second, WriteTimeout: -time.Millisecond},
			},
			wantErr: "negative watchdog write timeout",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.client.Dial("127.0.0.1:1")
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Dial() err = %v, want substring %q", err, tc.wantErr)
			}
			if errors.Is(err, sm.ErrMissingStateMachine) {
				t.Fatalf("unexpected ErrMissingStateMachine")
			}
		})
	}
}
