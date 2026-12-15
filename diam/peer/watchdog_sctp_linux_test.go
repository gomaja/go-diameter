//go:build linux && !386

package peer

import (
	"context"
	"errors"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"
	"github.com/gomaja/go-diameter/diam/internal/logtest"
	"github.com/gomaja/go-diameter/diam/sm"
	"github.com/gomaja/go-diameter/diam/sm/smparser"
)

func sctpAvailable(t *testing.T) {
	t.Helper()
	ln, err := diam.MultistreamListen("sctp4", "127.0.0.1:0")
	if err != nil {
		if errors.Is(err, syscall.EPROTONOSUPPORT) || errors.Is(err, syscall.EAFNOSUPPORT) ||
			errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EOPNOTSUPP) ||
			errors.Is(err, syscall.ENOPROTOOPT) {
			t.Skipf("SCTP unavailable on this kernel: %v", err)
		}
		t.Fatalf("unexpected SCTP listener failure: %v", err)
	}
	_ = ln.Close()
}

// TestManagerPeerWatchdogStreamSCTPLinux verifies that PeerWatchdogConfig.Stream
// sends DWR probes on the exact negotiated SCTP outbound stream and rejects an
// out-of-range stream cleanly with 5012 DIAMETER_UNABLE_TO_COMPLY before opening.
func TestManagerPeerWatchdogStreamSCTPLinux(t *testing.T) {
	sctpAvailable(t)
	testDict := newTestDictionary(creditcontrol.Dictionary())

	t.Run("configured-stream-delivers-dwr", func(t *testing.T) {
		m, err := New(Config{
			Logger:         logtest.New().Logger(),
			Settings:       testSettings("server.example.net", testDict),
			Timers:         Timers{TwInit: 50 * time.Millisecond},
			watchdogTiming: &watchdogTiming{floor: 10 * time.Millisecond, jitter: 0},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.AddPeer(PeerConfig{
			Host:            "client.example.net",
			NoAutoReconnect: true,
			Watchdog:        &PeerWatchdogConfig{Interval: 40 * time.Millisecond, Stream: 2},
		}); err != nil {
			t.Fatal(err)
		}
		srv := &diam.Server{
			Network:    "sctp4",
			Addr:       "127.0.0.1:0",
			Dict:       testDict,
			SCTPConfig: &diam.SCTPConfig{InboundStreams: 4, OutboundStreams: 4},
		}
		if err := m.BindServer(srv); err != nil {
			t.Fatal(err)
		}
		ln, err := diam.MultistreamListen("sctp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		go func() { _ = srv.Serve(ln) }()
		defer closeManager(t, m, srv)

		dwrStream := make(chan uint, 1)
		cliSM, err := sm.New(&sm.Settings{
			OriginHost:      "client.example.net",
			OriginRealm:     "example.net",
			VendorID:        13,
			ProductName:     "sctp-client",
			HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
			Dict:            testDict,
			AuthApplicationID: []*diam.AVP{
				diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)),
			},
			OnDWR: func(_ diam.Conn, msg *diam.Message) {
				select {
				case dwrStream <- msg.MessageStream():
				default:
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		cli := &sm.Client{
			Dict:       testDict,
			Handler:    cliSM,
			SCTPConfig: &diam.SCTPConfig{InboundStreams: 4, OutboundStreams: 4},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, err := cli.DialContext(ctx, "sctp4", ln.Addr().String(), nil)
		if err != nil {
			t.Fatalf("DialContext sctp4: %v", err)
		}
		defer c.Close()

		select {
		case got := <-dwrStream:
			if got != 2 {
				t.Fatalf("DWR arrived on SCTP stream %d, want 2", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for DWR on SCTP stream 2")
		}
	})

	t.Run("out-of-range-stream-rejects-cer-5012", func(t *testing.T) {
		m, err := New(Config{
			Logger:         logtest.New().Logger(),
			Settings:       testSettings("server.example.net", testDict),
			Timers:         Timers{TwInit: 50 * time.Millisecond},
			watchdogTiming: &watchdogTiming{floor: 10 * time.Millisecond, jitter: 0},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.AddPeer(PeerConfig{
			Host:            "client.example.net",
			NoAutoReconnect: true,
			Watchdog:        &PeerWatchdogConfig{Interval: 40 * time.Millisecond, Stream: 4},
		}); err != nil {
			t.Fatal(err)
		}
		srv := &diam.Server{
			Network:    "sctp4",
			Addr:       "127.0.0.1:0",
			Dict:       testDict,
			SCTPConfig: &diam.SCTPConfig{InboundStreams: 4, OutboundStreams: 4},
		}
		if err := m.BindServer(srv); err != nil {
			t.Fatal(err)
		}
		ln, err := diam.MultistreamListen("sctp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		go func() { _ = srv.Serve(ln) }()
		defer closeManager(t, m, srv)

		cliSM, err := sm.New(&sm.Settings{
			OriginHost:      "client.example.net",
			OriginRealm:     "example.net",
			VendorID:        13,
			ProductName:     "sctp-client",
			HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
			Dict:            testDict,
			AuthApplicationID: []*diam.AVP{
				diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		cli := &sm.Client{
			Dict:       testDict,
			Handler:    cliSM,
			SCTPConfig: &diam.SCTPConfig{InboundStreams: 4, OutboundStreams: 4},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, err := cli.DialContext(ctx, "sctp4", ln.Addr().String(), nil)
		if err == nil {
			c.Close()
			t.Fatal("expected CER 5012 rejection for out-of-range SCTP Watchdog.Stream")
		}
		var failed *smparser.ErrFailedResultCode
		if !errors.As(err, &failed) || failed.ResultCode != diam.UnableToComply {
			t.Fatalf("DialContext err = %v, want *smparser.ErrFailedResultCode(5012)", err)
		}
		if snap := m.Peers()[0]; snap.Eligible || snap.State == ROpen {
			t.Fatalf("rejected peer became open: %+v", snap)
		}
	})
}
