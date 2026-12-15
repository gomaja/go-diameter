//go:build linux && !386

package sm

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/diamtest"
	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"
	"github.com/gomaja/go-diameter/diam/sm/smparser"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

// TestAcceptedWatchdogSCTPStreamValidationLinux verifies real Linux SCTP
// association stream negotiation against both Settings.SelectWatchdog and
// default accepted Settings.WatchdogStream (RFC 9260 §5.1.1, §6.5).
func TestAcceptedWatchdogSCTPStreamValidationLinux(t *testing.T) {
	requireSCTP(t)
	d := newSMTestDictionary(creditcontrol.Dictionary())

	t.Run("selector valid stream transmits DWR on selected stream", func(t *testing.T) {
		cfg := &Settings{
			OriginHost:       "sctp-srv.example.net",
			OriginRealm:      "example.net",
			VendorID:         13,
			ProductName:      "sctp-selector",
			HostIPAddresses:  []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
			Dict:             d,
			EnableWatchdog:   true,
			WatchdogInterval: 20 * time.Millisecond,
			watchdogTiming:   &watchdogTiming{floor: 10 * time.Millisecond},
			SelectWatchdog: func(peer WatchdogPeer, base WatchdogConfig) (WatchdogConfig, error) {
				return WatchdogConfig{Enabled: true, Interval: 20 * time.Millisecond, Stream: 2}, nil
			},
		}
		machine := mustNewStateMachine(t, cfg, d)
		srv := diamtest.NewUnstartedServerNetwork("sctp", machine, d)
		srv.Start()
		defer srv.Close()

		dwrStream := make(chan uint, 1)
		cliSM := mustNewStateMachine(t, &Settings{
			OriginHost:      "sctp-cli.example.net",
			OriginRealm:     "example.net",
			VendorID:        13,
			ProductName:     "sctp-cli",
			HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
			Dict:            d,
			OnDWR: func(_ diam.Conn, m *diam.Message) {
				select {
				case dwrStream <- m.MessageStream():
				default:
				}
			},
		}, d)
		cli := &Client{
			Dict:       d,
			Handler:    cliSM,
			SCTPConfig: &diam.SCTPConfig{InboundStreams: 4, OutboundStreams: 4},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, err := cli.DialContext(ctx, "sctp", srv.Addr, nil)
		if err != nil {
			t.Fatalf("DialContext sctp: %v", err)
		}
		defer c.Close()

		select {
		case got := <-dwrStream:
			if got != 2 {
				t.Fatalf("DWR arrived on SCTP stream %d, want 2", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for DWR on selected SCTP stream 2")
		}
	})

	for _, withSelector := range []bool{false, true} {
		name := "default WatchdogStream out of range rejects CER"
		if withSelector {
			name = "selector WatchdogStream out of range rejects CER"
		}
		t.Run(name, func(t *testing.T) {
			var handshakes atomic.Int32
			cfg := &Settings{
				OriginHost:       "sctp-srv.example.net",
				OriginRealm:      "example.net",
				VendorID:         13,
				ProductName:      "sctp-reject",
				HostIPAddresses:  []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
				Dict:             d,
				EnableWatchdog:   true,
				WatchdogInterval: 20 * time.Millisecond,
				WatchdogStream:   4, // out of range for 4 negotiated streams (0..3)
				watchdogTiming:   &watchdogTiming{floor: 10 * time.Millisecond},
				OnHandshake:      func(diam.Conn, *smpeer.Metadata) { handshakes.Add(1) },
			}
			if withSelector {
				cfg.WatchdogStream = 0
				cfg.SelectWatchdog = func(peer WatchdogPeer, base WatchdogConfig) (WatchdogConfig, error) {
					return WatchdogConfig{Enabled: true, Interval: 20 * time.Millisecond, Stream: 4}, nil
				}
			}
			machine := mustNewStateMachine(t, cfg, d)
			srv := diamtest.NewUnstartedServerNetwork("sctp", machine, d)
			srv.Start()
			defer srv.Close()

			cliSM := mustNewStateMachine(t, &Settings{
				OriginHost:      "sctp-cli.example.net",
				OriginRealm:     "example.net",
				VendorID:        13,
				ProductName:     "sctp-cli",
				HostIPAddresses: []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
				Dict:            d,
				AuthApplicationID: []*diam.AVP{
					diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)),
				},
			}, d)
			cli := &Client{
				Dict:       d,
				Handler:    cliSM,
				SCTPConfig: &diam.SCTPConfig{InboundStreams: 4, OutboundStreams: 4},
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, err := cli.DialContext(ctx, "sctp", srv.Addr, nil)
			if err == nil {
				c.Close()
				t.Fatal("expected CER rejection 5012 for out-of-range SCTP WatchdogStream")
			}
			var failed *smparser.ErrFailedResultCode
			if !errors.As(err, &failed) || failed.ResultCode != diam.UnableToComply {
				t.Fatalf("DialContext err = %v, want *smparser.ErrFailedResultCode(%d)", err, diam.UnableToComply)
			}
			if got := handshakes.Load(); got != 0 {
				t.Fatalf("OnHandshake fired %d times on rejected out-of-range SCTP stream", got)
			}
		})
	}
}
