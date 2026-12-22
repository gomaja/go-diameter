package sm

import (
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"
)

func TestObserverAcceptedCapabilities(t *testing.T) {
	for _, tc := range []struct {
		app      uint32
		terminal diam.EventKind
	}{{1001, diam.EventCapabilitiesCompleted}, {1002, diam.EventCapabilitiesFailed}} {
		t.Run(tc.terminal.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := newSMTestDictionary(creditcontrol.Dictionary())
				cfg := testMessageErrorSettings(d)
				cfg.AcctApplicationID = []*diam.AVP{diam.NewAVP(avp.AcctApplicationID, avp.Mbit, 0, datatype.Unsigned32(1001))}
				cfg.HostIPAddresses = []datatype.Address{localhostAddress}
				sm := mustNewStateMachine(t, cfg, d)
				var events []diam.Event
				srv := &diam.Server{Handler: sm, Dict: d, Observer: diam.ObserverFunc(func(e diam.Event) {
					if e.Layer == diam.LayerProtocol {
						events = append(events, e)
					}
				})}
				a, b := net.Pipe()
				defer func() { _ = srv.Close(); _ = b.Close() }()
				c, err := srv.NewConn(a)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				cleanup := sm.HandleAccept(c)
				defer cleanup()
				const elapsed = 123 * time.Millisecond
				time.Sleep(elapsed)
				if _, err = regressionCER(t, d, tc.app).WriteTo(b); err != nil {
					t.Fatal(err)
				}
				if _, err = diam.ReadMessage(b, d); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if len(events) != 2 || events[0].Kind != diam.EventCapabilitiesStarted || events[1].Kind != tc.terminal || events[1].Duration != elapsed {
					t.Fatalf("capabilities events %v, want %s after %v", events, tc.terminal, elapsed)
				}
			})
		})
	}
}
