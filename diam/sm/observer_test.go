package sm

import (
	"net"
	"slices"
	"testing"
	"testing/synctest"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"
)

func TestObserverAcceptedCapabilities(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := newSMTestDictionary(creditcontrol.Dictionary())
		cfg := testMessageErrorSettings(d)
		cfg.AcctApplicationID = []*diam.AVP{diam.NewAVP(avp.AcctApplicationID, avp.Mbit, 0, datatype.Unsigned32(1001))}
		cfg.HostIPAddresses = []datatype.Address{localhostAddress}
		sm := mustNewStateMachine(t, cfg, d)
		var kinds []diam.EventKind
		srv := &diam.Server{Handler: sm, Dict: d, Observer: diam.ObserverFunc(func(e diam.Event) {
			if e.Layer == diam.LayerProtocol {
				kinds = append(kinds, e.Kind)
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
		if _, err = regressionCER(t, d, 1001).WriteTo(b); err != nil {
			t.Fatal(err)
		}
		if _, err = diam.ReadMessage(b, d); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if !slices.Equal(kinds, []diam.EventKind{diam.EventCapabilitiesStarted, diam.EventCapabilitiesCompleted}) {
			t.Fatal(kinds)
		}
	})
}
