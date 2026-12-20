package sm

import (
	"testing"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
)

func TestRuntimeHeldBounds(t *testing.T) {
	for _, tc := range []struct {
		count int
		size  uint32
	}{{64, 20}, {2, 2 << 20}} {
		s := &acceptedHandshake{}
		m := diam.NewRequest(diam.DeviceWatchdog, 0, nil)
		m.Header.MessageLength = tc.size
		hold := func() []protocol.Effect {
			var release bool
			return s.prepareLocked([]protocol.Effect{{Kind: protocol.Hold, Input: &protocol.Input{Message: m}}}, &release)
		}
		for range tc.count {
			if _, ok := s.reserveHeld(m); !ok {
				t.Fatal("premature refusal")
			}
			if len(hold()) != 0 {
				t.Fatal("premature close")
			}
		}
		if _, ok := s.reserveHeld(m); ok {
			t.Fatal("accepted over budget")
		}
		if effects := hold(); len(effects) != 1 || effects[0].Kind != protocol.Close || len(s.held) != tc.count {
			t.Fatal(effects)
		}
		s.clearHeld()
		if len(s.held) != 0 || s.heldBytes != 0 {
			t.Fatal("held leak")
		}
	}
}

func TestRuntimeHeldOverflowAbortsAdmission(t *testing.T) {
	for _, tc := range []struct{ count, size int }{{64, 20}, {2, 2 << 20}} {
		cfg := newAcceptedWatchdogSettings()
		cfg.EnableWatchdog = false
		sm := mustNewStateMachine(t, &cfg)
		c := newHandshakeConn()
		s := primeAcceptedTestCore(t, sm, c)
		m := diam.NewRequest(0xfedc, 4, c.Dictionary())
		if tc.size > diam.HeaderLength {
			m.AddAVP(diam.NewAVP(1, 0, 0, datatype.OctetString(make([]byte, tc.size-diam.HeaderLength-8))))
		}
		for range tc.count {
			sm.ServeDIAM(c, m)
		}
		s.mu.Lock()
		count, size := len(s.held), s.heldBytes
		s.mu.Unlock()
		if count != tc.count || size != int64(tc.count*tc.size) {
			t.Fatalf("held %d messages, %d bytes", count, size)
		}
		sm.ServeDIAM(c, m)
		if !c.Closed() || s.phase() != protocol.Closed {
			t.Fatal("overflow left admission open")
		}
		s.mu.Lock()
		count, size = len(s.held), s.heldBytes
		s.mu.Unlock()
		if count != 0 || size != 0 {
			t.Fatal("held data survived abort")
		}
	}
}
