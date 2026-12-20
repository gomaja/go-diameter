package diamtest

import (
	"testing"

	"github.com/gomaja/go-diameter/diam"
)

func TestStartTLSRejectsSCTPBeforeListen(t *testing.T) {
	for _, network := range []string{"sctp", " SCTP4 ", "sctp6"} {
		t.Run(network, func(t *testing.T) {
			s := NewUnstartedServerNetwork(network, nil, nil)
			defer s.Close()
			if s.Listener != nil {
				t.Fatal("SCTP listener opened before Start")
			}
			defer func() {
				if got := recover(); got != diam.ErrTLSOverSCTPUnsupported {
					t.Fatalf("panic = %v", got)
				}
			}()
			s.StartTLS()
		})
	}
}
