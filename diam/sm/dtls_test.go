package sm

import (
	"bytes"
	"errors"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
)

type dtlsHandshakeConn struct {
	*handshakeConn
	rt *diam.Runtime
}

func (c *dtlsHandshakeConn) Runtime() *diam.Runtime  { return c.rt }
func (*dtlsHandshakeConn) Transport() diam.Transport { return diam.DTLSOverSCTP }
func (*dtlsHandshakeConn) Streams() diam.StreamInfo  { return diam.StreamInfo{Inbound: 4, Outbound: 4} }
func (*dtlsHandshakeConn) Security() diam.SecurityState {
	return diam.SecurityState{Kind: diam.SecurityDTLS, HandshakeComplete: true, MutualAuth: true, PeerVerified: true, SCTPAuthActive: true}
}

type dtlsNotifyingConn struct {
	*dtlsHandshakeConn
	done chan struct{}
}

func (c *dtlsNotifyingConn) CloseNotify() <-chan struct{} { return c.done }

func hasDTLSCapability(m *diam.Message) bool {
	a, err := m.FindAVP(avp.InbandSecurityID, 0)
	return err == nil && a.Data == datatype.Unsigned32(1)
}

func TestDTLSCapabilitiesAndRetirement(t *testing.T) {
	cli := newLivenessClient(t)
	cli.RetransmitInterval = time.Minute
	cli.WatchdogStream = 4
	c := &dtlsHandshakeConn{handshakeConn: newHandshakeConn()}
	cfg := cli.capabilitySettings([]datatype.Address{localhostAddress})
	if _, _, err := cli.newCore(c, cfg); !errors.Is(err, diam.ErrInvalidStream) {
		t.Fatal(err)
	}
	cli.WatchdogStream = 3
	state, batch, err := cli.newCore(c, cfg)
	if err != nil {
		t.Fatal(err)
	}
	state.run(batch)
	state.finishInitialCERWrite()
	cer, err := diam.ReadMessage(bytes.NewReader(<-c.writes), cli.Dict)
	if err != nil {
		t.Fatal(err)
	}
	if !hasDTLSCapability(cer) {
		t.Error("missing DTLS capability in CER")
	}
	if err := cli.Handler.HandleRetire(c, diam.DTLSAssociationRestart); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-state.handshake:
		if !errors.Is(err, diam.ErrDTLSAssociationRestart) {
			t.Errorf("handshake error = %v", err)
		}
	default:
		t.Fatal("retirement left client waiting for CEA")
	}
	if state.phase() != protocol.Retired || state.snapshot().Timer(protocol.HandshakeTimer).Token != 0 {
		t.Fatal("CER retry survived retirement")
	}

	server := mustNewStateMachine(t, cloneTestSettings(serverSettings, cli.Dict), cli.Dict)
	remote := &dtlsNotifyingConn{&dtlsHandshakeConn{handshakeConn: newHandshakeConn()}, make(chan struct{})}
	defer close(remote.done)
	defer server.HandleAccept(remote)()
	server.ServeDIAM(remote, cer)
	cea, err := diam.ReadMessage(bytes.NewReader(<-remote.writes), cli.Dict)
	if err != nil || protocolAnswerCode(cea) != diam.Success || !hasDTLSCapability(cea) {
		t.Fatalf("CEA = %v, %v", cea, err)
	}
	if server.CanRenewAcceptedCER(remote) {
		t.Fatal("DTLS eligible for in-place renewal")
	}
	if _, ok := server.BeginAcceptedCERRenewal(remote); ok {
		t.Fatal("DTLS renewal claimed")
	}
	done, err := server.BeginDisconnect(remote, DisconnectRebooting, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	<-remote.writes
	if err := server.HandleRetire(remote, diam.DTLSAssociationRestart); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrDisconnectClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("disconnect waiter stranded")
	}
}

func TestDTLSRetirementReleasesHeldInput(t *testing.T) {
	rt, err := diam.NewRuntime(diam.ServerLimits{}, diam.Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	cfg := newAcceptedWatchdogSettings()
	cfg.EnableWatchdog = false
	sm := mustNewStateMachine(t, &cfg)
	c := &dtlsHandshakeConn{newHandshakeConn(), rt}
	defer sm.HandleAccept(c)()
	s := primeAcceptedTestCore(t, sm, c)
	sm.ServeDIAM(c, diam.NewRequest(272, 4, c.Dictionary()))
	if len(s.held) != 1 || rt.Stats().QueuedBytes == 0 {
		t.Fatal("input not held")
	}
	if err := sm.HandleRetire(c, diam.DTLSAssociationRestart); err != nil {
		t.Fatal(err)
	}
	if len(s.held) != 0 || s.heldBytes != 0 || rt.Stats().QueuedBytes != 0 {
		t.Fatal("retired generation retained input")
	}
}

func TestDTLSUnsupportedPlatform(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("native transport")
	}
	ep, err := diam.NewDTLSSCTP(diam.Address{Host: "127.0.0.1"}, diam.SCTPOptions{}, diam.DTLSSCTPConfig{X509: endpointCredentials(t)})
	if err != nil {
		t.Fatal(err)
	}
	cli := newLivenessClient(t)
	if c, err := cli.DialEndpoint(t.Context(), ep); c != nil || !errors.Is(err, diam.ErrUnsupportedPlatform) {
		t.Fatal(c, err)
	}
	raw, other := net.Pipe()
	defer func() { _ = other.Close() }()
	if c, err := cli.AdoptConn(t.Context(), raw, ep); c != nil || !errors.Is(err, diam.ErrUnsupportedPlatform) {
		t.Fatal(c, err)
	}
	if _, err := other.Write([]byte{1}); err == nil {
		t.Fatal("adopted socket leaked")
	}
}
