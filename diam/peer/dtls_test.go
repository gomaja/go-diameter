package peer

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"
	"github.com/gomaja/go-diameter/diam/internal/base"
)

func mutualDTLSEndpoint(t *testing.T) Endpoint {
	t.Helper()
	x := diam.X509Config{Identity: diam.CertificateSource{Certificate: renewalScriptCertificate(t)}, TrustRoots: x509.NewCertPool(), ReferenceName: "scripted.example.net"}
	ep, err := diam.NewDTLSSCTP(diam.Address{Host: "127.0.0.1"}, diam.SCTPOptions{}, diam.DTLSSCTPConfig{X509: x})
	if err != nil {
		t.Fatal(err)
	}
	return Endpoint{Endpoint: ep}
}

func TestDTLSNativeDialAndElection(t *testing.T) {
	ep := mutualDTLSEndpoint(t)
	weak, err := diam.NewTLS(ep.Endpoint.Address(), diam.X509Config{Authentication: diam.AllowServerAuthenticationOnly})
	if err != nil {
		t.Fatal(err)
	}
	endpoints := []Endpoint{ep, {Endpoint: weak}, {Network: "tcp", Address: "127.0.0.1:3868"}, {Network: "sctp", Address: "127.0.0.1:3868"}}
	for _, candidate := range endpoints[1:] {
		if candidate.securityLevel() >= securityFloor(endpoints) {
			t.Fatal("weaker endpoint eligible")
		}
	}
	synctest.Test(t, func(t *testing.T) {
		const host = "known.example.net"
		calls := 0
		m, err := New(Config{Settings: testSettings("local.example.net"), Dial: func(context.Context, Endpoint) (net.Conn, error) { calls++; return nil, diam.ErrUnauthorizedPeer }})
		if err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)
		if err := m.AddPeer(PeerConfig{Host: host, Endpoints: endpoints, NoAutoReconnect: true}); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "linux" {
			if err := m.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if calls != 0 {
				t.Errorf("used raw dialer %d times", calls)
			}
		}
		for _, state := range []diam.SecurityState{{}, {Kind: diam.SecurityTLS, HandshakeComplete: true, PeerVerified: true}, {Kind: diam.SecurityTLS, HandshakeComplete: true, MutualAuth: true}} {
			c := &securedPeerConn{newFakeConn(m.dictionary()), state}
			cleanup := m.HandleAccept(c)
			cer, err := base.BuildCER(m.dictionary(), testBase(host))
			if err != nil {
				t.Fatal(err)
			}
			m.ServeDIAM(c, cer)
			synctest.Wait()
			if !c.Closed() || m.Peers()[0].Eligible {
				t.Errorf("admitted weaker inbound peer %+v", state)
			}
			cleanup()
		}
	})
}

func TestDTLSRestartRetiresBothRoles(t *testing.T) {
	for _, state := range []PeerState{IOpen, ROpen} {
		t.Run(string(state), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, a, i, r, _ := renewalCompositionActor(t, state, "local.example.net", state == ROpen, state == ROpen, state == IOpen)
				s := i
				if state == ROpen {
					s = r
				}
				s.security = diam.SecurityState{Kind: diam.SecurityDTLS, HandshakeComplete: true, MutualAuth: true, PeerVerified: true}
				if m.CanRenewAcceptedCER(s.c) {
					t.Error("allowed in-place DTLS renewal")
				}
				if err := m.HandleRetire(s.c, diam.DTLSAssociationRestart); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if a.active != nil || a.snapshot().State != Closed || a.snapshot().Eligible || !s.isRetired() || !s.c.Closed() || m.getSession(s.c) != nil || m.retiredSessions[s.c] != nil {
					t.Errorf("stale DTLS session after retirement: %+v", a.snapshot())
				}
			})
		})
	}
}

func dtlsRequest(size int) *diam.Message {
	msg := outboundRequest("", "example.net")
	msg.AddAVP(diam.NewAVP(avp.UserName, 0, 0, datatype.UTF8String(make([]byte, size-msg.Len()-8))))
	return msg
}

func TestDTLSFailoverRequiresEquivalentSecurity(t *testing.T) {
	m, actors, sessions := outboundTestManager(t)
	small, wide := sessions[0], sessions[1]
	actors[0].cfg.Endpoints = []Endpoint{mutualDTLSEndpoint(t)}
	small.c = limitedSessionConn{small.c}
	small.security = diam.SecurityState{Kind: diam.SecurityDTLS, HandshakeComplete: true, MutualAuth: true, PeerVerified: true}
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{actors[0].cfg.Host, actors[1].cfg.Host}}}); err != nil {
		t.Fatal(err)
	}
	for _, security := range []diam.SecurityState{{}, {Kind: diam.SecurityTLS, HandshakeComplete: true, PeerVerified: true}} {
		wide.security = security
		_, _, err := m.selectPeer(dtlsRequest(16388), nil)
		var we *diam.WriteError
		if !errors.As(err, &we) || we.Delivery != diam.NotSent || !errors.Is(err, diam.ErrMessageTooLarge) {
			t.Errorf("oversize downgrade: %v", err)
		}
	}
	wide.security = diam.SecurityState{Kind: diam.SecurityTLS, HandshakeComplete: true, MutualAuth: true, PeerVerified: true}
	result := sendAsync(m, t.Context(), dtlsRequest(16388))
	sent := nextWrite(t, wide)
	if sent.Len() != 16388 || sent.Header.CommandFlags&diam.RetransmittedFlag != 0 {
		t.Fatal(sent.Header)
	}
	m.receiveAnswer(wide, sent.Answer(diam.Success))
	if r := <-result; r.err != nil {
		t.Fatal(r.err)
	}
}

// A sent leg keeps its authentication floor even after it disappears from the
// route. Unlike the preflight size rejection, it must set T (RFC 6733 §3).
func TestDTLSRestartPendingFailover(t *testing.T) {
	for _, mutual := range []bool{false, true} {
		m, actors, sessions := outboundTestManager(t)
		primary, alternate := sessions[0], sessions[1]
		primary.security = diam.SecurityState{Kind: diam.SecurityDTLS, HandshakeComplete: true, MutualAuth: true, PeerVerified: true}
		alternate.security = diam.SecurityState{Kind: diam.SecurityTLS, HandshakeComplete: true, MutualAuth: mutual, PeerVerified: true}
		m.sessions[primary.c] = primary
		if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{actors[0].cfg.Host, actors[1].cfg.Host}}}); err != nil {
			t.Fatal(err)
		}
		result := sendAsync(m, t.Context(), dtlsRequest(128))
		original := nextWrite(t, primary)
		if err := m.HandleRetire(primary.c, diam.DTLSAssociationRestart); err != nil {
			t.Fatal(err)
		}
		if mutual {
			retransmit := nextWrite(t, alternate)
			if retransmit.Header.EndToEndID != original.Header.EndToEndID || retransmit.Header.CommandFlags&diam.RetransmittedFlag == 0 {
				t.Fatal(retransmit.Header)
			}
			m.receiveAnswer(alternate, retransmit.Answer(diam.Success))
		}
		select {
		case got := <-result:
			if mutual && got.err != nil || !mutual && !errors.Is(got.err, ErrFailover) {
				t.Fatalf("mutual=%v, result=%v", mutual, got.err)
			}
		case <-time.After(time.Second):
			t.Fatal("pending request stranded or sent over weaker connection")
		}
		if len(alternate.writes) != 0 || m.Stats().PendingRequests != 0 {
			t.Fatal("unexpected pending request")
		}
	}
}

type dtlsCapabilityConn struct {
	*capabilityWireConn
	expiry time.Time
}

func (c *dtlsCapabilityConn) Security() diam.SecurityState {
	return diam.SecurityState{Kind: diam.SecurityDTLS, HandshakeComplete: true, MutualAuth: true, PeerVerified: true, ValidUntil: c.expiry}
}
func (*dtlsCapabilityConn) Transport() diam.Transport { return diam.DTLSOverSCTP }
func (*dtlsCapabilityConn) Streams() diam.StreamInfo  { return diam.StreamInfo{Inbound: 4, Outbound: 4} }

func TestDTLSExpiryFencesAndReconnects(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const host = "known.example.net"
		// An equivalent TLS endpoint lets the test observe the reconnect attempt
		// without opening an SCTP socket on the host.
		x := diam.X509Config{Identity: diam.CertificateSource{Certificate: renewalScriptCertificate(t)}, TrustRoots: x509.NewCertPool()}
		ep, err := diam.NewTLS(diam.Address{Host: host}, x)
		if err != nil {
			t.Fatal(err)
		}
		var attempts atomic.Int32
		m, err := New(Config{Settings: testSettings("local.example.net"), Timers: Timers{Tc: time.Second}, Dial: func(context.Context, Endpoint) (net.Conn, error) {
			attempts.Add(1)
			return nil, diam.ErrUnauthorizedPeer
		}})
		if err != nil {
			t.Fatal(err)
		}
		defer closeManager(t, m, nil)
		if err := m.AddPeer(PeerConfig{Host: host, Endpoints: []Endpoint{{Endpoint: ep}, {Address: "127.0.0.1:3868"}}}); err != nil {
			t.Fatal(err)
		}
		c := &dtlsCapabilityConn{&capabilityWireConn{newFakeConn(m.dictionary()), make(chan []byte, 4)}, time.Now().Add(time.Second)}
		defer m.HandleAccept(c)()
		cfg := testBase(host)
		cfg.InbandSecurityID = 1
		cer, err := base.BuildCER(m.dictionary(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		m.ServeDIAM(c, cer)
		synctest.Wait()
		if !m.Peers()[0].Eligible || m.CanRenewAcceptedCER(c) {
			t.Fatal(m.Peers())
		}
		cea, err := diam.ReadMessage(bytes.NewReader(<-c.wire), m.dictionary())
		if err != nil {
			t.Fatal(err)
		}
		field, err := cea.FindAVP(avp.InbandSecurityID, 0)
		if err != nil || field.Data != datatype.Unsigned32(1) {
			t.Fatal("missing DTLS CEA capability")
		}
		if err := m.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		if !c.Closed() || m.Peers()[0].Eligible || m.Stats().ReconnectsScheduled == 0 || attempts.Load() != 0 {
			t.Fatalf("expired session: %+v, attempts=%d", m.Peers(), attempts.Load())
		}
		time.Sleep(1300 * time.Millisecond)
		synctest.Wait()
		if attempts.Load() != 1 || m.Peers()[0].Eligible {
			t.Fatalf("authentication rejection or retry downgraded: attempts=%d", attempts.Load())
		}
	})
}

func TestDTLSRestartDuringElectionPreservesSurvivingLeg(t *testing.T) {
	for _, tc := range []struct {
		name string
		from PeerState
		want PeerState
	}{
		{name: "WaitConnAckElect", from: WaitConnAckElect, want: WaitConnAck},
		{name: "WaitReturns", from: WaitReturns, want: WaitICEA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, a, i, r, _ := renewalCompositionActor(t, tc.from, "a.example.net", true, false, false)
				ready := &discoveryReady{done: make(chan struct{})}
				a.ready = ready
				a.discovery.Store(&discoveryState{
					expires: time.Now().Add(time.Minute),
				})
				r.security = diam.SecurityState{Kind: diam.SecurityDTLS, HandshakeComplete: true, MutualAuth: true, PeerVerified: true}
				if err := m.HandleRetire(r.c, diam.DTLSAssociationRestart); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if a.snapshot().State != tc.want {
					t.Fatalf("state = %v, want %v", a.snapshot().State, tc.want)
				}
				if tc.from == WaitReturns && (a.i != i || i.c.Closed()) {
					t.Fatalf("surviving initiator leg lost on responder DTLS restart")
				}
				select {
				case <-ready.done:
					t.Fatalf("DTLS responder restart aborted discovery readiness despite surviving election leg: err=%v", ready.err)
				default:
				}
			})
		})
	}
}

func TestDTLSReservedNotSentFailoverKeepsTClear(t *testing.T) {
	sizeErr := &diam.WriteError{
		Stage:    diam.WriteGate,
		Delivery: diam.NotSent,
		Err:      &diam.MessageSizeError{Transport: diam.DTLSOverSCTP, Size: 16388, Maximum: diam.MaxDTLSSCTPMessageBytes},
	}
	testDict := newTestDictionary(creditcontrol.Dictionary())
	connA := &localNotSentConn{fakeConn: newFakeConn(testDict), err: sizeErr}
	m, _, sessions := outboundThreePeerManager(t, [3]diam.Conn{connA, nil, nil}, [3]bool{true, false, false})
	primary, alternate := sessions[0], sessions[1]
	primary.security = diam.SecurityState{Kind: diam.SecurityDTLS, HandshakeComplete: true, MutualAuth: true, PeerVerified: true}
	alternate.security = diam.SecurityState{Kind: diam.SecurityTLS, HandshakeComplete: true, MutualAuth: true, PeerVerified: true}
	// Send a normal-sized request so route selection picks primary, then primary's
	// reserved write returns definitive NotSent; failover to alternate must keep T clear (RFC 6733 §3).
	result := sendAsync(m, t.Context(), dtlsRequest(128))
	sent := nextWrite(t, alternate)
	if sent.Header.CommandFlags&diam.RetransmittedFlag != 0 {
		t.Fatalf("expected T-bit clear after definitive NotSent failover, flags=%#x", sent.Header.CommandFlags)
	}
	if connA.Closed() {
		t.Fatal("message-local NotSent closed healthy DTLS peer connection")
	}
	m.receiveAnswer(alternate, sent.Answer(diam.Success))
	if r := <-result; r.err != nil {
		t.Fatal(r.err)
	}
}
