package dnsdiam

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/peer"
	"github.com/gomaja/go-diameter/diam/sm"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

type evidenceConn struct {
	diam.Conn
	state diam.SecurityState
}

func (c *evidenceConn) Security() diam.SecurityState { return c.state }
func (c *evidenceConn) Closed() bool                 { return false }
func (c *evidenceConn) Transport() diam.Transport {
	if c.state.Kind == diam.SecurityDTLS {
		return diam.DTLSOverSCTP
	}
	return diam.TLSOverTCP
}
func (c *evidenceConn) Streams() diam.StreamInfo { return diam.StreamInfo{} }

func fixtureMetadata() *smpeer.Metadata {
	return &smpeer.Metadata{OriginHost: "peer.example.net", OriginRealm: "example.net", Applications: []uint32{4}}
}
func testCandidate(t Transport) Candidate {
	return Candidate{Realm: "example.net", ApplicationID: 4, Transport: t, Host: "peer.example.net", Port: 5868, Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, ExpiresAt: time.Now().Add(2 * time.Hour)}
}
func fixtureEvidence(server *tls.Config, local time.Time) diam.SecurityState {
	leaf := server.Certificates[0].Leaf
	return diam.SecurityStateFromTLS(tls.ConnectionState{HandshakeComplete: true, VerifiedChains: [][]*x509.Certificate{{leaf}}, PeerCertificates: []*x509.Certificate{leaf}}, true, local)
}

// Shorten watchdog recovery while leaving certificate and DNS expiry timers
// intact. Connect/CER timers are explicitly configured below.
type refreshWatchdogClock struct{}

func (refreshWatchdogClock) AfterFunc(delay time.Duration, callback func()) peer.Timer {
	if delay >= 28*time.Second && delay <= 32*time.Second {
		delay = 50 * time.Millisecond
	}
	return time.AfterFunc(delay, callback)
}

func TestTLSRetainedSelectionEvidence(t *testing.T) {
	server, client := fixtureTLS(t, []string{"peer.example.net"})
	policy := Policy{TLS: clientProfile(client), Authorize: authorizeFixture}
	spec, err := policy.prepare(testCandidate(TLS), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, duration := range []time.Duration{20 * time.Minute, 45 * time.Minute, 30 * time.Minute} {
		conn := &evidenceConn{state: fixtureEvidence(server, now.Add(duration))}
		t.Run(duration.String(), func(t *testing.T) {
			t.Parallel()
			for range 2 {
				deadline, err := spec.Validate(conn, fixtureMetadata())
				if err != nil || !deadline.Equal(now.Add(duration)) {
					t.Fatalf("connection deadline = %s, %v", deadline, err)
				}
			}
		})
	}
}

func TestTLSCallbackRefreshReconnect(t *testing.T) {
	serverTLS, clientTLS := fixtureTLS(t, []string{"example.net", "_diameters._tcp.example.net", "peer.example.net"})
	if path := os.Getenv("I100_TLS_KEYLOG"); path != "" {
		log, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := log.Close(); err != nil {
				t.Error(err)
			}
		})
		serverTLS.KeyLogWriter = log
	}
	credential := clientTLS.Certificates[0]
	clientTLS.Certificates = nil
	var selections atomic.Int32
	clientTLS.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		selections.Add(1)
		return &credential, nil
	}
	addr := fixturePeer(t, fixtureSettings("peer.example.net", "example.net"), serverTLS, nil)
	t.Logf("synthetic TLS Diameter %s", addr)
	d := liveDiscovery(t, addr, TLS)
	resolver := d.cfg.Resolver.(*fakeResolver)
	for key, answer := range resolver.answers {
		for i := range answer.Records {
			answer.Records[i].TTL = 7200
		}
		resolver.answers[key] = answer
	}
	events := make(chan peer.PeerEvent, 32)
	manager, err := peer.New(peer.Config{Settings: fixtureSettings("client.example.net", "example.net"), Clock: refreshWatchdogClock{}, Timers: peer.Timers{Tc: 20 * time.Millisecond, Connect: time.Second, CER: time.Second, Closing: 20 * time.Millisecond}, OnPeerEvent: func(event peer.PeerEvent) {
		select {
		case events <- event:
		default:
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := manager.Close(ctx, sm.DisconnectRebooting); err != nil {
			t.Error(err)
		}
	})
	admitted := make(chan diam.Conn, 16)
	controller, err := NewController(d, manager, Policy{TLS: clientProfile(clientTLS), Authorize: func(_ Candidate, conn diam.Conn, _ *smpeer.Metadata) error {
		select {
		case admitted <- conn:
		default:
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := controller.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err = controller.Ensure(ctx, "example.net", 4); err != nil {
		t.Fatal(err)
	}
	first := <-admitted
	before := manager.Peers()[0]
	if !before.ExpiresAt.Equal(credential.Leaf.NotAfter) {
		t.Fatalf("initial client certificate cap: %s, want %s", before.ExpiresAt, credential.Leaf.NotAfter)
	}
	key := bindingKey{"example.net", 4}
	if err = controller.lockKey(ctx, key); err != nil {
		t.Fatal(err)
	}
	_, err = controller.reconcileKey(ctx, Request{Realm: "example.net", ApplicationID: 4}, key, true)
	controller.unlockKey(key)
	if err != nil {
		t.Fatal(err)
	}
	after := manager.Peers()[0]
	if after.Generation != before.Generation || !after.ExpiresAt.Equal(before.ExpiresAt) {
		t.Fatalf("refresh replaced session or lost client certificate cap: before=%+v after=%+v", before, after)
	}
	first.Close()
	for {
		select {
		case conn := <-admitted:
			if conn != first {
				if selections.Load() < 2 {
					t.Fatal("reconnection did not request a client certificate")
				}
				if _, err := controller.owned["peer.example.net"].spec.Validate(conn, &smpeer.Metadata{OriginHost: "peer.example.net", OriginRealm: "example.net", Applications: []uint32{4}}); err != nil {
					t.Fatalf("reconnected session rejected: %v", err)
				}
				for {
					select {
					case event := <-events:
						if event.Peer.Eligible && event.Peer.Generation != before.Generation {
							if !event.Peer.ExpiresAt.Equal(before.ExpiresAt) || !manager.HasRoute("example.net", 4) {
								t.Fatalf("reconnect lost route or selected credential cap: %+v", event.Peer)
							}
							return
						}
					case <-ctx.Done():
						t.Fatalf("validated reconnect did not become eligible: %v", ctx.Err())
					}
				}
			}
		case <-ctx.Done():
			t.Fatalf("callback TLS reconnect rejected after refresh: selections=%d: %v", selections.Load(), ctx.Err())
		}
	}
}
