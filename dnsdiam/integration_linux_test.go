//go:build linux && !386

package dnsdiam

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/peer"
	"github.com/gomaja/go-diameter/diam/sm"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

// Run socket-backed SCTP tests in Linux Docker, never on the host.
func requireSCTP(t *testing.T) {
	t.Helper()
	listener, err := diam.MultistreamListen("sctp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("SCTP not available: %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatalf("close SCTP listener: %v", err)
	}
}

func TestSCTPDiscoveryManager(t *testing.T) {
	requireSCTP(t)
	listener, err := diam.MultistreamListen("sctp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	settings := fixtureSettings("peer.example.net", "example.net")
	machine, err := sm.New(&settings)
	if err != nil {
		t.Fatal(err)
	}
	server := &diam.Server{Network: "sctp", Handler: machine, Dict: fixtureDictionary()}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, diam.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("SCTP server did not stop")
		}
	})
	addr := listener.Addr().String()
	t.Logf("synthetic SCTP Diameter %s", addr)
	d := liveDiscovery(t, addr, SCTP)
	manager, err := peer.New(peer.Config{Settings: fixtureSettings("client.example.net", "local.net"), Timers: peer.Timers{Closing: 50 * time.Millisecond}})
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
	controller, err := NewController(d, manager, Policy{External: developmentProtection(), Authorize: authorizeFixture})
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
	if !manager.HasRoute("example.net", 4) {
		t.Fatal("SCTP discovered route missing")
	}
	if err = controller.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if manager.HasRoute("example.net", 4) {
		t.Fatal("released SCTP route remained eligible")
	}
}

func TestSCTPMultihomeBootstrapDiscoveryLinux(t *testing.T) {
	requireSCTP(t)
	listener, err := diam.MultistreamListen("sctp", "127.0.0.1/127.0.0.2:0")
	if err != nil {
		t.Skipf("dual-loopback SCTP listener unavailable: %v", err)
	}
	settings := fixtureSettings("peer.example.net", "example.net")
	machine, err := sm.New(&settings)
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	server := &diam.Server{Network: "sctp", Handler: machine, Dict: fixtureDictionary()}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, diam.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("SCTP multihome server did not stop")
		}
	})

	addr := listener.Addr().String()
	// Extract the numeric port from the multihomed listener address (e.g. 127.0.0.1/127.0.0.2:port).
	portIdx := len(addr) - 1
	for portIdx >= 0 && addr[portIdx] != ':' {
		portIdx--
	}
	if portIdx < 0 {
		t.Fatalf("unexpected SCTP listener addr: %q", addr)
	}
	d := liveDiscovery(t, "127.0.0.1"+addr[portIdx:], SCTP)
	resolver := d.cfg.Resolver.(*fakeResolver)
	resolver.answers[lookupKey{"peer.example.net.", TypeA}] = Answer{
		ReceivedAt: time.Now(),
		Records: []Record{
			address("peer.example.net.", "127.0.0.1", 600),
			address("peer.example.net.", "127.0.0.2", 600),
		},
	}

	manager, err := peer.New(peer.Config{Settings: fixtureSettings("client.example.net", "local.net"), Timers: peer.Timers{Closing: 50 * time.Millisecond}})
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
	var admittedRemote string
	controller, err := NewController(d, manager, Policy{
		External:      developmentProtection(),
		SCTPMultihome: true,
		Authorize: func(c Candidate, conn diam.Conn, meta *smpeer.Metadata) error {
			if conn != nil && conn.RemoteAddr() != nil {
				admittedRemote = conn.RemoteAddr().String()
			}
			return authorizeFixture(c, conn, meta)
		},
	})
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
		t.Fatalf("SCTP multihome Ensure: %v", err)
	}
	if !manager.HasRoute("example.net", 4) {
		t.Fatal("SCTP multihome discovered route missing")
	}
	controller.mu.Lock()
	owned := controller.owned["peer.example.net"]
	var primaryAddr diam.Address
	if owned != nil && len(owned.spec.Peer.Endpoints) > 0 {
		primaryAddr = owned.spec.Peer.Endpoints[0].Endpoint.Address()
	}
	controller.mu.Unlock()
	want := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")}
	if !slices.Equal(primaryAddr.RemoteAddrs, want) || strconv.Itoa(int(primaryAddr.Port)) != addr[portIdx+1:] {
		t.Fatalf("primary SCTP bootstrap endpoint = %+v", primaryAddr)
	}
	// Verify the established SCTP association actually negotiated both remote
	// peer addresses from the multihomed INIT/INIT_ACK handshake.
	if !strings.Contains(admittedRemote, "127.0.0.1") || !strings.Contains(admittedRemote, "127.0.0.2") {
		t.Fatalf("established SCTP association remote addr %q does not contain both multihomed peer addresses", admittedRemote)
	}
}
