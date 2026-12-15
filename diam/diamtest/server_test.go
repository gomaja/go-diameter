package diamtest_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/diamtest"
	"github.com/gomaja/go-diameter/diam/dict"
)

func TestUnstartedServerCloseReleasesListenerAndIsIdempotent(t *testing.T) {
	srv := diamtest.NewUnstartedServer(diam.NewServeMux(), dict.Default)
	addr := srv.Listener.Addr().String()
	srv.Close()
	srv.Close() // idempotent

	// Listener socket must be closed so dialing it fails promptly.
	conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatal("unstarted Server.Close did not close listener")
	}
}

func TestServerCloseContextDrainsAndJoinsServe(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	mux := diam.NewServeMux()
	mux.HandleFunc("DWR", func(c diam.Conn, m *diam.Message) {
		close(entered)
		<-release
		_, _ = m.Answer(diam.Success).WriteTo(c)
	})
	srv := diamtest.NewServer(mux, dict.Default)
	cli, err := diam.Dial(srv.Addr, diam.NewServeMux(), dict.Default)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if _, err := diam.NewRequest(diam.DeviceWatchdog, 0, dict.Default).WriteTo(cli); err != nil {
		t.Fatal(err)
	}
	<-entered

	closeDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		closeDone <- srv.CloseContext(ctx)
	}()
	time.Sleep(25 * time.Millisecond)
	select {
	case err := <-closeDone:
		t.Fatalf("CloseContext returned while handler was still active: %v", err)
	default:
	}
	close(release)
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("CloseContext = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("CloseContext did not complete after handler finished")
	}
}

func TestServerNetworkIPv6Loopback(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	_ = ln.Close()

	srv := diamtest.NewServerNetwork("tcp6", diam.NewServeMux(), dict.Default)
	defer srv.Close()
	host, _, err := net.SplitHostPort(srv.Addr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", srv.Addr, err)
	}
	if host != "::1" {
		t.Fatalf("tcp6 server host = %q, want ::1", host)
	}
	cli, err := diam.DialNetwork("tcp6", srv.Addr, diam.NewServeMux(), dict.Default)
	if err != nil {
		t.Fatalf("DialNetwork tcp6 failed: %v", err)
	}
	cli.Close()
}
