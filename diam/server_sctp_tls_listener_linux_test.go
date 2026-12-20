//go:build linux && !386

package diam

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/gomaja/go-sctp"
)

func TestBuiltInSCTPListenerUsesRestartAdapter(t *testing.T) {
	requireSCTP(t)
	accepted := make(chan Conn, 1)
	srv := &Server{Network: "sctp4", Addr: "127.0.0.1:0",
		OnNewConnection: func(c Conn) { accepted <- c },
	}
	var serveErr error
	finished := make(chan struct{})
	go func() { serveErr = srv.ListenAndServe(); close(finished) }()
	t.Cleanup(func() {
		_ = srv.Close()
		select {
		case <-finished:
			if serveErr != nil && !errors.Is(serveErr, ErrServerClosed) {
				t.Errorf("serve: %v", serveErr)
			}
		case <-time.After(3 * time.Second):
			t.Error("SCTP listener did not terminate")
		}
	})
	var addr net.Addr
	deadline := time.Now().Add(3 * time.Second)
	for addr == nil && time.Now().Before(deadline) {
		srv.mu.Lock()
		for listener := range srv.listeners {
			addr = listener.Addr()
		}
		srv.mu.Unlock()
		if addr == nil {
			select {
			case <-finished:
				t.Fatalf("listen: %v", serveErr)
			case <-time.After(time.Millisecond):
			}
		}
	}
	if addr == nil {
		t.Fatal("built-in SCTP listener did not start")
	}
	ra, err := sctp.ResolveAddr("sctp4", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	raw, err := (&sctp.Config{}).Dial(ctx, "sctp4", nil, ra)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	select {
	case c := <-accepted:
		adapter, ok := c.Connection().(*SCTPConn)
		if !ok || !adapter.restartAware {
			t.Fatalf("underlying SCTP transport is %T; want restart-aware SCTP adapter", c.Connection())
		}
	case <-ctx.Done():
		t.Fatal("SCTP association did not publish the accepted connection")
	}
}
