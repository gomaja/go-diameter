//go:build linux && !386

package diam

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/gomaja/go-sctp"
)

func rejectionListenerSCTP(t *testing.T) *sctp.Listener {
	t.Helper()
	requireSCTP(t)
	ln, err := Listen("sctp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln.(*sctp.Listener)
}

func rejectionSCTPPair(t *testing.T) (*sctp.Conn, *sctp.Conn) {
	t.Helper()
	ln := rejectionListenerSCTP(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	client, err := (&sctp.Config{}).Dial(ctx, "sctp4", nil, ln.Addr().(*sctp.Addr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Abort() })
	if err := ln.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	peer, err := ln.AcceptSCTP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Abort() })
	return client, peer
}

func TestRejectedTLSDialsCreateNoAssociation(t *testing.T) {
	ln := rejectionListenerSCTP(t)
	for _, offer := range []bool{false, true} {
		srv := &Server{Network: "sctp4", Addr: ln.Addr().String(), SCTPPartialReliability: offer}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		_, err := srv.DialTLSContext(ctx, "", "")
		cancel()
		if !errors.Is(err, ErrTLSOverSCTPUnsupported) {
			t.Fatal(err)
		}
		if _, err = srv.DialTLS("", "", time.Second); !errors.Is(err, ErrTLSOverSCTPUnsupported) {
			t.Fatal(err)
		}
	}
	if err := ln.SetDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	c, err := ln.AcceptSCTP()
	if c != nil {
		_ = c.Abort()
		t.Fatal("rejected TLS dial established an association")
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("accept: %v", err)
	}
}

func TestNewConnSCTPAdoption(t *testing.T) {
	for _, kind := range []string{"raw", "tls", "wrapped", "adapter"} {
		t.Run(kind, func(t *testing.T) {
			raw, _ := rejectionSCTPPair(t)
			var rw net.Conn = raw
			if kind == "adapter" {
				adapter, err := NewSCTPConn(raw)
				if err != nil {
					t.Fatal(err)
				}
				rw = adapter
			}
			if kind == "wrapped" {
				rw = unwrapTransport{rw}
			}
			if kind != "raw" {
				rw = tls.Client(rw, &tls.Config{MinVersion: tls.VersionTLS13})
			}
			if kind == "wrapped" {
				rw = &inspectionWrapper{rw}
			}
			c, err := (&Server{}).NewConn(rw)
			if kind != "raw" {
				if c != nil || !errors.Is(err, ErrTLSOverSCTPUnsupported) {
					t.Fatalf("adoption = %v, %v", c, err)
				}
				if err := raw.SetDeadline(time.Now()); !errors.Is(err, net.ErrClosed) {
					t.Fatalf("raw transport still open: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			adapter, ok := c.(*response).conn.rwc.(*SCTPConn)
			if !ok || !adapter.restartAware || adapter.Conn != raw || c.Connection() != raw {
				t.Fatal("missing restart-aware adapter or original transport")
			}
		})
	}
}

func TestServeRejectsTLSListenerOverSCTP(t *testing.T) {
	ln := rejectionListenerSCTP(t)
	if err := ln.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	srv := &Server{OnNewConnection: func(Conn) { t.Error("published TLS/SCTP") }}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(tls.NewListener(ln, &tls.Config{MinVersion: tls.VersionTLS13})) }()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	peer, err := (&sctp.Config{}).Dial(ctx, "sctp4", nil, ln.Addr().(*sctp.Addr))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Abort() }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrTLSOverSCTPUnsupported) {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("Serve did not reject accepted connection")
	}
}
