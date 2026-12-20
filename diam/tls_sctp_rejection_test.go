package diam

import (
	"crypto/tls"
	"errors"
	"net"
	"testing"
)

func TestTLSOverSCTPRejectedBeforeSetup(t *testing.T) {
	for _, network := range []string{"sctp", "sctp4", "sctp6", " ScTp ", "SCTP4\t", " SCTP6"} {
		t.Run(network, func(t *testing.T) {
			srv := &Server{Network: network, Addr: "invalid address", LocalAddr: &net.TCPAddr{}}
			check := func(err error) {
				t.Helper()
				if !errors.Is(err, ErrTLSOverSCTPUnsupported) {
					t.Fatalf("got %v", err)
				}
			}
			check(srv.ListenAndServeTLS("missing", "missing"))
			check(ListenAndServeNetworkTLS(network, srv.Addr, "missing", "missing", nil, nil))
			_, err := srv.DialTLS("missing", "missing", 0)
			check(err)
			_, err = srv.DialTLSContext(t.Context(), "missing", "missing")
			check(err)
			_, err = DialNetworkTLS(network, srv.Addr, "missing", "missing", nil, nil)
			check(err)
			_, err = DialTLSExt(network, srv.Addr, "missing", "missing", nil, nil, 0, nil)
			check(err)
		})
	}
}

type inspectionWrapper struct{ net.Conn }

func (w *inspectionWrapper) NetConn() net.Conn { return w.Conn }

type unwrapTransport struct{ net.Conn }

func (w unwrapTransport) Unwrap() net.Conn { return w.Conn }

type rejectionListener struct {
	net.Listener
	c net.Conn
}

func (l *rejectionListener) Accept() (net.Conn, error) {
	if l.c == nil {
		return nil, net.ErrClosed
	}
	c := l.c
	l.c = nil
	return c, nil
}

func TestRejectWrappedTLSOverSCTP(t *testing.T) {
	for _, serve := range []bool{false, true} {
		for _, raw := range []net.Conn{&SCTPConn{}, unwrapTransport{newRestartSCTPConn(nil)}} {
			secure := tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS13})
			wrapped := &inspectionWrapper{secure}
			srv := &Server{OnNewConnection: func(Conn) { t.Error("connection published") }}
			var err error
			if serve {
				err = srv.Serve(&rejectionListener{c: wrapped})
			} else {
				_, err = NewConn(wrapped, "", nil, nil)
			}
			if !errors.Is(err, ErrTLSOverSCTPUnsupported) {
				t.Fatalf("serve=%t: %v", serve, err)
			}
			if _, err := secure.Write(nil); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("TLS connection still open: %v", err)
			}
		}
	}
}

func TestAdoptionWrapperBounds(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	cycle := &inspectionWrapper{}
	cycle.Conn = unwrapTransport{cycle}
	var typedNil *inspectionWrapper
	chain := a
	for range 16 {
		chain = &inspectionWrapper{chain}
	}
	srv := &Server{}
	if _, err := srv.adoptConn(chain); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []net.Conn{cycle, typedNil, unwrapTransport{typedNil}, &inspectionWrapper{chain}, (*tls.Conn)(nil)} {
		if _, err := srv.NewConn(invalid); err == nil {
			t.Fatalf("NewConn accepted %T", invalid)
		}
		if err := srv.Serve(&rejectionListener{c: invalid}); err == nil || errors.Is(err, net.ErrClosed) {
			t.Fatalf("Serve accepted %T", invalid)
		}
	}
}
