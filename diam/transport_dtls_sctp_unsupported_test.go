//go:build !linux

package diam

import (
	"context"
	"errors"
	"net"
	"testing"

	dtlssctp "github.com/gomaja/go-dtls-sctp"
)

func TestDTLSUnsupportedPlatform(t *testing.T) {
	ep := testDTLSEndpoint(t, endpointIdentity(t))
	srv := new(Server)
	_, dial := srv.DialEndpoint(t.Context(), ep)
	dialCalled := false
	_, dialCustom := srv.DialEndpointWithContext(t.Context(), ep, func(context.Context) (net.Conn, error) {
		dialCalled = true
		return nil, errors.New("unexpected dial")
	})
	l := &runtimeListener{sockets: make(chan net.Conn), done: make(chan struct{})}
	serveNonNil := srv.ServeEndpoint(t.Context(), l, ep)
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	_, adopt := srv.AdoptConn(t.Context(), a, ep, RoleClient)
	if dialCalled {
		t.Fatal("custom dialer invoked on unsupported platform")
	}
	for _, err := range []error{dial, dialCustom, adopt, srv.ServeEndpoint(t.Context(), nil, ep), serveNonNil, srv.ListenAndServeEndpoint(t.Context(), ep)} {
		if !errors.Is(err, ErrUnsupportedPlatform) || !errors.Is(err, dtlssctp.ErrUnsupportedPlatform) {
			t.Fatal(err)
		}
	}
}
