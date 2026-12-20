//go:build !linux

package diam

import (
	"errors"
	"net"
	"testing"

	dtlssctp "github.com/gomaja/go-dtls-sctp"
)

func TestDTLSUnsupportedPlatform(t *testing.T) {
	ep := testDTLSEndpoint(t, endpointIdentity(t))
	srv := new(Server)
	_, dial := srv.DialEndpoint(t.Context(), ep)
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	_, adopt := srv.AdoptConn(t.Context(), a, ep, RoleClient)
	for _, err := range []error{dial, adopt, srv.ServeEndpoint(t.Context(), nil, ep), srv.ListenAndServeEndpoint(t.Context(), ep)} {
		if !errors.Is(err, ErrUnsupportedPlatform) || !errors.Is(err, dtlssctp.ErrUnsupportedPlatform) {
			t.Fatal(err)
		}
	}
}
