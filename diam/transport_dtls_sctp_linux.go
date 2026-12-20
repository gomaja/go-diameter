//go:build linux

package diam

import (
	"context"
	"net"

	dtlssctp "github.com/gomaja/go-dtls-sctp"
	"github.com/gomaja/go-sctp"
)

const nativeDTLS = true

func (e Endpoint) dialDTLS(ctx context.Context, local, remote *sctp.Addr) (net.Conn, error) {
	raw, err := dtlssctp.DialContext(ctx, e.network(), local, remote, e.dtlsConfig(RoleClient))
	if err != nil {
		return nil, dtlsSetupError(err)
	}
	return &dtlsSCTPConn{dtlsConn: raw}, nil
}

type dtlsListener struct {
	*dtlssctp.Listener
	ctx context.Context
}

func (l *dtlsListener) Accept() (net.Conn, error) {
	// Handshake only after the server has admitted and tracked the connection.
	raw, err := l.AcceptContext(l.ctx)
	if err != nil {
		return nil, err
	}
	return &dtlsSCTPConn{dtlsConn: raw}, nil
}

func (e Endpoint) listenDTLS(ctx context.Context, addr *sctp.Addr) (net.Listener, error) {
	l, err := dtlssctp.Listen(e.network(), addr, e.dtlsConfig(RoleServer))
	if err != nil {
		return nil, err
	}
	return &dtlsListener{Listener: l, ctx: ctx}, nil
}

func (e Endpoint) adoptDTLS(raw *sctp.Conn, role Role) (*dtlsSCTPConn, error) {
	wrap := dtlssctp.Client
	if role == RoleServer {
		wrap = dtlssctp.Server
	}
	c, err := wrap(raw, e.dtlsConfig(role))
	if err != nil {
		return nil, dtlsSetupError(err)
	}
	return &dtlsSCTPConn{dtlsConn: c}, nil
}

func dtlsSetupError(err error) error {
	if isDTLSRestart(err) {
		return &dtlsRestartError{}
	}
	return err
}
