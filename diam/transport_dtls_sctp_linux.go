//go:build linux

package diam

import (
	"context"
	"errors"
	"net"
	"syscall"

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

// isDTLSAssociationAdmissionError identifies per-association admission errors
// returned after an accepted socket was aborted. These reject only the offending
// peer association and must not terminate the listening socket.
func isDTLSAssociationAdmissionError(err error) bool {
	return errors.Is(err, dtlssctp.ErrAuthRequired) ||
		errors.Is(err, dtlssctp.ErrAuthKeyMismatch) ||
		errors.Is(err, dtlssctp.ErrAuthKeyUnavailable) ||
		errors.Is(err, dtlssctp.ErrAssociationRestart) ||
		errors.Is(err, dtlssctp.ErrInvalidStream) ||
		errors.Is(err, dtlssctp.ErrMessageTooLarge) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.ENOTCONN)
}

func (l *dtlsListener) Accept() (net.Conn, error) {
	for {
		// Handshake only after the server has admitted and tracked the connection.
		raw, err := l.AcceptContext(l.ctx)
		if err == nil {
			return &dtlsSCTPConn{dtlsConn: raw}, nil
		}
		if l.ctx.Err() != nil || !isDTLSAssociationAdmissionError(err) {
			return nil, err
		}
	}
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
