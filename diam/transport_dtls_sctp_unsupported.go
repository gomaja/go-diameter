//go:build !linux

package diam

import (
	"context"
	"github.com/gomaja/go-sctp"
	"net"
)

const nativeDTLS = false

func (Endpoint) dialDTLS(context.Context, *sctp.Addr, *sctp.Addr) (net.Conn, error) {
	return nil, ErrUnsupportedPlatform
}
func (Endpoint) listenDTLS(context.Context, *sctp.Addr) (net.Listener, error) {
	return nil, ErrUnsupportedPlatform
}
func (Endpoint) adoptDTLS(*sctp.Conn, Role) (*dtlsSCTPConn, error) {
	return nil, ErrUnsupportedPlatform
}
