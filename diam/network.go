// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package diam

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/gomaja/go-diameter/diam/internal/transport"
	"github.com/gomaja/go-sctp"
)

// InvalidStreamID - const used for unspecified/uninitialized stream #
const InvalidStreamID = ^uint(0)

// MultistreamWriter writes a single record on a selected stream.
type MultistreamWriter interface {
	io.Writer
	WriteStream([]byte, uint) (int, error)
}

// MultistreamContextWriter is an optional interface implemented by
// MultistreamConn transports (such as *SCTPConn) that support native
// context-aware sends without mutating the socket write deadline.
type MultistreamContextWriter interface {
	WriteContext(ctx context.Context, b []byte) (n int, err error)
	WriteStreamContext(ctx context.Context, b []byte, stream uint) (n int, err error)
}

// MutistreamConnErrorHandler is a handler for Multi stream connection to be called on read errors if needed
type MutistreamConnErrorHandler func(MultistreamConn, error)

// MultistreamConn exposes record I/O without mutable stream selection.
type MultistreamConn interface {
	net.Conn
	MultistreamWriter
	ReadAny([]byte) (int, uint, error)
	SetErrorHandler(MutistreamConnErrorHandler)
}

// SCTPConfig customizes SCTP association options for listeners and dialed
// connections opened by Server. Zero/nil fields retain Diameter defaults
// (MaxInboundSCTPStreams/MaxOutboundSCTPStreams, NoDelay=true, DelayedSACK
// Frequency=1, PPID 46, and reliable delivery unless PartialReliability is
// enabled).
type SCTPConfig struct {
	// AllowUnspecifiedPPID permits legacy plaintext peers sending PPID zero.
	AllowUnspecifiedPPID bool
	InboundStreams       uint16
	OutboundStreams      uint16
	NoDelay              *bool
	DelayedSACK          *sctp.DelayedSACK
	ReadBuffer           *int
	WriteBuffer          *int
	CloseTimeout         time.Duration
	PartialReliability   *bool
}

// Dialer interface, see https://golang.org/pkg/net/#Dialer.Dial
type Dialer interface {
	// Dial connects to the address on the named network
	Dial(network, address string) (net.Conn, error)
	// DialContext bounds connection establishment. Cancellation after a successful
	// return does not affect the connection.
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// ErrTLSOverSCTPUnsupported reports an attempt to layer TLS directly over SCTP.
// RFC 6733 §13 requires DTLS/SCTP (RFC 6083) or IPsec rather than TLS over SCTP.
var ErrTLSOverSCTPUnsupported = errors.New("diam: TLS over SCTP is unsupported; use DTLS over SCTP or IPsec")

func isSCTPNetwork(network string) bool { return transport.IsSCTPNetwork(network) }

// getMultistreamDialer returns Dialer with multistreaming support when appropriate for the network/protocol.
func getMultistreamDialer(network string, timeout time.Duration, laddr net.Addr, partialReliability bool, sctpCfg *SCTPConfig) (Dialer, error) {
	switch network {
	case "sctp", "sctp4", "sctp6":
		var la *sctp.Addr
		if laddr != nil {
			var ok bool
			la, ok = laddr.(*sctp.Addr)
			if !ok {
				return nil, fmt.Errorf("diam: incompatible local address type %T for network %q (want *sctp.Addr)", laddr, network)
			}
		}
		return sctpDialer{LocalAddr: la, Timeout: timeout, PartialReliability: partialReliability, Config: sctpCfg}, nil
	default:
		dialer := &net.Dialer{Timeout: timeout, LocalAddr: laddr}
		if laddr != nil && len(laddr.String()) > 0 &&
			(strings.HasPrefix(network, "tcp") || strings.HasPrefix(laddr.Network(), "tcp")) {

			dialer.Control = setReuseTcpAddr
		}
		return dialer, nil
	}
}

func (d sctpDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Use the same context for name resolution and association setup.
	addr, err := sctp.ResolveAddrContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	// The legacy timeout bounds association setup, after name resolution.
	if d.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.Timeout)
		defer cancel()
	}
	config := buildSCTPConfig(d.Config, d.PartialReliability)
	conn, err := config.Dial(ctx, network, d.LocalAddr, addr)
	if err != nil {
		return nil, err
	}
	// RFC 9260 §5.2.4 / RFC 6458 §6.1.1: dialed associations also subscribe to
	// EventAssocChange so peer restarts invalidate stale Diameter state.
	msc := newRestartSCTPConn(conn)
	msc.allowZero = d.Config != nil && d.Config.AllowUnspecifiedPPID
	return msc, nil
}

func resolveAddress(network, addr string) (net.Addr, error) {
	switch network {
	case "sctp", "sctp4", "sctp6":
		a, err := sctp.ResolveAddr(network, addr)
		if err != nil {
			return nil, err
		}
		return a, nil
	case "":
		network = "tcp"
		fallthrough
	case "tcp", "tcp4", "tcp6":
		a, err := net.ResolveTCPAddr(network, addr)
		if err != nil {
			return nil, err
		}
		return a, nil
	default:
		return nil, net.UnknownNetworkError(network)
	}
}

func listenSCTP(network, address string, partialReliability bool, sctpCfg *SCTPConfig) (*sctp.Listener, error) {
	sctpAddr, err := sctp.ResolveAddr(network, address)
	if err != nil {
		return nil, err
	}
	config := buildSCTPConfig(sctpCfg, partialReliability)
	return config.Listen(network, sctpAddr)
}

// Listen announces on the local network address.
// SCTP listeners never offer PR-SCTP when an association is set up; see
// Server.SCTPPartialReliability or Server.SCTPConfig to opt in and for restarts.
func Listen(network, address string) (net.Listener, error) {
	switch network {
	case "sctp", "sctp4", "sctp6":
		lis, err := listenSCTP(network, address, false, nil)
		if err != nil {
			return nil, err
		}
		return lis, nil
	default:
		return net.Listen(network, address)
	}
}

// MultistreamListen returns Listener with multistreaming support when appropriate for the network/protocol.
// SCTP listeners never offer PR-SCTP when an association is set up; see
// Server.SCTPPartialReliability or Server.SCTPConfig to opt in and for restarts.
func MultistreamListen(network, address string) (net.Listener, error) {
	return multistreamListen(network, address, false, nil)
}

func multistreamListen(network, address string, partialReliability bool, sctpCfg *SCTPConfig) (net.Listener, error) {
	switch network {
	case "sctp", "sctp4", "sctp6":
		lis, err := listenSCTP(network, address, partialReliability, sctpCfg)
		if err != nil {
			return nil, err
		}
		return sctpListener{lis, sctpCfg != nil && sctpCfg.AllowUnspecifiedPPID}, nil
	default:
		return net.Listen(network, address)
	}
}
