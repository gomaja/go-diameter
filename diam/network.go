// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package diam

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/gomaja/go-sctp"
)

// InvalidStreamID - const used for unspecified/uninitialized stream #
const InvalidStreamID = ^uint(0)

// MultistreamReader - reader interface for multi-stream protocols
type MultistreamReader interface {
	io.Reader
	// ReadAny reads data from any connection's stream (if available).
	// Returns number of bytes read and the stream number
	ReadAny(b []byte) (n int, stream uint, err error)
	// ReadStream reads data from the specified connection's stream
	ReadStream(b []byte, stream uint) (n int, err error)
	// ReadAtLeast reads into b from the stream until it has read at least min bytes.
	// It returns the number of bytes copied and an error if fewer bytes were read.
	// If min is greater than the length of buf, ReadAtLeast returns ErrShortBuffer.
	ReadAtLeast(b []byte, min int, strm uint) (n int, stream uint, err error)
	// CurrentStream returns the last stream read by Read adaptor
	CurrentStream() uint
	// ResetCurrentStream resets current read stream so the next Read adaptor call will read from any stream
	ResetCurrentStream()
	// SetCurrentStream sets current read stream so the next Read adaptor call will be forced to read from this stream
	SetCurrentStream(uint) uint
}

// MultistreamWriter - writer interface for multi-stream protocols
type MultistreamWriter interface {
	io.Writer
	// WriteStream writes data to the connection's stream
	WriteStream(b []byte, stream uint) (n int, err error)
	// CurrentWriterStream returns the stream that the next call to Write adaptor will be used for writing
	CurrentWriterStream() uint
	// ResetWriterStream resets current write stream so the next Write adaptor call
	// will use either the current Read stream (if set) or the protocol specific default stream
	ResetWriterStream()
	// SetWriterStream sets current write stream so the next Write adaptor call will be forced to write to this stream
	SetWriterStream(uint) uint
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

// MultistreamConn provides interface for multi-streamed association
// Alone with stream specific read/write functionality, MultistreamConn also provides
// Read & Write "adaptor" methods which comply with io.Reader, io.Writer interfaces and ensure read/write stream
// continuity for a single Read/Write
// Implements net.Conn, MultistreamReader & MultistreamWriter
type MultistreamConn interface {
	net.Conn
	//
	// MultistreamReader interface
	//
	// ReadAny reads data from any connection's stream (if available).
	// Returns number of bytes read and the stream number
	ReadAny(b []byte) (n int, stream uint, err error)
	// ReadStream reads data from the specified connection's stream
	ReadStream(b []byte, stream uint) (n int, err error)
	// ReadAtLeast reads into b from the stream until it has read at least min bytes.
	// It returns the number of bytes copied and an error if fewer bytes were read.
	// If min is greater than the length of buf, ReadAtLeast returns ErrShortBuffer.
	ReadAtLeast(b []byte, min int, strm uint) (n int, stream uint, err error)
	// CurrentStream returns the last stream read by Read adaptor
	CurrentStream() uint
	// ResetCurrentStream resets current read stream so the next Read adaptor call will read from any stream
	ResetCurrentStream()
	// SetCurrentStream sets current read stream so the next Read adaptor call will be forced to read from this stream
	SetCurrentStream(uint) uint
	//
	// MultistreamWriter interface
	//
	// WriteStream writes data to the connection's stream
	WriteStream(b []byte, stream uint) (n int, err error)
	// CurrentWriterStream returns the stream that the next call to Write adaptor will be used for writing
	CurrentWriterStream() uint
	// ResetWriterStream resets current write stream so the next Write adaptor call
	// will use either the current Read stream (if set) or the protocol specific default stream to write to
	ResetWriterStream()
	// SetWriterStream sets current write stream so the next Write adaptor call will be forced to write to this stream
	SetWriterStream(uint) uint
	//
	// SetErrorHandler sets reader error notification handler, it'll be called on any read IO error for the connection
	SetErrorHandler(MutistreamConnErrorHandler)
}

// SCTPConfig customizes SCTP association options for listeners and dialed
// connections opened by Server. Zero/nil fields retain Diameter defaults
// (MaxInboundSCTPStreams/MaxOutboundSCTPStreams, NoDelay=true, DelayedSACK
// Frequency=1, PPID 46, and reliable delivery unless PartialReliability is
// enabled).
type SCTPConfig struct {
	InboundStreams     uint16
	OutboundStreams    uint16
	NoDelay            *bool
	DelayedSACK        *sctp.DelayedSACK
	ReadBuffer         *int
	WriteBuffer        *int
	CloseTimeout       time.Duration
	PartialReliability *bool
}

// Dialer interface, see https://golang.org/pkg/net/#Dialer.Dial
type Dialer interface {
	// Dial connects to the address on the named network
	Dial(network, address string) (net.Conn, error)
	// DialContext bounds connection establishment. Cancellation after a successful
	// return does not affect the connection.
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

func getDialer(network string, timeout time.Duration, laddr net.Addr, partialReliability bool, sctpCfg *SCTPConfig) (Dialer, error) {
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
		return sctpSingleStreamDialer{LocalAddr: la, Timeout: timeout, PartialReliability: partialReliability, Config: sctpCfg}, nil
	default:
		return &net.Dialer{Timeout: timeout, LocalAddr: laddr}, nil
	}
}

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
	return newRestartSCTPConn(conn), nil
}

func (d sctpSingleStreamDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return sctpDialer(d).DialContext(ctx, network, address)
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
		return sctpListener{lis}, nil
	default:
		return net.Listen(network, address)
	}
}
