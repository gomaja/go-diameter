// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Diameter client.

package diam

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"github.com/gomaja/go-diameter/diam/dict"
)

// DialNetwork connects to the peer pointed to by network & addr and returns the Conn that
// can be used to send diameter messages. Incoming messages are handled
// by the handler, which is typically nil and DefaultServeMux is used.
// If dict is nil, the shared, initially base-only dict.Default is used.
// Pass an explicitly selected parser for application dictionaries.
// DialNetwork never offers PR-SCTP; use Server.SCTPPartialReliability to opt in.
func DialNetwork(network, addr string, handler Handler, dp *dict.Parser) (Conn, error) {
	return DialExt(network, addr, handler, dp, 0, nil)
}

// DialNetworkBind never offers PR-SCTP; use Server.SCTPPartialReliability to opt in.
func DialNetworkBind(network, laddr, raddr string, handler Handler, dp *dict.Parser) (Conn, error) {
	var (
		err     error
		netAddr net.Addr
	)

	if laddr != "" {
		netAddr, err = resolveAddress(network, laddr)
		if err != nil {
			return nil, err
		}
	}
	return DialExt(network, raddr, handler, dp, 0, netAddr)
}

// DialNetworkTimeout never offers PR-SCTP; use Server.SCTPPartialReliability to opt in.
func DialNetworkTimeout(network, addr string, handler Handler, dp *dict.Parser, timeout time.Duration) (Conn, error) {
	return DialExt(network, addr, handler, dp, timeout, nil)
}

// Dial connects to the peer pointed to by addr and returns the Conn that
// can be used to send diameter messages. Incoming messages are handled
// by the handler, which is typically nil and DefaultServeMux is used.
// If dict is nil, the shared, initially base-only dict.Default is used.
// Pass an explicitly selected parser for application dictionaries.
func Dial(addr string, handler Handler, dp *dict.Parser) (Conn, error) {
	return DialNetwork("tcp", addr, handler, dp)
}

func DialTimeout(addr string, handler Handler, dp *dict.Parser, timeout time.Duration) (Conn, error) {
	return DialNetworkTimeout("tcp", addr, handler, dp, timeout)
}

// DialExt - extended dial API connects to the peer pointed to by network &
// addr and returns the Conn that can be used to send diameter messages.
// Incoming messages are handled by the handler, which is typically nil and
// DefaultServeMux is used. Allows binding dailer socket to given laddr.
// If dict is nil, the shared, initially base-only dict.Default is used.
// Pass an explicitly selected parser for application dictionaries.
// DialExt never offers PR-SCTP; use Server.SCTPPartialReliability to opt in.
func DialExt(
	network, addr string, handler Handler, dp *dict.Parser, timeout time.Duration, laddr net.Addr) (Conn, error) {

	srv := &Server{Network: network, Addr: addr, Handler: handler, Dict: dp, LocalAddr: laddr}
	return dial(srv, timeout)
}

// dial network wrapper. Binds the outgoing socket to srv.LocalAddr.
func dial(srv *Server, timeout time.Duration) (Conn, error) {
	return dialBind(srv, srv.LocalAddr, timeout)
}

// dialBind is dial with an explicit local address, so a caller can override
// srv.LocalAddr for one call without mutating or copying srv (which holds a
// mutex and listener state and must not be copied).
func dialBind(srv *Server, laddr net.Addr, timeout time.Duration) (Conn, error) {
	return srv.dialContext(context.Background(), laddr, timeout)
}

// DialContext opens a connection. The context bounds connection establishment;
// cancelling it after a successful return does not affect the connection.
func (srv *Server) DialContext(ctx context.Context) (Conn, error) {
	return srv.dialContext(ctx, srv.LocalAddr, 0)
}

func (srv *Server) dialContext(ctx context.Context, laddr net.Addr, timeout time.Duration) (Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	network := srv.Network
	if len(network) == 0 {
		network = "tcp"
	}
	addr := defaultTransportAddress(srv.Addr, false)
	var rw net.Conn
	var err error
	dialer, err := getMultistreamDialer(network, timeout, laddr, srv.SCTPPartialReliability, srv.SCTPConfig)
	if err != nil {
		return nil, err
	}
	rw, err = dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, dialContextError(ctx, err)
	}
	return srv.serveConn(rw), nil
}

// serveConn starts serving rw, opened by the caller, and returns the Conn
// that writes to it.
func (srv *Server) serveConn(rw net.Conn) Conn {
	c := srv.newConn(rw)
	go c.serve()
	return c.writer
}

// DialTLS is the same as Dial, but for TLS. A blank address uses port 5868
// (RFC 6733 §2.1, Verified Erratum 3997).
func DialTLS(addr, certFile, keyFile string, handler Handler, dp *dict.Parser) (Conn, error) {
	return DialTLSExt("tcp", addr, certFile, keyFile, handler, dp, 0, nil)
}

// DialTLSTimeout is the same as DialTimeout, but for TLS.
func DialTLSTimeout(addr, certFile, keyFile string, handler Handler, dp *dict.Parser, timeout time.Duration) (Conn, error) {
	return DialTLSExt("tcp", addr, certFile, keyFile, handler, dp, timeout, nil)
}

// DialNetworkTLS is the same as DialNetwork, but for TLS.
// DialNetworkTLS never offers PR-SCTP; use Server.SCTPPartialReliability to opt in.
func DialNetworkTLS(network, addr, certFile, keyFile string, handler Handler, dp *dict.Parser) (Conn, error) {
	return DialTLSExt(network, addr, certFile, keyFile, handler, dp, 0, nil)
}

// DialTLSExt is the same as DialExt, but for TLS.
// DialTLSExt never offers PR-SCTP; use Server.SCTPPartialReliability to opt in.
func DialTLSExt(
	network,
	addr,
	certFile,
	keyFile string,
	handler Handler,
	dp *dict.Parser,
	timeout time.Duration,
	laddr net.Addr) (Conn, error) {

	srv := &Server{Network: network, Addr: addr, Handler: handler, Dict: dp, LocalAddr: laddr}
	return dialTLS(srv, certFile, keyFile, timeout)
}

// DialTLSConfig is the same as DialTLS, but accepts a tls.Config for customizing
// TLS behavior such as server certificate verification.
func DialTLSConfig(addr, certFile, keyFile string, handler Handler, dp *dict.Parser, tlsConfig *tls.Config) (Conn, error) {
	srv := &Server{Network: "tcp", Addr: addr, Handler: handler, Dict: dp, TLSConfig: tlsConfig}
	return dialTLS(srv, certFile, keyFile, 0)
}

// dialTLS completes transport establishment and the TLS handshake within one
// unified timeout budget before returning a Conn.
func dialTLS(srv *Server, certFile, keyFile string, timeout time.Duration) (Conn, error) {
	ctx := context.Background()
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	return srv.dialTLSContext(ctx, certFile, keyFile, 0)
}

// DialTLSContext is DialContext with TLS. The context also bounds the TLS
// handshake and has no effect on the connection after a successful return.
func (srv *Server) DialTLSContext(ctx context.Context, certFile, keyFile string) (Conn, error) {
	return srv.dialTLSContext(ctx, certFile, keyFile, 0)
}

func (srv *Server) dialTLSContext(ctx context.Context, certFile, keyFile string, timeout time.Duration) (Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var err error
	network := srv.Network
	if len(network) == 0 {
		network = "tcp"
	}
	addr := defaultTransportAddress(srv.Addr, true)
	config := clientTLSConfig(addr, srv.TLSConfig)
	if len(certFile) != 0 {
		config.Certificates = make([]tls.Certificate, 1)
		config.Certificates[0], err = tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
	}

	var rw net.Conn
	dialer, err := getDialer(network, timeout, srv.LocalAddr, srv.SCTPPartialReliability, srv.SCTPConfig)
	if err != nil {
		return nil, err
	}
	rw, err = dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, dialContextError(ctx, err)
	}
	// Apply configured SCTP stream-buffer limits before TLS negotiation so
	// cross-stream buffering is bounded during the handshake as well.
	if sctpConn := unwrapSCTPConn(rw); sctpConn != nil {
		limits := srv.DecodeLimits
		if limits.MaxBufferedStreamBytes > 0 || limits.MaxBufferedStreams > 0 {
			sctpConn.SetStreamBufferLimits(limits.MaxBufferedStreamBytes, limits.MaxBufferedStreams)
		}
	}
	conn := tls.Client(rw, config)
	// Complete the TLS handshake synchronously before exposing the connection
	// so handshake failures surface directly and Conn.TLS() is populated
	// without racing Serve (RFC 6733 §2.1).
	if err, canceled := handshakeTLSContext(ctx, conn); err != nil {
		// Preserve genuine TLS negotiation/verification errors even if ctx
		// expires right after HandshakeContext returns; only coerce to
		// ctx.Err() when cancellation or timeout actually interrupted it.
		retErr := err
		if canceled || isTimeoutError(err) {
			retErr = dialContextError(ctx, err)
		}
		_ = abortUnderlying(rw)
		return nil, retErr
	}
	return srv.serveConn(conn), nil
}

// TLS closes its underlying connection when ctx expires. SCTP Close waits for
// graceful shutdown, so abort it concurrently instead (RFC 9260 §9.1).
// The bool reports whether cancellation/abort interrupted the handshake.
func handshakeTLSContext(ctx context.Context, conn *tls.Conn) (error, bool) {
	return handshakeTLSContextWith(ctx, conn.NetConn(), conn.HandshakeContext)
}

func handshakeTLSContextWith(ctx context.Context, raw net.Conn, handshake func(context.Context) error) (error, bool) {
	aborter, ok := raw.(interface{ Abort() error })
	if !ok {
		err := handshake(ctx)
		return err, err != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded))
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = aborter.Abort(); close(done) })
	err := handshake(ctx)
	aborted := !stop()
	if aborted {
		<-done
		// If the handshake already failed with a genuine TLS negotiation or
		// certificate verification error (not a close/timeout/cancellation
		// caused by our abort), preserve that error even though ctx expired
		// concurrently before stop() executed.
		if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) &&
			!errors.Is(err, context.Canceled) && !isTimeoutError(err) && !isFatalSCTPWriteError(err) {
			return err, false
		}
		// The abort callback already tore down the underlying association:
		// never return a successful handshake on an aborted connection.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr, true
		}
		if err != nil {
			return err, true
		}
		return net.ErrClosed, true
	}
	if err == nil {
		return nil, false
	}
	return err, errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// A socket deadline can expire before the context timer publishes ctx.Err().
// Preserve the context error contract even when net returns a poll timeout.
func dialContextError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var timeout net.Error
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) && errors.As(err, &timeout) && timeout.Timeout() {
		return context.DeadlineExceeded
	}
	return err
}

// defaultTransportAddress applies RFC 6733 §2.1 and Verified Erratum 3997.
func defaultTransportAddress(addr string, secure bool) string {
	if addr != "" {
		return addr
	}
	if secure {
		return ":5868"
	}
	return ":3868"
}

func clientTLSConfig(addr string, cfg *tls.Config) *tls.Config {
	config := TLSConfigClone(cfg)
	if config == nil {
		config = new(tls.Config)
	}
	if config.ServerName == "" && !config.InsecureSkipVerify {
		config.ServerName = tlsServerName(addr)
	}
	return config
}

func tlsServerName(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(addr, "[]")
}

// Dial opens an outgoing connection using srv as the client configuration.
// Honors srv.Network, srv.Addr, srv.Handler, srv.Dict, srv.LocalAddr,
// srv.ReadTimeout and srv.WriteTimeout. The timeout argument bounds the
// connect phase only; 0 means no connect timeout.
//
// If srv.Network is blank, "tcp" is used. If srv.Addr is blank, ":3868" is
// used.
func (srv *Server) Dial(timeout time.Duration) (Conn, error) {
	return dial(srv, timeout)
}

// DialBind is like Dial, but binds the outgoing socket to the local address
// laddr, given as ip:port. laddr takes precedence over srv.LocalAddr for this
// call only; srv is not modified. A blank laddr falls back to srv.LocalAddr,
// making the call equivalent to Dial.
func (srv *Server) DialBind(laddr string, timeout time.Duration) (Conn, error) {
	if laddr == "" {
		return dial(srv, timeout)
	}
	netAddr, err := resolveAddress(srv.Network, laddr)
	if err != nil {
		return nil, err
	}
	return dialBind(srv, netAddr, timeout)
}

// DialTLS opens an outgoing TLS connection using srv as the client
// configuration. Honors the same srv fields as Dial, plus srv.TLSConfig.
// certFile and keyFile are optional; when empty, srv.TLSConfig is used as-is.
// A blank address uses port 5868 (RFC 6733 §2.1, Verified Erratum 3997).
func (srv *Server) DialTLS(certFile, keyFile string, timeout time.Duration) (Conn, error) {
	return dialTLS(srv, certFile, keyFile, timeout)
}

// errNilConn is returned by NewConn for a nil net.Conn.
var errNilConn = errors.New("diam: nil net.Conn")

// NewConn is like Dial, but using an already open net.Conn. Honors
// srv.Handler, srv.Dict, srv.ReadTimeout, srv.WriteTimeout and srv.Logger.
func (srv *Server) NewConn(rw net.Conn) (Conn, error) {
	if rw == nil {
		return nil, errNilConn
	}
	return srv.serveConn(rw), nil
}

// NewConn is the same as Dial, but using an already open net.Conn.
func NewConn(rw net.Conn, addr string, handler Handler, dp *dict.Parser) (Conn, error) {
	srv := &Server{Addr: addr, Handler: handler, Dict: dp}
	return srv.NewConn(rw)
}
