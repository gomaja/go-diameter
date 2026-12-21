// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package diamtest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/internal/transport"
)

const defaultCloseTimeout = 500 * time.Millisecond

type onceCloseListener struct {
	net.Listener
	once sync.Once
}

func (l *onceCloseListener) Close() error {
	err := net.ErrClosed
	l.once.Do(func() { err = l.Listener.Close() })
	return err
}

// A Server is a Diameter server for end-to-end tests. Legacy constructors
// choose a loopback port. NewEndpointServer uses the endpoint's bind address.
type Server struct {
	Network  string
	Addr     string
	Listener net.Listener
	TLS      *tls.Config
	Config   *diam.Server

	mu        sync.Mutex
	starting  bool
	started   bool
	closed    bool
	serveDone chan struct{}
	serveErr  error // read only after serveDone closes
}

// NewEndpointServer starts a server with the endpoint's transport and security
// policy. The endpoint owns its port (zero selects the Diameter default).
// Config owns the listener, so Listener remains nil. Call Close when finished.
func NewEndpointServer(ep diam.Endpoint, handler diam.Handler, parser *dict.Parser) (*Server, error) {
	if !ep.Valid() {
		return nil, diam.ErrInvalidEndpoint
	}
	a := ep.Address()
	addr := net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port)))
	if len(a.RemoteAddrs) != 0 {
		hosts := make([]string, len(a.RemoteAddrs))
		for i, ip := range a.RemoteAddrs {
			hosts[i] = ip.String()
			if ip.Is6() {
				hosts[i] = "[" + hosts[i] + "]"
			}
		}
		addr = strings.Join(hosts, "/") + ":" + strconv.Itoa(int(a.Port))
	}
	network := a.Family.Network(ep.Transport())
	s := &Server{
		Network: network, Addr: addr, started: true, serveDone: make(chan struct{}),
		Config: &diam.Server{Network: network, Addr: addr, Handler: handler, Dict: parser},
	}
	parent, cancel := context.WithCancel(context.Background())
	ctx := &listenContext{Context: parent, ready: make(chan struct{})}
	go func() {
		defer close(s.serveDone)
		defer cancel()
		s.serveErr = s.Config.ListenAndServeEndpoint(ctx, ep)
	}()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.ready:
		return s, nil
	case <-s.serveDone:
		return nil, s.serveErr
	case <-timer.C:
		cancel()
		_ = s.Config.Close()
		<-s.serveDone
		return nil, fmt.Errorf("diamtest: starting %s: %w", addr, context.DeadlineExceeded)
	}
}

// ListenAndServeEndpoint registers its listener-close callback with
// context.AfterFunc after binding. Use that point as the startup barrier
// without opening a probe association or reserving the port twice.
type listenContext struct {
	context.Context
	once  sync.Once
	ready chan struct{}
}

// The private parent carries only cancellation. Keep registration on this
// context so context.AfterFunc calls the method below.
func (*listenContext) Value(any) any { return nil }
func (c *listenContext) AfterFunc(f func()) func() bool {
	stop := context.AfterFunc(c.Context, f)
	c.once.Do(func() { close(c.ready) })
	return stop
}

// NewServer starts and returns a new Server.
// The caller should call Close when finished, to shut it down.
func NewServer(handler diam.Handler, dp *dict.Parser) *Server {
	return NewServerNetwork("tcp", handler, dp)
}

// NewUnstartedServer returns a new Server but doesn't start it.
//
// Config exposes accepted renewal hooks and RenewAcceptedCER; set them before
// starting the server. After changing its configuration, call Start or
// StartTLS.
//
// The caller should call Close when finished, to shut it down.
func NewUnstartedServer(handler diam.Handler, dp *dict.Parser) *Server {
	return NewUnstartedServerNetwork("tcp", handler, dp)
}

// NewServerNetwork starts and returns a new Server listening on specified network.
// The caller should call Close when finished, to shut it down.
func NewServerNetwork(network string, handler diam.Handler, dp *dict.Parser) *Server {
	ts := NewUnstartedServerNetwork(network, handler, dp)
	ts.Start()
	return ts
}

// NewUnstartedServerNetwork returns a new Server on the network but doesn't start it.
// For SCTP, Listener stays nil until Start. StartTLS panics with
// diam.ErrTLSOverSCTPUnsupported before binding a socket.
//
// After changing its configuration, the caller should call Start or
// StartTLS.
//
// The caller should call Close when finished, to shut it down.
func NewUnstartedServerNetwork(network string, handler diam.Handler, dp *dict.Parser) *Server {
	if len(network) == 0 {
		network = "tcp"
	}
	// Defer SCTP binding until Start so StartTLS can reject it on every OS.
	var ln net.Listener
	if !transport.IsSCTPNetwork(network) {
		ln = &onceCloseListener{Listener: newLocalListener(network)}
	}
	return &Server{
		Network:  network,
		Listener: ln,
		Config: &diam.Server{
			Network: network,
			Handler: handler,
			Dict:    dp,
		},
	}
}

func newLocalListener(network string) net.Listener {
	if len(network) == 0 {
		network = "tcp"
	}
	switch network {
	case "tcp6", "sctp6":
		l, err := diam.MultistreamListen(network, "[::1]:0")
		if err != nil {
			panic(fmt.Sprintf("diamtest: failed to listen on network %s: %v", network, err))
		}
		return l
	case "tcp4", "sctp4":
		l, err := diam.MultistreamListen(network, "127.0.0.1:0")
		if err != nil {
			panic(fmt.Sprintf("diamtest: failed to listen on network %s: %v", network, err))
		}
		return l
	}
	l, err := diam.MultistreamListen(network, "127.0.0.1:0")
	if err == nil {
		return l
	}
	// Fall back to IPv6 loopback for family-unspecified networks, as
	// net/http/httptest does. Report the IPv4 error only if IPv6 also fails.
	var fallback string
	switch network {
	case "sctp":
		fallback = "sctp6"
	case "tcp":
		fallback = "tcp6"
	default:
		panic(fmt.Sprintf("diamtest: failed to listen on network %s: %v", network, err))
	}
	l, err6 := diam.MultistreamListen(fallback, "[::1]:0")
	if err6 != nil {
		panic(fmt.Sprintf("diamtest: failed to listen on a port: %v", errors.Join(err, err6)))
	}
	return l
}

// Start starts a server from NewUnstartedServer.
func (s *Server) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.starting || s.started || s.Addr != "" {
		panic("Server already started")
	}
	if s.closed {
		panic("Server already closed")
	}
	if s.Listener == nil {
		s.Listener = newLocalListener(s.Network)
	}
	if _, wrapped := s.Listener.(*onceCloseListener); !wrapped {
		s.Listener = &onceCloseListener{Listener: s.Listener}
	}
	ln := s.Listener
	s.Addr = ln.Addr().String()
	s.starting = true
	s.started = true
	done := make(chan struct{})
	s.serveDone = done

	go func() {
		defer close(done)
		if err := s.Config.Serve(ln); err != nil && !errors.Is(err, diam.ErrServerClosed) {
			panic(err)
		}
	}()
}

// StartTLS starts TLS on a server from NewUnstartedServer.
func (s *Server) StartTLS() {
	s.mu.Lock()
	if s.starting || s.started || s.Addr != "" {
		s.mu.Unlock()
		panic("Server already started")
	}
	if s.closed {
		s.mu.Unlock()
		panic("Server already closed")
	}
	if transport.IsSCTPNetwork(s.Network) ||
		(s.Config != nil && transport.IsSCTPNetwork(s.Config.Network)) ||
		(s.Listener != nil && transport.IsSCTPNetwork(s.Listener.Addr().Network())) {
		s.mu.Unlock()
		panic(diam.ErrTLSOverSCTPUnsupported)
	}
	s.starting = true
	baseTLS := s.TLS
	baseListener := s.Listener
	s.mu.Unlock()

	cert, err := newLocalhostCertificate()
	if err != nil {
		s.mu.Lock()
		s.starting = false
		s.mu.Unlock()
		panic(fmt.Sprintf("diamtest: NewTLSServer: %v", err))
	}
	var tlsCfg *tls.Config
	if baseTLS != nil {
		tlsCfg = diam.TLSConfigClone(baseTLS)
	} else {
		tlsCfg = new(tls.Config)
	}
	if len(tlsCfg.Certificates) == 0 {
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	tlsListener := &onceCloseListener{Listener: tls.NewListener(baseListener, tlsCfg)}

	s.mu.Lock()
	if s.closed {
		s.starting = false
		s.mu.Unlock()
		_ = tlsListener.Close()
		panic("Server already closed")
	}
	s.TLS = tlsCfg
	s.Listener = tlsListener
	s.Addr = tlsListener.Addr().String()
	s.started = true
	done := make(chan struct{})
	s.serveDone = done
	s.mu.Unlock()

	go func() {
		defer close(done)
		if err := s.Config.Serve(tlsListener); err != nil && !errors.Is(err, diam.ErrServerClosed) {
			panic(err)
		}
	}()
}

// CloseContext shuts down the server, closes any unstarted listener, drains
// established connections within ctx (aborting remaining transports if ctx
// expires), and waits for the serve goroutine to exit.
func (s *Server) CloseContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	s.closed = true
	started := s.started
	serveDone := s.serveDone
	ln := s.Listener
	s.mu.Unlock()

	if !started {
		var errs []error
		if ln != nil {
			if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		if s.Config != nil {
			if err := s.Config.Close(); err != nil && !errors.Is(err, diam.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}

	var errs []error
	if err := s.Config.Shutdown(ctx); err != nil && !errors.Is(err, diam.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
		errs = append(errs, err)
	}
	if ln != nil {
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if serveDone != nil {
		select {
		case <-serveDone:
			if err := s.serveErr; err != nil && !errors.Is(err, diam.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		case <-ctx.Done():
			errs = append(errs, ctx.Err())
		}
	}
	return errors.Join(errs...)
}

// Close shuts down the server, closes its listener even if never started,
// drains established connections with a bounded grace period (aborting any
// remaining transports on timeout), and joins the serve goroutine.
func (s *Server) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCloseTimeout)
	defer cancel()
	if err := s.CloseContext(ctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		panic(err)
	}
}

func newLocalhostCertificate() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"go-diameter"},
		},
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		},
		BasicConstraintsValid: true,
		DNSNames:              []string{"example.com", "localhost"},
		IPAddresses: []net.IP{
			net.ParseIP("127.0.0.1"),
			net.ParseIP("::1"),
		},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return tls.X509KeyPair(certPEM, keyPEM)
}
