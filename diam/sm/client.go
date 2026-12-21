// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package sm

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/internal/base"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
	"github.com/gomaja/go-diameter/diam/internal/transport"
	"github.com/gomaja/go-diameter/diam/internal/watchdog"
	"github.com/gomaja/go-sctp"
)

var (
	// ErrMissingStateMachine is returned by Dial or DialTLS when
	// the Client does not have a valid StateMachine set.
	ErrMissingStateMachine = errors.New("client state machine is nil")

	// ErrHandshakeTimeout is returned by Dial or DialTLS when the
	// client does not receive a handshake answer from the server.
	//
	// If the client is configured to retransmit messages, the
	// handshake timeout only occurs after all retransmits are
	// attempted and none has an aswer.
	ErrHandshakeTimeout = errors.New("handshake timeout (no response)")
)

var testHookClientBeforeStart func(*acceptedHandshake)

// A Client is a diameter client that automatically performs a handshake
// with the server after the connection is established.
//
// It sends a Capabilities-Exchange-Request with the AVPs defined in it,
// and expects a Capabilities-Exchange-Answer with a success (2001) result
// code. If enabled, the client will send Device-Watchdog-Request messages
// in background until the connection is terminated.
//
// By default, CER retransmission and watchdog are disabled. CER retransmission
// is enabled by setting MaxRetransmits to a number greater than zero, and
// watchdog is enabled by setting EnableWatchdog to true. Watchdog DWRs are
// never retransmitted (RFC 3539 §3.4.1). For accepted connections, enable
// Settings.EnableWatchdog on the server StateMachine instead.
//
// RFC 3539 Appendix A's INITIAL and REOPEN states belong to a managed
// connection lifecycle. Client starts its watchdog after the handshake and
// does not reconnect connections it has closed.
//
// On native TCP and TLS connections, supervision observes transport loss when
// the message reader next reads the socket. A running sequential callback or a
// reader waiting for concurrent dispatch capacity can delay that observation;
// watchdog timers and Disconnect deadlines remain active. Calling CloseNotify
// on the connection, also from a callback, makes the connection read ahead of
// dispatch, so that loss is seen while a callback runs unless earlier data
// still awaits dispatch (see diam.CloseNotifier).
// MultistreamConn connections report loss through their transport.
// Without read-ahead, ReadTimeout resets for each message read: a deadline that
// expires during blocked dispatch can be replaced when reading resumes, without
// observing a timeout.
//
// A custom message handler for Device-Watchdog-Answer (DWA) can be registered.
// With watchdog enabled, Client handles DWA on its connections first.
// For custom connections whose LocalAddr is neither a TCP nor SCTP address,
// LocalAddr.String must contain literal IP addresses. An unparseable host
// causes the capability exchange handshake to fail. Configure Settings.HostIPAddresses
// explicitly when the transport cannot supply usable IP addresses.
type Client struct {
	Runtime            *diam.Runtime
	Dict               *dict.Parser  // Selected parser; nil uses the shared, initially base-only dict.Default
	Handler            *StateMachine // Message handler
	MaxRetransmits     uint          // Maximum CER handshake retransmissions before aborting
	RetransmitInterval time.Duration // Interval between CER handshake retransmissions (default 1s)
	EnableWatchdog     bool          // Enable automatic DWR
	WatchdogInterval   time.Duration // RFC 3539 §3.4.1 Twinit; default 30s, minimum 6s, with ±2s jitter
	WatchdogStream     uint          // Stream to send DWR on (for multistreaming protocols), default is 0
	// SupportedVendorID overrides Settings.SupportedVendorID when non-nil.
	// Configured AVPs are sent exactly as supplied, including order and repetitions.
	SupportedVendorID []*diam.AVP
	// If any application slice is non-nil, these three slices replace the
	// Settings application slices for CER. Values are sent exactly as supplied;
	// a non-nil empty slice is explicit. Dial rejects malformed VSAI groups
	// before opening the connection (RFC 6733 §6.11, Verified Erratum 4808).
	AcctApplicationID           []*diam.AVP
	AuthApplicationID           []*diam.AVP
	VendorSpecificApplicationID []*diam.AVP
	InbandSecurityID            uint32      // Inband-Security-Id for CER: 0=omit unless DTLS, 1=established TLS or DTLS (RFC 6733 §§5.3.1, 6.10)
	TLSConfig                   *tls.Config // Used by DialTLS methods. Incompatible with SCTP.

	// SCTPPartialReliability offers PR-SCTP when dialing SCTP; ignored for TCP.
	// The peer may decline without an error. See diam.Server.SCTPPartialReliability
	// for the default, delivery implications, and access to PRSupported.
	SCTPPartialReliability bool

	// SCTPConfig configures SCTP association parameters when dialing SCTP.
	// Ignored for TCP/TLS-over-TCP.
	SCTPConfig *diam.SCTPConfig

	// SCTPWriteTimeoutPolicy controls how SCTP write timeouts tear down
	// associations. See diam.Server.SCTPWriteTimeoutPolicy.
	SCTPWriteTimeoutPolicy diam.SCTPWriteTimeoutPolicy

	// DecodeLimits bounds wire message decoding on dialed connections.
	DecodeLimits diam.DecodeLimits

	// MaxConcurrentHandlers controls handler dispatch concurrency on dialed
	// connections, forwarded to diam.Server.MaxConcurrentHandlers:
	//   - 0 (default): sequential dispatch on the reader goroutine
	//   - > 0: separate limits for application requests and answers by default.
	//     With Settings.InlineApplicationDispatch they share one limit. Base
	//     controls keep separate workers, but a blocked application frame
	//     can delay reads of later controls and answers.
	//   - < 0: unbounded application concurrency
	MaxConcurrentHandlers int

	// MaxQueuedHandlers optionally bounds the per-connection application queue
	// on dialed connections when MaxConcurrentHandlers > 0. Zero defaults to
	// max(MaxConcurrentHandlers*4, 64). InlineApplicationDispatch bypasses
	// application queues. The limit still sizes the control reply queue.
	// Forwarded to diam.Server.MaxQueuedHandlers.
	MaxQueuedHandlers int

	// Watchdog optionally configures per-client RFC 3539 watchdog policy.
	// When non-nil, Watchdog takes precedence over EnableWatchdog,
	// WatchdogInterval, and WatchdogStream.
	Watchdog *WatchdogConfig

	// ReadTimeout is the maximum duration for reading a message from the
	// peer. Zero means no read deadline.
	ReadTimeout time.Duration

	// WriteTimeout is the maximum duration for writing a message to the
	// peer. Zero means no write deadline.
	//
	// Writes are serialized on a per-connection mutex, so an unbounded
	// write to a peer that has stopped draining its socket blocks every
	// other sender behind it — including the watchdog's DWR, which would
	// otherwise never reach its own timeout. Setting this bounds that.
	//
	WriteTimeout time.Duration

	// OnWatchdogEvent, when non-nil, observes client-side watchdog outcomes.
	// The callback may be called by the watchdog and message-handler goroutines,
	// so it must be concurrency-safe and return promptly. Events carry no
	// Diameter message or AVP payload.
	OnWatchdogEvent func(WatchdogEvent)
	// OnWatchdogConnEvent observes the same events with the connection that
	// produced each event. Like OnWatchdogEvent, it must be concurrency-safe
	// and return promptly. The existing callback runs first when both are set.
	OnWatchdogConnEvent func(diam.Conn, WatchdogEvent)

	// Logger receives the records of the connections the client opens, as
	// diam.Server.Logger does for a server. Nil uses slog.Default.
	Logger *slog.Logger

	defaultsOnce   sync.Once
	watchdogTiming *watchdogTiming // unexported test override for short timers
}

// WatchdogEvent identifies a bounded watchdog outcome from the
// RFC 6733 Sections 5.5.1-5.5.3 and RFC 3539 Section 3.4.1 exchange.
type WatchdogEvent string

const (
	WatchdogRequestSent    WatchdogEvent = "request_sent"
	WatchdogAnswerReceived WatchdogEvent = "answer_received"
	WatchdogInvalidAnswer  WatchdogEvent = "invalid_answer"
	WatchdogWriteFailed    WatchdogEvent = "write_failed"
	WatchdogSuspect        WatchdogEvent = "suspect"   // RFC 3539 Appendix A: outstanding DWR at Tw expiration
	WatchdogRecovered      WatchdogEvent = "recovered" // RFC 3539 Appendix A: traffic received in SUSPECT
	WatchdogTimedOut       WatchdogEvent = "timeout"   // RFC 3539 Appendix A: DOWN after another Tw expiration
)

func (cli *Client) emitWatchdog(c diam.Conn, event WatchdogEvent) {
	if cli.OnWatchdogEvent != nil {
		cli.OnWatchdogEvent(event)
	}
	if cli.OnWatchdogConnEvent != nil {
		cli.OnWatchdogConnEvent(c, event)
	}
}

// Dial calls the address set as ip:port, performs a handshake and optionally
// start a watchdog goroutine in background.
func (cli *Client) Dial(addr string) (diam.Conn, error) {
	return cli.DialContext(context.Background(), "tcp", addr, nil)
}

// DialNetwork calls the network address set as ip:port, performs a handshake and optionally
// start a watchdog goroutine in background.
func (cli *Client) DialNetwork(network, addr string) (diam.Conn, error) {
	return cli.DialContext(context.Background(), network, addr, nil)
}

// DialNetworkBind calls the network address set as ip:port, performs a handshake and optionally
// start a watchdog goroutine in background.
func (cli *Client) DialNetworkBind(network, laddr, raddr string) (diam.Conn, error) {
	if cli.TLSConfig != nil && transport.IsSCTPNetwork(network) {
		return nil, diam.ErrTLSOverSCTPUnsupported
	}
	return cli.dial(func(activity *watchdogActivity) (diam.Conn, error) {
		return cli.server(network, raddr, nil, activity).DialBind(laddr, 0)
	})
}

// DialTimeout is like Dial, but with timeout
func (cli *Client) DialTimeout(addr string, timeout time.Duration) (diam.Conn, error) {
	return cli.DialExt("tcp", addr, timeout, nil)
}

// DialTLS is like Dial, but using TLS.
func (cli *Client) DialTLS(addr, certFile, keyFile string) (diam.Conn, error) {
	return cli.DialTLSExt("tcp", addr, certFile, keyFile, 0, nil)
}

// DialTLSTimeout is like DialTimeout, but using TLS.
func (cli *Client) DialTLSTimeout(addr, certFile, keyFile string, timeout time.Duration) (diam.Conn, error) {
	return cli.DialTLSExt("tcp", addr, certFile, keyFile, timeout, nil)
}

// DialNetworkTLS calls the network address set as ip:port, performs a handshake and optionally
// start a watchdog goroutine in background.
func (cli *Client) DialNetworkTLS(network, addr, certFile, keyFile string, laddr net.Addr) (diam.Conn, error) {
	return cli.DialTLSExt(network, addr, certFile, keyFile, 0, laddr)
}

// DialExt - Optionally binds client to laddr, calls the network address set as ip:port,
// performs a handshake and optionally start a watchdog goroutine in background.
func (cli *Client) DialExt(network, addr string, timeout time.Duration, laddr net.Addr) (diam.Conn, error) {
	if cli.TLSConfig != nil && transport.IsSCTPNetwork(network) {
		return nil, diam.ErrTLSOverSCTPUnsupported
	}

	return cli.dial(func(activity *watchdogActivity) (diam.Conn, error) {
		return cli.server(network, addr, laddr, activity).Dial(timeout)
	})
}

// DialTLSExt - Optionally binds client to laddr, calls the network address set as ip:port, performs a
// handshake and optionally start a watchdog goroutine in background.
func (cli *Client) DialTLSExt(
	network, addr, certFile, keyFile string, timeout time.Duration, laddr net.Addr) (diam.Conn, error) {
	if transport.IsSCTPNetwork(network) {
		return nil, diam.ErrTLSOverSCTPUnsupported
	}

	return cli.dial(func(activity *watchdogActivity) (diam.Conn, error) {
		return cli.server(network, addr, laddr, activity).DialTLS(certFile, keyFile, timeout)
	})
}

// DialContext connects and completes CER/CEA capability exchange (RFC 6733
// §5.3). The context bounds transport establishment and all CER retransmissions.
// Cancellation closes an unfinished connection. After a successful return,
// cancelling ctx has no effect on the connection or its watchdog. If CEA
// acceptance wins the race with cancellation, OnHandshake may run even when
// DialContext returns ctx.Err(); cancellation cannot stop application callbacks.
func (cli *Client) DialContext(ctx context.Context, network, addr string, laddr net.Addr) (diam.Conn, error) {
	if cli.TLSConfig != nil && transport.IsSCTPNetwork(network) {
		return nil, diam.ErrTLSOverSCTPUnsupported
	}

	return cli.dialContext(ctx, func(activity *watchdogActivity) (diam.Conn, error) {
		return cli.server(network, addr, laddr, activity).DialContext(ctx)
	})
}

// DialTLSContext is DialContext with TLS. The context also bounds the TLS
// handshake. Cancellation after a successful return has no effect.
func (cli *Client) DialTLSContext(ctx context.Context, network, addr, certFile, keyFile string, laddr net.Addr) (diam.Conn, error) {
	if transport.IsSCTPNetwork(network) {
		return nil, diam.ErrTLSOverSCTPUnsupported
	}

	return cli.dialContext(ctx, func(activity *watchdogActivity) (diam.Conn, error) {
		return cli.server(network, addr, laddr, activity).DialTLSContext(ctx, certFile, keyFile)
	})
}

// DialEndpoint establishes and authorizes ep before sending CER.
func (cli *Client) DialEndpoint(ctx context.Context, ep diam.Endpoint) (diam.Conn, error) {
	return cli.dialContext(ctx, func(activity *watchdogActivity) (diam.Conn, error) {
		return cli.server("", "", nil, activity).DialEndpoint(ctx, ep)
	})
}

// AdoptConn takes ownership of raw and applies ep before sending CER.
func (cli *Client) AdoptConn(ctx context.Context, raw net.Conn, ep diam.Endpoint) (diam.Conn, error) {
	adopted := false
	c, err := cli.dialContext(ctx, func(activity *watchdogActivity) (diam.Conn, error) {
		adopted = true
		return cli.server("", "", nil, activity).AdoptConn(ctx, raw, ep, diam.RoleClient)
	})
	if !adopted && raw != nil {
		if _, _, checkErr := transport.InspectConn(raw); checkErr == nil {
			_ = raw.Close()
		}
	}
	return c, err
}

// NewConn is like Dial, but using an already open net.Conn.
func (cli *Client) NewConn(rw net.Conn, addr string) (diam.Conn, error) {
	return cli.dial(func(activity *watchdogActivity) (diam.Conn, error) {
		srv := cli.server("", addr, nil, activity)
		// A legacy caller can supply a lazy TLS client. Resolve the advertised
		// address first, then establish TLS before the reader and CER share it.
		raw, secure, err := transport.InspectConn(rw)
		if err != nil || !secure {
			return srv.NewConn(rw)
		}
		switch raw.(type) {
		case *sctp.Conn, *diam.SCTPConn:
			return srv.NewConn(rw) // reject TLS over SCTP before any handshake
		}
		if len(cli.Handler.baseCaps.HostIPAddresses) == 0 {
			if _, err = getLocalAddresses(rw); err != nil {
				_ = rw.Close()
				return nil, fmt.Errorf("diameter handshake failure: %w", err)
			}
		}
		if err = transport.EstablishLegacyTLS(rw, cli.WriteTimeout); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return srv.NewConn(rw)
	})
}

// server builds the diam.Server template used to open outgoing connections,
// carrying the client's dictionary, handler, I/O timeouts and logger.
func (cli *Client) server(network, addr string, laddr net.Addr, activity *watchdogActivity) *diam.Server {
	var handler diam.Handler = cli.Handler
	if activity != nil {
		handler = activityHandler{StateMachine: cli.Handler, activity: activity}
	}
	return &diam.Server{
		Runtime:                cli.Runtime,
		SCTPPartialReliability: cli.SCTPPartialReliability,
		SCTPConfig:             cli.SCTPConfig,
		SCTPWriteTimeoutPolicy: cli.SCTPWriteTimeoutPolicy,
		DecodeLimits:           cli.DecodeLimits,
		MaxConcurrentHandlers:  cli.MaxConcurrentHandlers,
		MaxQueuedHandlers:      cli.MaxQueuedHandlers,
		Network:                network,
		Addr:                   addr,
		Handler:                handler,
		Dict:                   cli.Dict,
		LocalAddr:              laddr,
		TLSConfig:              cli.TLSConfig,
		ReadTimeout:            cli.ReadTimeout,
		WriteTimeout:           cli.WriteTimeout,
		Logger:                 cli.Logger,
	}
}

type dialFunc func(*watchdogActivity) (diam.Conn, error)

func (cli *Client) dial(f dialFunc) (diam.Conn, error) {
	return cli.dialContext(context.Background(), f)
}

func (cli *Client) dialContext(ctx context.Context, f dialFunc) (diam.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := cli.validate(); err != nil {
		return nil, err
	}
	activity := newWatchdogActivity()
	activity.capabilities = cli.capabilitySettings(nil)
	c, err := f(activity)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return c, err
	}
	c, err = cli.handshakeContext(ctx, c, activity)
	return c, err
}

func (cli *Client) effectiveWatchdogConfig() WatchdogConfig {
	if cli.Watchdog != nil {
		return *cli.Watchdog
	}
	return WatchdogConfig{
		Enabled:  cli.EnableWatchdog,
		Interval: cli.WatchdogInterval,
		Stream:   cli.WatchdogStream,
	}
}

func (cli *Client) validate() error {
	if cli.Handler == nil {
		return ErrMissingStateMachine
	}
	// Concurrent Dials share Client configuration. Publish the defaults once
	// before any connection starts reading them.
	cli.defaultsOnce.Do(func() {
		if cli.Dict == nil {
			cli.Dict = dict.Default
		}
		if cli.RetransmitInterval == 0 {
			cli.RetransmitInterval = time.Second
		}
		if cli.WatchdogInterval == 0 {
			// RFC 3539 §3.4.1 [1] default Twinit.
			cli.WatchdogInterval = watchdog.DefaultTw
		}
	})
	if cli.RetransmitInterval < 0 {
		return fmt.Errorf("client: negative RetransmitInterval %s", cli.RetransmitInterval)
	}
	if cli.InbandSecurityID > 1 {
		return fmt.Errorf("client: invalid InbandSecurityID %d (RFC 6733 §6.10 defines 0 or 1)", cli.InbandSecurityID)
	}
	if _, err := validateWatchdogConfig(cli.effectiveWatchdogConfig(), cli.watchdogTiming, nil); err != nil {
		return err
	}
	if err := base.ValidateCapabilities(cli.rawCapabilitySettings(nil)); err != nil {
		return fmt.Errorf("client: invalid capabilities configuration: %w", err)
	}
	return nil
}

func (cli *Client) handshake(c diam.Conn, activity *watchdogActivity) (diam.Conn, error) {
	return cli.handshakeContext(context.Background(), c, activity)
}

func (cli *Client) handshakeContext(ctx context.Context, c diam.Conn, activity *watchdogActivity) (conn diam.Conn, err error) {
	// Commit cancellation in the core before closing the transport, so a CEA
	// already queued on another worker cannot publish after cancellation.
	closed := make(chan struct{})
	cancelDial := func() {
		if state := activity.state(); state != nil {
			batch := state.prepare(protocol.Input{Kind: protocol.Abort})
			abortDial(c)
			state.run(batch)
		} else {
			abortDial(c)
		}
	}
	closeConn := func() {
		if ctx.Err() != nil {
			cancelDial()
		} else {
			c.Close()
		}
	}
	stop := context.AfterFunc(ctx, func() { cancelDial(); close(closed) })
	defer func() {
		if !stop() {
			<-closed
		}
		if ctx.Err() != nil {
			cancelDial()
			conn, err = nil, ctx.Err()
		}
		activity.release()
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var hostAddresses []datatype.Address
	if len(cli.Handler.baseCaps.HostIPAddresses) > 0 {
		hostAddresses = base.CloneAddresses(cli.Handler.baseCaps.HostIPAddresses)
	} else {
		hostAddresses, err = getLocalAddresses(c)
		if err != nil {
			closeConn()
			return nil, fmt.Errorf("diameter handshake failure: %w", err)
		}
	}

	cfg := activity.capabilities
	cfg.HostIPAddresses = hostAddresses
	state, batch, err := cli.newCore(c, cfg)
	if err != nil {
		closeConn()
		return nil, err
	}
	if testHookClientBeforeStart != nil {
		testHookClientBeforeStart(state)
	}
	activity.install(state)
	activity.release()
	// NewConn waits for the first CER writer before returning its result.
	// Signal cerWriteDone unconditionally on exit so any early CEA waiting on
	// the receive goroutine proceeds immediately on the receive lifecycle.
	func() {
		defer state.finishInitialCERWrite()
		state.run(batch)
	}()
	state.mu.Lock()
	writeErr := state.initialCERErr
	state.mu.Unlock()
	if writeErr != nil {
		closeConn()
		return nil, writeErr
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case err := <-state.handshake:
		if err != nil {
			closeConn()
			return nil, err
		}
		return c, nil
	}
}

// abortDial terminates a cancelled dial without SCTP's graceful shutdown wait
// (RFC 9260 §9.1). Unwrap TLS before checking for the transport's Abort method.
// Close still publishes Diameter's Closed state after the transport is aborted.
func abortDial(c diam.Conn) {
	for rw := c.Connection(); rw != nil; {
		if conn, ok := rw.(interface{ Abort() error }); ok {
			_ = conn.Abort()
			break
		}
		conn, ok := rw.(interface{ NetConn() net.Conn })
		if !ok {
			break
		}
		rw = conn.NetConn()
	}
	c.Close()
}

func (cli *Client) makeCER(hostIPAddresses []datatype.Address) (*diam.Message, error) {
	cfg := cli.capabilitySettings(hostIPAddresses)
	dictionary := cli.Dict
	if dictionary == nil {
		dictionary = dict.Default
	}
	return base.BuildCER(dictionary, cfg)
}

func (cli *Client) rawCapabilitySettings(hostIPAddresses []datatype.Address) base.Settings {
	cfg := cli.Handler.snapshotBaseSettings()
	cfg.HostIPAddresses = hostIPAddresses
	if cli.SupportedVendorID != nil {
		cfg.SupportedVendorID = cli.SupportedVendorID
	}
	dictionary := cli.Dict
	if dictionary == nil {
		dictionary = dict.Default
	}
	for _, app := range PrepareSupportedApps(dictionary) {
		cfg.Applications = append(cfg.Applications, base.LocalApplication{
			ID: app.ID, AppType: app.AppType, Vendor: app.Vendor, SupportedVendors: app.SupportedVendors,
		})
	}
	if cli.AcctApplicationID != nil || cli.AuthApplicationID != nil || cli.VendorSpecificApplicationID != nil {
		cfg.AcctApplicationID = cli.AcctApplicationID
		cfg.AuthApplicationID = cli.AuthApplicationID
		cfg.VendorSpecificApplicationID = cli.VendorSpecificApplicationID
	}
	cfg.InbandSecurityID = cli.InbandSecurityID
	return cfg
}

func (cli *Client) capabilitySettings(hostIPAddresses []datatype.Address) base.Settings {
	cfg := cli.Handler.snapshotBaseSettings()
	cfg.HostIPAddresses = base.CloneAddresses(hostIPAddresses)
	if cli.SupportedVendorID != nil {
		cfg.SupportedVendorID = base.CloneAVPs(cli.SupportedVendorID)
	}
	dictionary := cli.Dict
	if dictionary == nil {
		dictionary = dict.Default
	}
	// Dictionary metadata supplies derived capabilities and AVP vendors.
	for _, app := range PrepareSupportedApps(dictionary) {
		cfg.Applications = append(cfg.Applications, base.LocalApplication{
			ID: app.ID, AppType: app.AppType, Vendor: app.Vendor, SupportedVendors: app.SupportedVendors,
		})
	}
	if cli.AcctApplicationID != nil || cli.AuthApplicationID != nil || cli.VendorSpecificApplicationID != nil {
		cfg.AcctApplicationID = base.CloneAVPs(cli.AcctApplicationID)
		cfg.AuthApplicationID = base.CloneAVPs(cli.AuthApplicationID)
		cfg.VendorSpecificApplicationID = base.CloneAVPs(cli.VendorSpecificApplicationID)
	}
	cfg.InbandSecurityID = cli.InbandSecurityID
	return cfg
}

func (cli *Client) watchdogParameters() (floor, jitter time.Duration) {
	return cli.watchdogTiming.parameters()
}

func (cli *Client) nextWatchdogInterval() time.Duration {
	_, jitter := cli.watchdogParameters()
	wd := cli.effectiveWatchdogConfig()
	tw := wd.Interval
	if tw == 0 {
		tw = watchdog.DefaultTw
	}
	return jitteredTw(tw, jitter)
}

func (cli *Client) makeDWR() (*diam.Message, error) {
	return base.BuildDWR(cli.Dict, cli.Handler.snapshotBaseSettings())
}

func getHostsWithoutPort(hosts string) (string, error) {
	i := strings.LastIndexByte(hosts, ':')
	if i < 0 {
		return "", errors.New("missing local address port")
	}
	for j := i + 1; j < len(hosts); j++ {
		if hosts[j] < '0' || hosts[j] > '9' {
			return "", fmt.Errorf("found non numerical character in port at position %d", j+1)
		}
	}
	return hosts[:i], nil
}

// getLocalAddresses resolves the local endpoint advertised in CER or CEA.
// Custom non-TCP/SCTP LocalAddr values must contain literal IP hosts; names
// cannot be encoded as RFC 6733 §4.3.1 Address values and fail the handshake.
func getLocalAddresses(c interface{ LocalAddr() net.Addr }) ([]datatype.Address, error) {
	var ips []netip.Addr
	switch addr := c.LocalAddr().(type) {
	case *sctp.Addr:
		if addr != nil {
			ips = append(ips, addr.IPs...)
		}
	case *net.TCPAddr:
		if addr != nil {
			ips = append(ips, addr.AddrPort().Addr())
		}
	case nil:
		return nil, nil
	default:
		addrStr := addr.String()
		if addrStr == "" {
			return nil, errors.New("empty local address")
		}
		hosts, err := getHostsWithoutPort(addrStr)
		if err != nil {
			return nil, fmt.Errorf("failed to parse local ip %s [%q]: %w", addrStr, addr, err)
		}
		for _, host := range strings.Split(hosts, "/") {
			host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
			if zone := strings.LastIndex(host, "%"); zone >= 0 {
				host = host[:zone]
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return nil, fmt.Errorf("failed to parse local IP %q: %w", host, err)
			}
			ips = append(ips, ip)
		}
	}
	// RFC 6733 §5.3.5: advertise every address that may be an SCTP source,
	// including loopback. An unspecified bind address is not a source address.
	addresses := make([]datatype.Address, 0, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.IsValid() && !ip.IsUnspecified() {
			addresses = append(addresses, datatype.AddressFromIP(ip))
		}
	}
	return addresses, nil
}
