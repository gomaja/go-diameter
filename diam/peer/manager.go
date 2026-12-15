// Package peer provides opt-in configured and leased Diameter peer management.
// It owns the RFC 6733 §5.6 base-message state machine on bound connections.
// Accepted SCTP restart renews a session on the same socket (RFC 9260 §5.2.4;
// RFC 6458 §6.1.1), preserving outbound election legs (RFC 6733 §5.6.4).
// Pending requests fail over under RFC 6733 §5.5.4. Server.RenewAcceptedCER
// optionally applies the same renewal to an admitted active responder's CER.
//
// Manager and sm.StateMachine ignore a base CER with valid header bits on a
// connection whose capabilities exchange has completed: one Warn log, no answer,
// and the connection stays open. Manager preserves the session, watchdog and pending
// requests. RFC 6733 §5.6 has no row for this event; R-Conn-CER concerns a CER on
// a new connection (§5.6.1). Settings.OnProtocolError reports
// ProtocolUnexpectedMessage with Closing=false and ProtocolReplyNone.
// With diam.Server.RenewAcceptedCER enabled, Manager instead renews the
// accepted session on that CER when it is admitted, live, not Closing and the
// peer's current active responder, as StateMachine does for its connections.
// A CER with invalid header bits receives 3008 and the connection closes after
// the answer, both before and after CER/CEA; the T bit and reserved bits do
// not make a header invalid.
//
// HandleIdx routes requests a remote peer initiates to application handlers
// (RFC 6733 §1). A request with no route receives 3001 or 3007 (RFC 6733 §7.1.3).
package peer

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/internal/base"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
	"github.com/gomaja/go-diameter/diam/internal/watchdog"
	"github.com/gomaja/go-diameter/diam/sm"
	"github.com/gomaja/go-sctp"
)

// Clock schedules peer timeouts. Callbacks only enqueue events.
type Clock interface {
	AfterFunc(time.Duration, func()) Timer
}
type Timer interface{ Stop() bool }
type realClock struct{}

func (realClock) AfterFunc(d time.Duration, f func()) Timer { return time.AfterFunc(d, f) }

// Clocks that simulate elapsed time may also provide Now. Keeping this optional
// preserves compatibility with existing schedulers implementing only AfterFunc.
func (m *Manager) now() time.Time {
	if clock, ok := m.cfg.Clock.(interface{ Now() time.Time }); ok {
		return clock.Now()
	}
	return time.Now()
}

type Timers struct{ Tc, TwInit, Connect, CER, Closing, Request time.Duration }
type Limits struct {
	Events, PendingPerPeer int
	// HandlersPerConnection bounds the request handlers running at once on one
	// connection, whatever Server.MaxConcurrentHandlers is. Values <= 0 use 64. A
	// request beyond the bound waits in ServeDIAM for a handler to return:
	//   - With sequential dispatch (every dialed connection, and accepted ones
	//     with Server.MaxConcurrentHandlers == 0), reading stops at once.
	//   - With Server.MaxConcurrentHandlers = N > 0, each waiting request holds
	//     one Server callback and reading stops when all N are held. Until then
	//     later messages are still processed, including DWR, DWA and Send's answers.
	//   - With N < 0, any number of requests can wait.
	//
	// While reading is stopped Manager sees no DWA, answer or peer FIN, so choose
	// Timers.TwInit to tolerate handler latency: the watchdog closes a connection
	// that stays saturated (RFC 3539 §3.4). A handler waiting on Send for an answer
	// on that connection can stall until Timers.Request or the watchdog ends it. A
	// waiting request is dropped with one Warn record if its connection closes.
	HandlersPerConnection int
}
type DialFunc func(context.Context, Endpoint) (net.Conn, error)
type Endpoint struct {
	Network, Address string
	TLSConfig        *tls.Config
	// SCTPPartialReliability offers PR-SCTP when dialing SCTP; ignored for TCP.
	// The peer may decline without an error. See diam.Server.SCTPPartialReliability
	// for the default, delivery implications, and access to PRSupported.
	// When Config.Dial is set, the connection returned by that hook decides.
	SCTPPartialReliability bool
}
type PeerConfig struct {
	Host            datatype.DiameterIdentity
	Endpoints       []Endpoint
	NoAutoReconnect bool
}
type Config struct {
	// Settings supplies local capabilities and decoding policy. HostIPAddresses
	// defaults to the connection's resolved TCP/SCTP addresses. Custom transports
	// must configure HostIPAddresses explicitly when no usable address can be
	// resolved; capability exchange then fails instead of inventing loopback.
	// Settings.Dict selects application definitions; nil uses the shared,
	// initially base-only dict.Default. A bound Server must use the same parser. Manager owns the
	// base protocol; New rejects OnCER, OnCEA, OnDWR, OnDWA, OnDPR and
	// OnHandshake hooks, and EnableWatchdog, WatchdogInterval, WatchdogStream,
	// OnWatchdogConnEvent. Use Timers.TwInit and OnPeerEvent for managed peers.
	Settings sm.Settings
	Clock    Clock
	// Now supplies the current time for discovery admission and expiration.
	// It must be safe for concurrent calls. Nil uses time.Now.
	Now    func() time.Time
	Timers Timers
	Limits Limits
	Dial   DialFunc
	// EndToEnd optionally supplies a concurrency-safe End-to-End ID generator.
	// It must keep (Origin-Host, End-to-End ID) unique for at least four
	// minutes, including across restarts (RFC 6733 §3).
	// The default uses process-start seconds in the high 12 bits and a random
	// low 20-bit counter. It assumes fewer than 2^20 requests per four minutes:
	// sustained higher rates can collide across a restart (RFC 6733 §3).
	EndToEnd func() (uint32, error)
	// OnPeerEvent is observational. It receives initial peer registration, every
	// RFC 6733 §5.6 PeerState transition (including connecting states
	// WaitConnAck, WaitICEA, WaitConnAckElect and WaitReturns, open states
	// IOpen and ROpen, Closing, and Closed), watchdog health transitions,
	// discovery lease refreshes, and peer errors or retirements (Reason != nil).
	//
	// Events are enqueued synchronously on the peer's actor in transition order
	// (WaitConnAck is stored and enqueued with the new attempt's Generation
	// before dialing begins) and delivered sequentially on a single goroutine,
	// preserving actor order for each peer. Because the callback queue is
	// bounded by Limits.Events (default 64), events are dropped and logged at
	// Warn when the queue is full rather than blocking the actor; OnPeerEvent
	// is therefore not a lossless feed under load. Peers returns the current
	// state independently. Calling Close from OnPeerEvent is safe.
	OnPeerEvent func(PeerEvent)
	// Logger receives the records of the connections the Manager dials, as
	// diam.Server.Logger does, and a panic recovered from OnPeerEvent or a
	// request handler (Error, with the panic value and stack), and a message or
	// connection a peer got wrong (Warn). Local dial, build and write failures
	// are Error records with their operation and underlying error. Records are
	// synchronous; a slow Handler slows the peer.
	// Nil uses slog.Default. A server given
	// to BindServer keeps its own Logger.
	Logger         *slog.Logger
	watchdogTiming *watchdogTiming // test-only short Tw and deterministic jitter
}

// PeerSnapshot is an immutable view of a managed peer's state.
// Generation starts at 0 before the first attempt and increments whenever a
// new outbound dial or inbound responder candidate is allocated. It identifies
// the active session in IOpen, ROpen and Closing, the outbound attempt in
// WaitConnAck and WaitICEA, and the latest allocated generation in
// WaitConnAckElect, WaitReturns and Closed.
type PeerSnapshot struct {
	Host, Realm  datatype.DiameterIdentity
	Applications []uint32
	State        PeerState
	Generation   uint64
	Watchdog     WatchdogState
	Eligible     bool
	Dynamic      bool
	ExpiresAt    time.Time
}
type PeerEvent struct {
	Peer   PeerSnapshot
	Reason error
}

type Manager struct {
	handlerMux       *diam.ServeMux
	hasHandlers      atomic.Bool
	cfg              Config
	mu               sync.RWMutex
	peers            map[string]*actor
	retiredActors    []*actor
	dynamicRoutes    map[routeKey][]dynamicRoute
	sessions         map[diam.Conn]*session
	retiredSessions  map[diam.Conn]*session
	server           *diam.Server
	started, closing bool
	runCtx           context.Context
	done             chan struct{}
	closed           chan struct{}
	wg               sync.WaitGroup
	callbackQ        chan PeerEvent
	routes           atomic.Pointer[routeTable]
	endToEnd         endToEndAllocator
	pendingMu        sync.Mutex
	pending          map[*session]map[uint32]*pendingRequest
	controls         map[*session]map[uint32]struct{}
	nextHop          uint32
	localApps        map[uint32]struct{}
}

func New(cfg Config) (*Manager, error) {
	for _, hook := range []struct {
		name     string
		set      bool
		watchdog bool
	}{
		{"OnCER", cfg.Settings.OnCER != nil, false}, {"OnCEA", cfg.Settings.OnCEA != nil, false},
		{"OnDWR", cfg.Settings.OnDWR != nil, false}, {"OnDWA", cfg.Settings.OnDWA != nil, false},
		{"OnDPR", cfg.Settings.OnDPR != nil, false}, {"OnHandshake", cfg.Settings.OnHandshake != nil, false},
		{"EnableWatchdog", cfg.Settings.EnableWatchdog, true},
		{"WatchdogInterval", cfg.Settings.WatchdogInterval != 0, true},
		{"WatchdogStream", cfg.Settings.WatchdogStream != 0, true},
		{"OnWatchdogConnEvent", cfg.Settings.OnWatchdogConnEvent != nil, true},
		{"SelectWatchdog", cfg.Settings.SelectWatchdog != nil, true},
		{"EndToEnd", cfg.Settings.EndToEnd != nil, false},
		{"AllowUntrackedAnswers", cfg.Settings.AllowUntrackedAnswers, false},
	} {
		if hook.set {
			if hook.watchdog {
				return nil, fmt.Errorf("peer: Settings.%s is not supported; Manager supervises every peer (use Timers.TwInit and OnPeerEvent)", hook.name)
			}
			if hook.name == "EndToEnd" {
				return nil, fmt.Errorf("peer: Settings.EndToEnd is not supported; use Config.EndToEnd")
			}
			if hook.name == "AllowUntrackedAnswers" {
				return nil, fmt.Errorf("peer: Settings.AllowUntrackedAnswers is not supported; Manager correlates answers by pending requests")
			}
			return nil, fmt.Errorf("peer: Settings.%s is not supported; use OnPeerEvent", hook.name)
		}
	}
	if err := cfg.Settings.Validate(); err != nil {
		return nil, fmt.Errorf("peer: %w", err)
	}
	if len(cfg.Settings.OriginHost) == 0 || len(cfg.Settings.OriginRealm) == 0 {
		return nil, errors.New("peer: Origin-Host and Origin-Realm are required")
	}
	cfg.Settings.HostIPAddresses = base.CloneAddresses(cfg.Settings.HostIPAddresses)
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Clock == nil {
		cfg.Clock = realClock{}
	}
	if cfg.Timers.TwInit == 0 {
		cfg.Timers.TwInit = watchdog.DefaultTw
	}
	floor := watchdog.MinimumTw
	if cfg.watchdogTiming != nil {
		floor = cfg.watchdogTiming.floor
	}
	if cfg.Timers.TwInit < floor {
		return nil, fmt.Errorf("peer: TwInit %s below RFC 3539 §3.4.1 minimum %s", cfg.Timers.TwInit, floor)
	}
	if cfg.Timers.Tc == 0 {
		cfg.Timers.Tc = 30 * time.Second
	}
	if cfg.Timers.Tc < 0 {
		return nil, errors.New("peer: Tc must be positive")
	}
	if cfg.Timers.Connect <= 0 {
		cfg.Timers.Connect = 5 * time.Second
	}
	if cfg.Timers.CER <= 0 {
		cfg.Timers.CER = 5 * time.Second
	}
	if cfg.Timers.Closing <= 0 {
		cfg.Timers.Closing = 5 * time.Second
	}
	if cfg.Limits.HandlersPerConnection <= 0 {
		cfg.Limits.HandlersPerConnection = 64
	}
	if cfg.Limits.Events <= 0 {
		cfg.Limits.Events = 64
	}
	if cfg.Timers.Request <= 0 {
		cfg.Timers.Request = 30 * time.Second
	}
	if cfg.Limits.PendingPerPeer <= 0 {
		cfg.Limits.PendingPerPeer = 1024
	}
	m := &Manager{handlerMux: diam.NewServeMux(), cfg: cfg, dynamicRoutes: make(map[routeKey][]dynamicRoute), peers: make(map[string]*actor), sessions: make(map[diam.Conn]*session), retiredSessions: make(map[diam.Conn]*session), done: make(chan struct{}), closed: make(chan struct{}), callbackQ: make(chan PeerEvent, cfg.Limits.Events), pending: make(map[*session]map[uint32]*pendingRequest), controls: make(map[*session]map[uint32]struct{}), localApps: make(map[uint32]struct{})}
	localCapabilities := m.baseSettings(nil)
	for _, id := range base.AdvertisedApplicationIDs(localCapabilities) {
		m.localApps[id] = struct{}{}
	}
	if err := m.endToEnd.init(); err != nil {
		return nil, err
	}
	m.routes.Store(&routeTable{entries: make(map[routeKey][]string)})
	go m.deliverEvents()
	return m, nil
}

func identity(s datatype.DiameterIdentity) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}
func compareIdentity(a, b datatype.DiameterIdentity) int {
	return strings.Compare(identity(a), identity(b))
}

func (m *Manager) AddPeer(cfg PeerConfig) error {
	if len(cfg.Host) == 0 {
		return errors.New("peer: empty peer Host")
	}
	copyCfg := PeerConfig{Host: cfg.Host, Endpoints: make([]Endpoint, len(cfg.Endpoints)), NoAutoReconnect: cfg.NoAutoReconnect}
	for i, e := range cfg.Endpoints {
		if e.Address == "" {
			return fmt.Errorf("peer: empty endpoint address for %s", cfg.Host)
		}
		switch e.Network {
		case "", "tcp", "tcp4", "tcp6", "sctp", "sctp4", "sctp6":
		default:
			return fmt.Errorf("peer: unsupported network %q", e.Network)
		}
		if e.TLSConfig != nil && strings.HasPrefix(e.Network, "sctp") {
			return errors.New("peer: TLS/SCTP is unsupported")
		}
		copyCfg.Endpoints[i] = e
		if e.TLSConfig != nil {
			copyCfg.Endpoints[i].TLSConfig = e.TLSConfig.Clone()
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started || m.closing {
		return errors.New("peer: AddPeer after Start or Close")
	}
	key := identity(cfg.Host)
	if key == identity(m.cfg.Settings.OriginHost) {
		return errors.New("peer: local and peer Origin-Host collide")
	}
	if _, ok := m.peers[key]; ok {
		return fmt.Errorf("peer: duplicate Host %s", cfg.Host)
	}
	a := &actor{m: m, cfg: copyCfg, events: make(chan event, m.cfg.Limits.Events), done: make(chan struct{}), state: Closed}
	a.publish(nil)
	m.peers[key] = a
	m.wg.Add(1)
	go a.run()
	return nil
}

// BindServer installs the manager before Serve and preserves existing hooks.
// Register request handlers with HandleIdx before Serve; Limits.HandlersPerConnection
// describes how they interact with Server.MaxConcurrentHandlers.
// Manager orders message/error admission internally, including when Server uses
// concurrent dispatch. A wrapper should expose Unwrap() diam.Handler so Server
// finds Manager's MessageErrorHandler directly. Such a wrapper must forward
// ServeDIAM synchronously or consume the message itself. A wrapper intercepting
// HandleMessageError must likewise forward it synchronously or take responsibility
// itself. Deferring a forward until after return loses its arrival position.
// Preserve the shutdown hook installed here and expose Manager through Unwrap
// so Server discovers the per-generation AcceptHandler and RetireHandler hooks.
func (m *Manager) BindServer(s *diam.Server) error {
	if s == nil {
		return errors.New("peer: nil Server")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.server != nil || m.closing {
		return errors.New("peer: Server already bound or manager closed")
	}
	managerDict, serverDict := m.cfg.Settings.Dict, s.Dict
	if managerDict == nil {
		managerDict = dict.Default
	}
	if serverDict == nil {
		serverDict = dict.Default
	}
	if managerDict != serverDict { // RFC 6733 §5.3: validate CER and advertise CEA applications from one dictionary.
		return errors.New("peer: Server dictionary differs from manager dictionary")
	}
	if err := s.ConfigureHandlerBeforeServe(m, nil, m.shutdownConnection); err != nil {
		return err
	}
	if s.WriteTimeout <= 0 || s.WriteTimeout > m.cfg.Timers.Closing {
		s.WriteTimeout = m.cfg.Timers.Closing
	}
	m.server = s
	return nil
}

func (m *Manager) Start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	if m.started || m.closing {
		m.mu.Unlock()
		return errors.New("peer: already started or closed")
	}
	m.started = true
	m.runCtx = ctx
	actors := make([]*actor, 0, len(m.peers))
	for _, a := range m.peers {
		actors = append(actors, a)
	}
	m.mu.Unlock()
	for _, a := range actors {
		if len(a.cfg.Endpoints) > 0 {
			a.post(event{kind: start})
		}
	}
	return nil
}
func (m *Manager) Peers() []PeerSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]PeerSnapshot, 0, len(m.peers))
	for _, a := range m.peers {
		out = append(out, a.snapshot())
	}
	// A stable order keeps health and test snapshots deterministic.
	sortSnapshots(out)
	return out
}
func sortSnapshots(p []PeerSnapshot) {
	for i := 1; i < len(p); i++ {
		for j := i; j > 0 && identity(p[j].Host) < identity(p[j-1].Host); j-- {
			p[j], p[j-1] = p[j-1], p[j]
		}
	}
}

// Close disconnects every peer and waits for shutdown, including running request
// handlers, or ctx cancellation. It sends DPR without waiting for handlers, and an
// answer written after a session closes fails. A handler must not call Close
// synchronously: Close would wait for that handler until ctx ends.
// A cause outside the values defined by RFC 6733 §5.4.3 returns an
// "invalid Disconnect-Cause" error before changing shutdown or peer state.
func (m *Manager) Close(ctx context.Context, cause sm.DisconnectCause) error {
	if cause > sm.DisconnectDoNotWantToTalkToYou {
		return fmt.Errorf("invalid Disconnect-Cause %d", cause)
	}
	m.mu.Lock()
	if m.closing {
		m.mu.Unlock()
		select {
		case <-m.closed:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	m.closing = true
	actors := make([]*actor, 0, len(m.peers))
	for _, a := range m.peers {
		actors = append(actors, a)
	}
	m.mu.Unlock()
	for _, a := range actors {
		a.post(event{kind: stop, cause: cause})
	}
	finished := make(chan struct{})
	go func() {
		for _, a := range m.allActors() {
			<-a.done
		}
		m.closeSessions()
		close(m.done)
		m.wg.Wait()
		close(m.closed)
		close(finished)
	}()
	select {
	case <-finished:
		return nil
	case <-ctx.Done():
		m.forceClose()
		return ctx.Err()
	}
}
func (m *Manager) allActors() []*actor {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := append([]*actor(nil), m.retiredActors...)
	for _, a := range m.peers {
		out = append(out, a)
	}
	return out
}
func (m *Manager) startContext() context.Context {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.runCtx != nil {
		return m.runCtx
	}
	return context.Background()
}
func (m *Manager) hasStarted() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.started
}
func (m *Manager) closeSessions() {
	m.mu.RLock()
	ss := make([]*session, 0, len(m.sessions))
	for _, s := range m.sessions {
		ss = append(ss, s)
	}
	m.mu.RUnlock()
	for _, s := range ss {
		s.close()
	}
}
func (m *Manager) forceClose() {
	m.closeSessions()
	for _, a := range m.allActors() {
		a.post(event{kind: timeout})
	}
}
func (m *Manager) report(s *session, msg *diam.Message, err error) {
	m.reportFailure(s, msg, slog.LevelWarn, "peer: protocol error", err)
}

func (m *Manager) reportLocal(s *session, msg *diam.Message, text string, err error) {
	m.reportFailure(s, msg, slog.LevelError, text, err)
}

func (m *Manager) reportFailure(s *session, msg *diam.Message, level slog.Level, text string, err error) {
	if err == nil {
		return
	}
	m.logFailure(s, msg, "", level, text, err)
	if s != nil {
		if a, _ := s.binding(); a != nil {
			a.notify(err)
		}
	}
}

// logFailure records a decision without publishing an observer event. Actors
// that change state publish their updated snapshot after the decision instead.
func (m *Manager) logFailure(s *session, msg *diam.Message, host string, level slog.Level, text string, err error) {
	ctx := context.Background()
	if msg != nil {
		ctx = msg.Context()
	}
	var remote string
	if s != nil {
		if s.c != nil && s.c.RemoteAddr() != nil {
			remote = s.c.RemoteAddr().String()
		}
		if host == "" {
			if a, _ := s.binding(); a != nil {
				host = string(a.cfg.Host)
			}
		}
	}
	if remote == "" {
		var networkError *net.OpError
		if errors.As(err, &networkError) && networkError.Addr != nil {
			remote = networkError.Addr.String()
		}
	}
	m.logger().LogAttrs(ctx, level, text,
		slog.Any("error", err), slog.String("peer_host", host),
		slog.String("remote_addr", remote), slog.Any("message", msg))
}
func (m *Manager) deliverEvents() {
	for {
		select {
		case <-m.done:
			return
		default:
		}
		select {
		case e := <-m.callbackQ:
			if m.cfg.OnPeerEvent != nil {
				m.deliverEvent(e)
			}
		case <-m.done:
			return
		}
	}
}

// deliverEvent runs OnPeerEvent and contains a panic in it, so a faulty
// observer neither stops event delivery nor goes unreported.
func (m *Manager) deliverEvent(e PeerEvent) {
	defer func() {
		if v := recover(); v != nil {
			stack := make([]byte, panicStackSize)
			stack = stack[:runtime.Stack(stack, false)]
			m.logger().LogAttrs(context.Background(), slog.LevelError, "peer: panic in OnPeerEvent",
				slog.String("peer_host", string(e.Peer.Host)), slog.Any("panic", v),
				slog.String("stack", string(stack)))
		}
	}()
	m.cfg.OnPeerEvent(e)
}

// panicStackSize bounds the stack recorded with a recovered panic, as
// diam.Server does.
const panicStackSize = 64 << 10

// logger returns Config.Logger, or slog.Default when it is nil.
func (m *Manager) logger() *slog.Logger {
	if m.cfg.Logger != nil {
		return m.cfg.Logger
	}
	return slog.Default()
}
func (m *Manager) notify(e PeerEvent) {
	select {
	case m.callbackQ <- e:
	default:
		m.logger().LogAttrs(context.Background(), slog.LevelWarn, "peer: event queue full; event dropped",
			slog.String("peer_host", string(e.Peer.Host)), slog.Any("error", e.Reason))
	}
}

func (m *Manager) unregister(s *session) {
	m.mu.Lock()
	if m.sessions[s.c] == s {
		delete(m.sessions, s.c)
	}
	m.mu.Unlock()
}
func (m *Manager) getSession(c diam.Conn) *session {
	m.mu.RLock()
	s := m.sessions[c]
	m.mu.RUnlock()
	return s
}
func (m *Manager) acceptConnection(c diam.Conn) *session {
	s := m.newSession(c, nil, 0, true)
	if s == nil {
		return nil
	}

	return s
}
func (m *Manager) shutdownConnection(ctx context.Context, c diam.Conn) {
	s := m.getSession(c)
	if s == nil {
		return
	}
	a, _ := s.binding()
	if a == nil {
		return
	}
	a.post(event{kind: stop, cause: sm.DisconnectRebooting})
	select {
	case <-s.closed:
	case <-ctx.Done():
		s.close()
	}
}
func (m *Manager) ServeDIAM(c diam.Conn, msg *diam.Message) {
	release := msg.BeginDispatch()
	defer release()
	if retiredConnection(c) {
		return
	}
	s := m.getSession(c)
	if s == nil {
		m.report(nil, msg, errors.New("peer: message on unmanaged connection; closing connection"))
		c.Close()
		release()
		m.protocolError(c, msg, diam.ProtocolHandshakeState, 0, true, diam.ProtocolReplyNone, 0)
		return
	}
	d := newProtocolDelivery()
	if err := s.enqueueIncoming(incoming{msg: msg, delivery: d}); err != nil {
		m.reportLocal(s, msg, "peer: ingress failed; closing connection", fmt.Errorf("peer: ingress: %w", err))
		s.close()
		return
	}
	<-d.done
	release()
	d.deliver(m)
	if d.request {
		s.dispatchRequest(msg)
	}
}
func (m *Manager) processDIAM(s *session, msg *diam.Message, delivery ...*protocolDelivery) {
	m.processDIAMAt(s, msg, m.now(), 0, delivery...)
}

func (m *Manager) processDIAMAt(s *session, msg *diam.Message, receivedAt time.Time, sequence uint64, delivery ...*protocolDelivery) {
	if s.isRetired() {
		return
	}
	a, _ := s.binding()
	if a == nil {
		var d *protocolDelivery
		if len(delivery) != 0 {
			d = delivery[0]
		}
		s.applyProtocol(protocol.Input{Kind: protocol.Receive, Message: msg, At: receivedAt, Sequence: sequence}, d)
		return
	}
	e := event{kind: wireEvent, s: s, msg: msg, receivedAt: receivedAt, receiveSequence: sequence}
	if len(delivery) > 0 {
		a.commit(e, delivery[0])
	} else {
		a.post(e)
	}
}

func (m *Manager) baseSettings(c diam.Conn) base.Settings {
	cfg := base.Settings{OriginHost: m.cfg.Settings.OriginHost, OriginRealm: m.cfg.Settings.OriginRealm, VendorID: m.cfg.Settings.VendorID, ProductName: m.cfg.Settings.ProductName, OriginStateID: m.cfg.Settings.OriginStateID, FirmwareRevision: m.cfg.Settings.FirmwareRevision, HostIPAddresses: base.CloneAddresses(m.cfg.Settings.HostIPAddresses), SupportedVendorID: m.cfg.Settings.SupportedVendorID, AuthApplicationID: m.cfg.Settings.AuthApplicationID, AcctApplicationID: m.cfg.Settings.AcctApplicationID, VendorSpecificApplicationID: m.cfg.Settings.VendorSpecificApplicationID}
	// RFC 6733 §5.3.5: only advertise actual possible source addresses.
	// Custom transports can supply their addresses through Settings instead.
	if len(cfg.HostIPAddresses) == 0 && c != nil {
		switch addr := c.LocalAddr().(type) {
		case *net.TCPAddr:
			if addr != nil {
				ip := addr.AddrPort().Addr().Unmap()
				if ip.IsValid() && !ip.IsUnspecified() {
					cfg.HostIPAddresses = []datatype.Address{datatype.AddressFromIP(ip)}
				}
			}
		case *sctp.Addr:
			if addr != nil {
				for _, ip := range addr.IPs {
					ip = ip.Unmap()
					if ip.IsValid() && !ip.IsUnspecified() {
						cfg.HostIPAddresses = append(cfg.HostIPAddresses, datatype.AddressFromIP(ip))
					}
				}
			}
		}
	}
	if len(cfg.HostIPAddresses) == 0 {
		cfg.ResolveHostIPAddresses = func() ([]datatype.Address, error) {
			return nil, errors.New("peer: no usable local Host-IP-Address; configure Settings.HostIPAddresses explicitly for custom transports")
		}
	}
	dictionary := m.cfg.Settings.Dict
	if dictionary == nil {
		dictionary = dict.Default
	}
	for _, app := range sm.PrepareSupportedApps(dictionary) {
		cfg.Applications = append(cfg.Applications, base.LocalApplication{ID: app.ID, AppType: app.AppType, Vendor: app.Vendor, SupportedVendors: app.SupportedVendors})
	}
	return cfg
}

// supportsApplication reports whether appID is the base application or one
// the manager advertises. Advertising the relay application (RFC 6733 §2.4)
// covers every application.
func (m *Manager) supportsApplication(appID uint32) bool {
	if appID == 0 {
		return true
	}
	_, ok := m.localApps[appID]
	if !ok {
		_, ok = m.localApps[0xffffffff]
	}
	return ok
}

// HandleMessageError takes responsibility for a malformed message by admitting
// it to the session's ordered queue or closing a managed connection whose queue
// cannot admit it. For a fatal error, it also waits for the decision's required
// answer to finish, the session to end, or Timers.Closing to elapse since the
// decision. Server closes the transport when this call returns after a fatal
// error. Non-fatal answers may complete later; Manager logs any answer failure.
func (m *Manager) HandleMessageError(c diam.Conn, msg *diam.Message, me *diam.MessageError) error {
	release := msg.BeginDispatch()
	defer release()
	if me == nil || retiredConnection(c) {
		return nil
	}
	s := m.getSession(c)
	if s == nil {
		return errors.ErrUnsupported
	}
	// RFC 6733 §§5.6.1 and 7: decoding failures share arrival order with
	// valid messages; a queued CER must be processed before a later error.
	d := newProtocolDelivery()
	if err := s.enqueueIncoming(incoming{msg: msg, err: me, delivery: d}); err != nil {
		m.reportLocal(s, msg, "peer: ingress failed; closing connection", fmt.Errorf("peer: ingress: %w", err))
		s.close()
		kind, result := diam.ProtocolMalformedMessage, me.ResultCode
		if headerErr := base.ValidateHeader(msg); headerErr != nil {
			kind, result = diam.ProtocolInvalidHeader, headerErr.ResultCode
		}
		release()
		m.protocolError(c, msg, kind, result, true, diam.ProtocolReplyNone, 0)
		return nil // Closing the managed connection takes responsibility for m.
	}
	<-d.done
	release()
	d.deliver(m)
	d.waitFatalReply(s)
	return nil
}

var _ diam.Handler = (*Manager)(nil)
var _ diam.MessageErrorHandler = (*Manager)(nil)
