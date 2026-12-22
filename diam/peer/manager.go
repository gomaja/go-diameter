// Package peer provides opt-in configured and leased Diameter peer management.
// It owns the RFC 6733 §5.6 base-message state machine on bound connections.
// DTLS/SCTP always requires a fresh association and handshake after restart.
// Plain accepted SCTP restart renews a session on the same socket (RFC 9260 §5.2.4;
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
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/internal/base"
	"github.com/gomaja/go-diameter/diam/internal/executor"
	"github.com/gomaja/go-diameter/diam/internal/observe"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
	"github.com/gomaja/go-diameter/diam/internal/resource"
	"github.com/gomaja/go-diameter/diam/internal/transport"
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

type Timers struct {
	Tc, TwInit, Connect, CER, Closing, Request time.Duration
	// Write bounds buffer admission, serialization, gate acquisition and I/O,
	// including queue wait for Manager.Send. Zero defaults to Closing so writes
	// remain bounded by disconnect teardown; negative values are rejected by New.
	Write time.Duration
	// ReconnectMax caps the reconnect delay including jitter. Zero uses five minutes.
	ReconnectMax time.Duration
}

type Limits struct {
	// Events sizes each peer actor's event mailbox and serves as the fallback
	// default for IngressQueue, WriteQueue, and ObserverQueue when unset.
	// Zero selects 64 events and 1024 pending requests per peer.
	Events, PendingPerPeer int
	// HandlersPerConnection bounds the request handlers running concurrently on
	// one connection, whatever Server.MaxConcurrentHandlers is. Zero uses 64.
	// Admitted requests beyond HandlersPerConnection are queued up to
	// ApplicationQueue without stalling protocol reads (DWR/DWA, DPR/DPA, and
	// matched Send answers keep progressing). Requests arriving when both
	// HandlersPerConnection and ApplicationQueue are saturated receive an
	// RFC 6733 §§6.5, 7.1.3/7.1.5 overload answer (3004 DIAMETER_TOO_BUSY when
	// top-level Destination-Host is present, 5012 DIAMETER_UNABLE_TO_COMPLY
	// otherwise). Queued requests are dropped with one Warn record if the
	// connection closes explicitly.
	HandlersPerConnection int
	// MaxConcurrentHandlers sets diam.Server.MaxConcurrentHandlers for dialed
	// connections (0 = sequential, >0 = bounded concurrent, <0 = unbounded).
	// Accepted connections retain the bound Server.MaxConcurrentHandlers.
	MaxConcurrentHandlers int
	// IngressQueue sizes each session's decoded inbound message queue.
	// Zero defaults to Events; negative values are rejected by New.
	IngressQueue int
	// WriteQueue sizes each session's outbound application write queue
	// (additional capacity is reserved for base protocol control frames).
	// Zero defaults to Events; negative values are rejected by New.
	WriteQueue int
	// MaxQueuedBytes bounds the combined wire bytes waiting in a session's
	// ingress, write, pre-handshake and overload queues (including the active
	// overload reply). Zero uses DefaultServerLimits().MaxQueuedBytes.
	// A shared Runtime also enforces its aggregate limit across sessions.
	MaxQueuedBytes int64
	// ApplicationQueue sizes each session's bounded waiting queue for inbound
	// application requests when HandlersPerConnection are all busy.
	// Zero defaults to max(HandlersPerConnection*4, 64); negative values are
	// rejected by New.
	ApplicationQueue int
	// ObserverQueue sizes the asynchronous OnPeerEvent notification queue.
	// Zero defaults to Events; negative values are rejected by New.
	ObserverQueue int
	// RetryWorkers bounds concurrent failover jobs. Zero uses GOMAXPROCS, up to 16.
	RetryWorkers int
	// RetryQueue bounds waiting jobs. Zero accommodates the larger of
	// PendingPerPeer and the default runtime pending window.
	RetryQueue int
}

// PeerWatchdogConfig overrides Manager's default watchdog timing or SCTP
// outbound stream for a single peer. Watchdog supervision remains mandatory
// for managed peers (RFC 3539 §3.4.1). Zero Interval inherits Timers.TwInit.
type PeerWatchdogConfig struct {
	Interval time.Duration
	Stream   uint
}

type DialFunc func(context.Context, Endpoint) (net.Conn, error)
type Endpoint struct {
	// Endpoint selects the typed transport. Leave all legacy fields empty when set.
	Endpoint         diam.Endpoint
	Network, Address string
	// LocalAddr optionally binds the outbound socket. Empty uses the transport
	// default. TCP accepts a numeric IP:port or :port for a wildcard. SCTP also
	// accepts ip1/ip2/...:port with one shared port. Bracket IPv6 literals,
	// e.g. [fe80::1%en0]:0. A zero or empty port requests an ephemeral port.
	// AddPeer and AcquireDiscovered validate this even when Config.Dial
	// receives the original value and owns socket creation and binding.
	LocalAddr string
	// TLSConfig enables TLS on TCP. SCTP endpoints reject it before dialing.
	TLSConfig *tls.Config
	// SCTPPartialReliability offers PR-SCTP when dialing SCTP; ignored for TCP.
	// The peer may decline without an error. See diam.Server.SCTPPartialReliability
	// for the default, delivery implications, and access to PRSupported.
	// When Config.Dial is set, the connection returned by that hook decides.
	SCTPPartialReliability bool
}
type PeerConfig struct {
	Host datatype.DiameterIdentity
	// AllowedRealms restricts the authenticated Origin-Realm. Matching folds
	// ASCII case and preserves a terminal dot. Nil permits any realm.
	AllowedRealms []datatype.DiameterIdentity
	// AllowedApplications limits application requests in both directions.
	// Nil adds no restriction. Both lists reject non-nil empty values.
	AllowedApplications []uint32
	// Admission may further restrict routing after CER/CEA. Exclusion keeps
	// the authenticated connection and its watchdog running.
	Admission AdmissionPredicate
	// The strongest authentication requirement applies to every candidate,
	// including retries and competing inbound connections.
	Endpoints []Endpoint
	// NoAutoReconnect disables retries. Endpoints still get one initial dial.
	NoAutoReconnect bool
	// Watchdog optionally overrides Timers.TwInit and/or the SCTP outbound
	// stream used for DWR probes to this peer. Nil inherits Manager defaults.
	Watchdog *PeerWatchdogConfig
	// ConnectTimeout, CERTimeout, and ClosingTimeout optionally override
	// Manager's Timers.Connect, Timers.CER, and Timers.Closing for this peer.
	// Zero inherits the corresponding Manager default; negative values are
	// rejected by AddPeer and AcquireDiscovered.
	ConnectTimeout time.Duration
	CERTimeout     time.Duration
	ClosingTimeout time.Duration
}
type Config struct {
	// Peers registers initial static peers with the same checks as AddPeer.
	Peers    []PeerConfig
	Observer diam.Observer
	LogMode  diam.LogMode
	Runtime  *diam.Runtime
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
	// Now supplies the current time for lease and credential admission and expiration.
	// It must be safe for concurrent calls. Nil uses Clock.Now when available, otherwise time.Now.
	Now    func() time.Time
	Timers Timers
	Limits Limits
	// DuplicateSuppression enables bounded replay for inbound application
	// requests. Nil delivers each request independently.
	DuplicateSuppression *DuplicateSuppressionConfig
	// Dial replaces the built-in dialer except for DTLS/SCTP, which must
	// configure SCTP-AUTH before association setup (RFC 6083 §§4.5, 4.8).
	// AddPeer and AcquireDiscovered validate LocalAddr first. Dial receives
	// the original endpoint including LocalAddr and owns socket creation
	// and binding. The manager handles optional TLS without rebinding or
	// falling back to another dialer.
	Dial DialFunc
	// EndToEnd optionally supplies a concurrency-safe End-to-End ID generator.
	// It must keep (Origin-Host, End-to-End ID) unique for at least four
	// minutes, including across restarts (RFC 6733 §3).
	// EndToEnd MUST be non-blocking and non-reentrant: it must return promptly
	// without calling Manager.Send, Drain, Close, or other blocking Manager
	// operations.
	// The default shares diam.NextEndToEndID across the process (RFC 6733 §3).
	// Supply a durable generator for deterministic uniqueness across restarts
	// or multiple processes using the same Origin-Host.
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
	// bounded by Limits.ObserverQueue (default Limits.Events, 64), events are
	// dropped and logged at Warn when the queue is full rather than blocking
	// the actor; OnPeerEvent is therefore not a lossless feed under load.
	// Peers returns the current state independently. Calling Close from
	// OnPeerEvent is safe.
	OnPeerEvent func(PeerEvent)
	// With LogMode or Observer set, only allowlisted event fields are logged.
	// The descriptions below apply to legacy logging.
	// Logger receives the records of the connections the Manager dials, as
	// diam.Server.Logger does, and a panic recovered from OnPeerEvent or a
	// request handler (Error, with the panic value and stack), and a message or
	// connection a peer got wrong (Warn). Local dial, build and write failures
	// are Error records with their operation and underlying error. Records are
	// synchronous; a slow Handler slows the peer.
	// Nil uses slog.Default. A server given
	// to BindServer keeps its own Logger.
	Logger *slog.Logger
	// SCTPConfig optionally customizes SCTP association options on connections
	// dialed by this Manager.
	SCTPConfig *diam.SCTPConfig
	// SCTPWriteTimeoutPolicy controls how dialed SCTP connections handle
	// confirmed zero-byte transport write timeouts.
	SCTPWriteTimeoutPolicy diam.SCTPWriteTimeoutPolicy
	// DecodeLimits optionally bounds wire decoding on connections dialed by
	// this Manager.
	DecodeLimits   diam.DecodeLimits
	watchdogTiming *watchdogTiming // test-only short Tw and deterministic jitter
}

// PeerSnapshot is an immutable view of a managed peer's state.
// Generation starts at 0 before the first attempt and increments whenever a
// new outbound dial or inbound responder candidate is allocated. It identifies
// the active session in IOpen, ROpen and Closing, the outbound attempt in
// WaitConnAck and WaitICEA, and the latest allocated generation in
// WaitConnAckElect, WaitReturns and Closed.
type PeerSnapshot struct {
	Transport       diam.Transport
	SecuritySummary diam.SecuritySummary
	LocalAddrs      []netip.AddrPort
	RemoteAddrs     []netip.AddrPort
	Streams         diam.StreamInfo
	ConnectionID    uint64

	PendingRequests   int
	ActiveHandlers    int
	QueuedHandlers    int
	WriteQueueDepth   int
	IngressQueueDepth int

	// Authenticated records a completed capabilities exchange on the live
	// generation. During watchdog recovery the peer is still ineligible.
	Authenticated       bool
	AuthenticatedAt     time.Time // Zero when the current generation is not authenticated.
	LastAuthenticatedAt time.Time // Most recent commit, including previous generations.
	NextReconnectAt     time.Time
	ReconnectAttempts   uint64
	LastFailureReason   diam.Reason

	Host, Realm            datatype.DiameterIdentity
	Applications           []uint32 // Compatibility copy of NegotiatedApplications.
	AdvertisedApplications []uint32 // Concrete IDs from the complete remote offer.
	NegotiatedApplications []uint32 // Common IDs from CER/CEA.
	EffectiveApplications  []uint32 // Concrete IDs permitted by routing policy.
	RemoteRelay            bool
	PolicyExcluded         bool
	PolicyReason           PolicyReason
	IneligibleReason       IneligibleReason
	State                  PeerState
	Generation             uint64
	Watchdog               WatchdogState
	Eligible               bool
	Dynamic                bool
	// ExpiresAt bounds the active session by its lease and credentials.
	ExpiresAt          time.Time
	Security           diam.SecurityState
	SecurityValidUntil time.Time
}
type PeerEvent struct {
	Peer   PeerSnapshot
	Reason error
}

type Manager struct {
	observer                            observe.Dispatcher[diam.Event]
	observerKey                         any
	events                              diam.EventLogger
	failovers, reconnects               atomic.Uint64
	retryQueueRejections, callbackDrops atomic.Uint64
	abortPool                           *resource.Pool
	retries                             *executor.Executor[retryTask]
	transport.ProtocolControlMarker
	transport.DictionarySnapshot
	handlerMux     *diam.ServeMux
	duplicates     *duplicateSuppressor
	closingCh      chan struct{}
	hasHandlers    atomic.Bool
	cfg            Config
	useSystemClock bool
	dictSnapshot   *dict.Snapshot
	localBaseApps  []base.LocalApplication
	mu             sync.RWMutex
	peers          map[string]*actor
	retiredActors  []*actor

	dynamicRoutes        map[routeKey][]dynamicRoute
	dynamicRoutesByActor map[*actor][]routeKey

	sessions         map[diam.Conn]*session
	retiredSessions  map[diam.Conn]*session
	server           *diam.Server
	started, closing bool
	forced           atomic.Bool
	draining         atomic.Bool
	drainMu          sync.RWMutex
	drained          chan struct{}
	drainedClosed    bool
	activeSends      atomic.Int64
	activeHandlers   atomic.Int64
	runCtx           context.Context
	done             chan struct{}
	closed           chan struct{}
	wg               sync.WaitGroup
	callbackQ        chan PeerEvent
	routes           atomic.Pointer[routeTable]
	endToEndSem      chan struct{}
	pendingMu        sync.Mutex
	logicalPending   map[*pendingRequest]struct{} // includes detached retries, guarded by pendingMu
	pendingAttempts  int
	pending          map[*session]map[uint32]*pendingRequest
	controls         map[*session]map[uint32]struct{}
	nextHop          uint32
	localApps        map[uint32]struct{}
}

func New(cfg Config) (*Manager, error) {
	if cfg.LogMode == 0 && (cfg.Observer != nil || cfg.Runtime != nil && cfg.Runtime.Observer != nil) {
		cfg.LogMode = diam.SafeStructuredLog
	}
	if cfg.Runtime != nil && cfg.Runtime.ResourceController() == nil {
		return nil, diam.ErrInvalidLimits
	}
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
		{"InlineApplicationDispatch", cfg.Settings.InlineApplicationDispatch, false},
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
			if hook.name == "InlineApplicationDispatch" {
				return nil, fmt.Errorf("peer: Settings.InlineApplicationDispatch is not supported; Manager dispatches application handlers independently")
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
	cfg.Settings.SupportedVendorID = base.CloneAVPs(cfg.Settings.SupportedVendorID)
	cfg.Settings.AuthApplicationID = base.CloneAVPs(cfg.Settings.AuthApplicationID)
	cfg.Settings.AcctApplicationID = base.CloneAVPs(cfg.Settings.AcctApplicationID)
	cfg.Settings.VendorSpecificApplicationID = base.CloneAVPs(cfg.Settings.VendorSpecificApplicationID)
	useSystemClock := cfg.Now == nil && cfg.Clock == nil
	if cfg.Now == nil {
		cfg.Now = time.Now
		if clock, ok := cfg.Clock.(interface{ Now() time.Time }); ok {
			cfg.Now = clock.Now
		}
	}
	if cfg.Clock == nil {
		cfg.Clock = realClock{}
	}
	if cfg.Timers.Connect < 0 || cfg.Timers.CER < 0 || cfg.Timers.Closing < 0 || cfg.Timers.Request < 0 || cfg.Timers.ReconnectMax < 0 {
		return nil, errors.New("peer: Connect, CER, Closing, Request and ReconnectMax must be non-negative")
	}
	if cfg.Timers.ReconnectMax == 0 {
		cfg.Timers.ReconnectMax = 5 * time.Minute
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
	if cfg.Timers.Connect == 0 {
		cfg.Timers.Connect = 5 * time.Second
	}
	if cfg.Timers.CER == 0 {
		cfg.Timers.CER = 5 * time.Second
	}
	if cfg.Timers.Closing == 0 {
		cfg.Timers.Closing = 5 * time.Second
	}
	if cfg.Timers.Write < 0 {
		return nil, errors.New("peer: Write timeout must be non-negative")
	}
	if cfg.Timers.Write == 0 {
		cfg.Timers.Write = cfg.Timers.Closing
	}
	if cfg.Limits.Events < 0 || cfg.Limits.HandlersPerConnection < 0 || cfg.Limits.PendingPerPeer < 0 || cfg.Limits.RetryWorkers < 0 || cfg.Limits.RetryQueue < 0 {
		return nil, errors.New("peer: Events, HandlersPerConnection, PendingPerPeer, RetryWorkers and RetryQueue must be non-negative")
	}
	if cfg.Limits.HandlersPerConnection == 0 {
		cfg.Limits.HandlersPerConnection = 64
	}
	if cfg.Limits.Events == 0 {
		cfg.Limits.Events = 64
	}
	if cfg.Limits.MaxQueuedBytes < 0 || cfg.Limits.IngressQueue < 0 || cfg.Limits.WriteQueue < 0 || cfg.Limits.ApplicationQueue < 0 || cfg.Limits.ObserverQueue < 0 {
		return nil, errors.New("peer: queue limits must be non-negative")
	}
	if cfg.Limits.MaxQueuedBytes == 0 {
		cfg.Limits.MaxQueuedBytes = diam.DefaultServerLimits().MaxQueuedBytes
	}
	if cfg.Limits.IngressQueue == 0 {
		cfg.Limits.IngressQueue = cfg.Limits.Events
	}
	if cfg.Limits.WriteQueue == 0 {
		cfg.Limits.WriteQueue = cfg.Limits.Events
	}
	if cfg.Limits.ApplicationQueue == 0 {
		cfg.Limits.ApplicationQueue = max(cfg.Limits.HandlersPerConnection*4, 64)
	}
	if cfg.Limits.ObserverQueue == 0 {
		cfg.Limits.ObserverQueue = cfg.Limits.Events
	}
	if cfg.SCTPWriteTimeoutPolicy > diam.SCTPWriteTimeoutKeep {
		return nil, fmt.Errorf("peer: invalid SCTPWriteTimeoutPolicy %d", cfg.SCTPWriteTimeoutPolicy)
	}
	if cfg.SCTPConfig != nil {
		if cfg.SCTPConfig.CloseTimeout < 0 {
			return nil, errors.New("peer: SCTPConfig.CloseTimeout must be non-negative")
		}
		if cfg.SCTPConfig.ReadBuffer != nil && *cfg.SCTPConfig.ReadBuffer < 0 {
			return nil, errors.New("peer: SCTPConfig.ReadBuffer must be non-negative")
		}
		if cfg.SCTPConfig.WriteBuffer != nil && *cfg.SCTPConfig.WriteBuffer < 0 {
			return nil, errors.New("peer: SCTPConfig.WriteBuffer must be non-negative")
		}
		cfg.SCTPConfig = cloneSCTPConfig(cfg.SCTPConfig)
	}
	if cfg.DecodeLimits.MaxMessageBytes < 0 || cfg.DecodeLimits.MaxAVPs < 0 || cfg.DecodeLimits.MaxGroupedDepth < 0 {
		return nil, errors.New("peer: DecodeLimits must be non-negative")
	}
	if cfg.DecodeLimits.MaxMessageBytes > 0 && cfg.DecodeLimits.MaxMessageBytes < diam.HeaderLength {
		return nil, fmt.Errorf("peer: DecodeLimits.MaxMessageBytes %d below header length %d", cfg.DecodeLimits.MaxMessageBytes, diam.HeaderLength)
	}
	if cfg.Timers.Request == 0 {
		cfg.Timers.Request = 30 * time.Second
	}
	if cfg.DuplicateSuppression != nil {
		opts := *cfg.DuplicateSuppression
		if err := opts.defaults(cfg.Timers.Request); err != nil {
			return nil, err
		}
		cfg.DuplicateSuppression = &opts
	}
	if cfg.Limits.PendingPerPeer == 0 {
		cfg.Limits.PendingPerPeer = 1024
	}
	if cfg.Limits.RetryWorkers == 0 {
		cfg.Limits.RetryWorkers = min(runtime.GOMAXPROCS(0), 16)
	}
	if cfg.Limits.RetryQueue == 0 {
		cfg.Limits.RetryQueue = max(cfg.Limits.PendingPerPeer, diam.DefaultServerLimits().MaxPendingRequests)
	}
	m := &Manager{handlerMux: diam.NewServeMux(), cfg: cfg, useSystemClock: useSystemClock, dynamicRoutes: make(map[routeKey][]dynamicRoute), peers: make(map[string]*actor), sessions: make(map[diam.Conn]*session), retiredSessions: make(map[diam.Conn]*session), done: make(chan struct{}), closed: make(chan struct{}), callbackQ: make(chan PeerEvent, cfg.Limits.ObserverQueue), pending: make(map[*session]map[uint32]*pendingRequest), controls: make(map[*session]map[uint32]struct{}), localApps: make(map[uint32]struct{})}
	m.dynamicRoutesByActor = make(map[*actor][]routeKey)
	m.observerKey = diam.ObserverIdentityKey(cfg.Observer)
	m.cfg.Peers = nil
	m.abortPool = resource.NewPool(diam.DefaultServerLimits().MaxAbortWorkers)
	if cfg.Runtime != nil {
		m.abortPool = cfg.Runtime.AbortPool()
	}
	m.closingCh = make(chan struct{})
	m.logicalPending = make(map[*pendingRequest]struct{})
	m.retries = executor.New(cfg.Limits.RetryWorkers, cfg.Limits.RetryQueue,
		m.runRetry, executor.Hooks[retryTask]{Release: m.releaseRetryTask})
	if opts := cfg.DuplicateSuppression; opts != nil {
		m.duplicates = &duplicateSuppressor{owner: m, cfg: *opts, entries: make(map[duplicateKey]*duplicateEntry)}
	}
	if cfg.EndToEnd != nil {
		m.endToEndSem = make(chan struct{}, max(cfg.Limits.Events, 64))
	}
	// Pin the dictionary snapshot and local application table from one atomic
	// snapshot so advertised CER/CEA capabilities, wire decoding, and routing
	// eligibility cannot diverge if the dictionary parser is mutated later.
	dictionary := m.dictionary()
	m.dictSnapshot = dictionary.Snapshot()
	m.DictionarySnapshot = transport.DictionarySnapshot(func() *dict.Snapshot { return m.dictSnapshot })
	apps := m.dictSnapshot.Apps()
	m.localBaseApps = make([]base.LocalApplication, 0, len(apps))
	for _, app := range apps {
		if app.ID == 0 {
			continue
		}
		vendors := make([]uint32, 0, len(app.Vendor))
		for _, v := range app.Vendor {
			vendors = append(vendors, v.ID)
		}
		m.localBaseApps = append(m.localBaseApps, base.LocalApplication{
			ID:               app.ID,
			AppType:          app.Type,
			Vendor:           app.ApplicationVendor(),
			SupportedVendors: vendors,
		})
	}
	localCapabilities := m.baseSettings(nil)
	for _, id := range base.AdvertisedApplicationIDs(localCapabilities) {
		m.localApps[id] = struct{}{}
	}
	m.routes.Store(&routeTable{entries: make(map[routeKey][]string)})
	for _, peer := range cfg.Peers {
		a, err := m.staticActor(peer)
		if err != nil {
			return nil, err
		}
		if _, err := m.registerStatic(a); err != nil {
			return nil, err
		}
	}
	go m.deliverEvents()
	for _, a := range m.peers {
		a.notify(nil)
		go a.run()
	}
	return m, nil
}

func cloneSCTPConfig(cfg *diam.SCTPConfig) *diam.SCTPConfig {
	if cfg == nil {
		return nil
	}
	cp := *cfg
	if cfg.NoDelay != nil {
		v := *cfg.NoDelay
		cp.NoDelay = &v
	}
	if cfg.DelayedSACK != nil {
		v := *cfg.DelayedSACK
		cp.DelayedSACK = &v
	}
	if cfg.ReadBuffer != nil {
		v := *cfg.ReadBuffer
		cp.ReadBuffer = &v
	}
	if cfg.WriteBuffer != nil {
		v := *cfg.WriteBuffer
		cp.WriteBuffer = &v
	}
	if cfg.PartialReliability != nil {
		v := *cfg.PartialReliability
		cp.PartialReliability = &v
	}
	return &cp
}

func (m *Manager) watchdogFloor() time.Duration {
	if m.cfg.watchdogTiming != nil {
		return m.cfg.watchdogTiming.floor
	}
	return watchdog.MinimumTw
}

func (m *Manager) ingressQueueCap() int {
	if m.cfg.Limits.IngressQueue > 0 {
		return m.cfg.Limits.IngressQueue
	}
	if m.cfg.Limits.Events > 0 {
		return m.cfg.Limits.Events
	}
	return 64
}

func (m *Manager) writeQueueCap() int {
	if m.cfg.Limits.WriteQueue > 0 {
		return m.cfg.Limits.WriteQueue
	}
	if m.cfg.Limits.Events > 0 {
		return m.cfg.Limits.Events
	}
	return 64
}

func (m *Manager) applicationQueueCap() int {
	if m.cfg.Limits.ApplicationQueue > 0 {
		return m.cfg.Limits.ApplicationQueue
	}
	return max(m.handlersPerConnection()*4, 64)
}

func (m *Manager) handlersPerConnection() int {
	if m.cfg.Limits.HandlersPerConnection > 0 {
		return m.cfg.Limits.HandlersPerConnection
	}
	return 64
}

func (m *Manager) nextEndToEndID(ctx context.Context, timeout time.Duration, stopCh, actorStop <-chan struct{}) (uint32, error) {
	if m.cfg.EndToEnd == nil {
		return diam.NextEndToEndID(), nil
	}
	return m.callEndToEnd(ctx, timeout, stopCh, actorStop, m.cfg.EndToEnd)
}

// callEndToEnd isolates a custom End-to-End generator so a panic,
// runtime.Goexit, or blocking call cannot strand a protocol actor, synchronous
// Send caller, or leak unbounded goroutines.
func (m *Manager) callEndToEnd(ctx context.Context, timeout time.Duration, stopCh, actorStop <-chan struct{}, fn func() (uint32, error)) (uint32, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	if m.endToEndSem != nil {
		select {
		case m.endToEndSem <- struct{}{}:
		case <-ctx.Done():
			return 0, fmt.Errorf("peer: End-to-End generator: %w", ctx.Err())
		case <-m.done:
			return 0, fmt.Errorf("peer: End-to-End generator: %w", ErrFailover)
		case <-stopCh:
			return 0, fmt.Errorf("peer: End-to-End generator: %w", net.ErrClosed)
		case <-actorStop:
			return 0, fmt.Errorf("peer: End-to-End generator: %w", net.ErrClosed)
		}
	}
	type result struct {
		id  uint32
		err error
	}
	ch := make(chan result, 1)
	go func() {
		if m.endToEndSem != nil {
			defer func() { <-m.endToEndSem }()
		}
		var (
			id        uint32
			err       error
			completed bool
		)
		defer func() {
			if r := recover(); r != nil {
				ch <- result{err: fmt.Errorf("peer: End-to-End generator panicked: %v", r)}
				return
			}
			if !completed {
				ch <- result{err: errors.New("peer: End-to-End generator exited abnormally")}
			}
		}()
		id, err = fn()
		completed = true
		ch <- result{id: id, err: err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return 0, fmt.Errorf("peer: End-to-End generator: %w", r.err)
		}
		return r.id, nil
	case <-ctx.Done():
		return 0, fmt.Errorf("peer: End-to-End generator: %w", ctx.Err())
	case <-m.done:
		return 0, fmt.Errorf("peer: End-to-End generator: %w", ErrFailover)
	case <-stopCh:
		return 0, fmt.Errorf("peer: End-to-End generator: %w", net.ErrClosed)
	case <-actorStop:
		return 0, fmt.Errorf("peer: End-to-End generator: %w", net.ErrClosed)
	}
}

func (m *Manager) copyPeerConfig(cfg PeerConfig) (PeerConfig, error) {
	if cfg.ConnectTimeout < 0 {
		return PeerConfig{}, errors.New("peer: ConnectTimeout must be non-negative")
	}
	if cfg.CERTimeout < 0 {
		return PeerConfig{}, errors.New("peer: CERTimeout must be non-negative")
	}
	if cfg.ClosingTimeout < 0 {
		return PeerConfig{}, errors.New("peer: ClosingTimeout must be non-negative")
	}
	if cfg.Watchdog != nil {
		wd := *cfg.Watchdog
		if wd.Interval < 0 {
			return PeerConfig{}, errors.New("peer: Watchdog.Interval must be non-negative")
		}
		if wd.Interval > 0 {
			floor := m.watchdogFloor()
			if wd.Interval < floor {
				return PeerConfig{}, fmt.Errorf("peer: Watchdog.Interval %s below RFC 3539 §3.4.1 minimum %s", wd.Interval, floor)
			}
		}
		if err := diam.ValidateStream(nil, wd.Stream); err != nil {
			return PeerConfig{}, err
		}
		cfg.Watchdog = &wd
	}
	if err := cfg.normalizePolicy(); err != nil {
		return PeerConfig{}, err
	}
	endpoints := make([]Endpoint, len(cfg.Endpoints))
	for i, e := range cfg.Endpoints {
		cloned, err := cloneEndpoint(e)
		if err != nil {
			return PeerConfig{}, err
		}
		endpoints[i] = cloned
	}
	cfg.Endpoints = endpoints
	return cfg, nil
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

func (m *Manager) staticActor(cfg PeerConfig) (*actor, error) {
	if err := validateStaticHost(cfg.Host); err != nil {
		return nil, err
	}
	copyCfg, err := m.copyPeerConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &actor{m: m, cfg: copyCfg, removalWake: make(chan struct{}, 1), events: make(chan event, m.cfg.Limits.Events), done: make(chan struct{}), state: Closed}, nil
}

// AddPeer registers a static peer before or after Start. A running manager
// immediately schedules the initial dial for peers with endpoints.
func (m *Manager) AddPeer(cfg PeerConfig) error {
	a, err := m.staticActor(cfg)
	if err != nil {
		return err
	}
	running, err := m.registerStatic(a)
	if err != nil {
		return err
	}
	// Publish before the actor can process any queued event, including a
	// concurrent Start or inbound CER. Observer overflow logging can block.
	a.notify(nil)
	go a.run()
	if running && len(a.cfg.Endpoints) != 0 {
		a.post(event{kind: start})
	}
	return nil
}

func (m *Manager) registerStatic(a *actor) (bool, error) {
	m.drainMu.RLock()
	defer m.drainMu.RUnlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closing {
		return false, net.ErrClosed
	}
	if m.isDraining() {
		return false, ErrDraining
	}
	if m.started && m.runCtx.Err() != nil {
		return false, ErrManagerNotRunning
	}
	key := identity(a.cfg.Host)
	if key == identity(m.cfg.Settings.OriginHost) {
		return false, errors.New("peer: local and peer Origin-Host collide")
	}
	if existing := m.peers[key]; existing != nil {
		if existing.removal.Load() != nil {
			return false, ErrPeerRemoving
		}
		return false, fmt.Errorf("peer: duplicate Host %s", a.cfg.Host)
	}
	a.snapshotValue.Store(PeerSnapshot{Host: a.cfg.Host, State: Closed, Watchdog: WatchdogInitial, IneligibleReason: IneligibleNotOpen})
	m.peers[key] = a
	m.wg.Add(1)
	// Start takes its snapshot under the same lock. Exactly one caller
	// owns the initial dial, even if the actor hasn't started running yet.
	return m.started, nil
}

// DiameterRuntime returns the admission domain required by this handler.
func (m *Manager) DiameterRuntime() *diam.Runtime { return m.cfg.Runtime }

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
	if s.Runtime != nil && s.Runtime != m.cfg.Runtime || s.Limits != (diam.ServerLimits{}) {
		return errors.New("peer: conflicting server runtime")
	}
	if err := s.ConfigureHandlerBeforeServe(m, nil, m.shutdownConnection); err != nil {
		return err
	}
	if m.cfg.Runtime != nil {
		s.Runtime = m.cfg.Runtime
	}
	if s.WriteTimeout <= 0 || s.WriteTimeout > m.cfg.Timers.Write {
		s.WriteTimeout = m.cfg.Timers.Write
	}
	if s.Observer == nil {
		s.Observer = m.transportObserver()
	}
	if s.LogMode == 0 {
		s.LogMode = m.cfg.LogMode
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
		if len(a.cfg.Endpoints) > 0 && !a.retiring.Load() {
			a.post(event{kind: start})
		}
	}
	return nil
}

// snapshotActors copies membership only. Sampling an actor or session can
// invoke the configured clock or query a live transport and must run outside m.mu.
func (m *Manager) snapshotActors() ([]*actor, []*session) {
	m.mu.RLock()
	actors := make([]*actor, 0, len(m.peers))
	for _, a := range m.peers {
		actors = append(actors, a)
	}
	sessions := make([]*session, 0, len(m.sessions))
	for _, s := range m.sessions {
		sessions = append(sessions, s)
	}
	m.mu.RUnlock()
	return actors, sessions
}

func (m *Manager) Peers() []PeerSnapshot {
	actors, _ := m.snapshotActors()
	out := make([]PeerSnapshot, len(actors))
	for i, a := range actors {
		out[i] = a.snapshot()
		a.diagnostics(&out[i])
	}
	// A stable order keeps health and test snapshots deterministic.
	slices.SortFunc(out, func(a, b PeerSnapshot) int {
		return compareIdentity(a.Host, b.Host)
	})
	return out
}

func (m *Manager) isDraining() bool { return m.draining.Load() }

func (m *Manager) tryAdmitAppWork(counter *atomic.Int64, owner *actor) bool {
	m.drainMu.RLock()
	defer m.drainMu.RUnlock()
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.draining.Load() || m.closing || owner != nil && owner.retiring.Load() {
		return false
	}
	// Publish handler ownership before removal can acquire mu, including
	// requests replayed before the active session is published.
	if owner != nil {
		owner.handlersInFlight.Add(1)
	}
	counter.Add(1)
	return true
}

func (m *Manager) finishAppWork(counter *atomic.Int64) {
	counter.Add(-1)
	if !m.draining.Load() {
		return
	}
	if m.activeSends.Load() == 0 && m.activeHandlers.Load() == 0 {
		m.signalDrainedIfIdle()
	}
}

func (m *Manager) signalDrainedIfIdle() {
	m.drainMu.Lock()
	if m.drained != nil && !m.drainedClosed && (m.activeSends.Load() == 0 && m.activeHandlers.Load() == 0 || m.isClosing()) {
		m.drainedClosed = true
		close(m.drained)
	}
	m.drainMu.Unlock()
}

// Drain stops admitting new outbound Send calls (which fail with ErrDraining)
// and rejects newly arriving inbound application requests with an RFC 6733
// §§6.5, 7.1.3/7.1.5 overload answer (3004 when top-level Destination-Host is
// present, 5012 otherwise), while allowing matched answers to in-flight Sends,
// running application handlers, watchdogs, and disconnect exchanges to finish.
// Drain returns once all admitted application work has finished, the Manager
// has closed, or ctx expires.
func (m *Manager) Drain(ctx context.Context) error {
	if ctx == nil {
		return errors.New("peer: nil context")
	}
	m.drainMu.Lock()
	m.draining.Store(true)
	if m.activeSends.Load() == 0 && m.activeHandlers.Load() == 0 {
		m.drainMu.Unlock()
		return nil
	}
	if m.drained == nil {
		m.drained = make(chan struct{})
	}
	ch := m.drained
	m.drainMu.Unlock()
	select {
	case <-ch:
		return nil
	case <-m.closed:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Shutdown drains in-flight outbound Send calls and admitted inbound request
// handlers before disconnecting peers with DPR and closing the Manager.
// It validates cause before changing Manager state. If ctx expires during
// Drain, Shutdown still initiates forceful peer closure before returning ctx.Err().
func (m *Manager) Shutdown(ctx context.Context, cause sm.DisconnectCause) error {
	if ctx == nil {
		return errors.New("peer: nil context")
	}
	if cause > sm.DisconnectDoNotWantToTalkToYou {
		return fmt.Errorf("invalid Disconnect-Cause %d", cause)
	}
	if err := m.Drain(ctx); err != nil {
		_ = m.Close(ctx, cause)
		return err
	}
	return m.Close(ctx, cause)
}

// Close disconnects every peer and waits for shutdown, including running request
// handlers, or ctx cancellation. It sends DPR without waiting for handlers, and an
// answer written after a session closes fails. A handler must not call Close
// synchronously: Close would wait for that handler until ctx ends.
// A cause outside the values defined by RFC 6733 §5.4.3 returns an
// "invalid Disconnect-Cause" error before changing shutdown or peer state.
func (m *Manager) Close(ctx context.Context, cause sm.DisconnectCause) error {
	if ctx == nil {
		return errors.New("peer: nil context")
	}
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
	close(m.closingCh)
	actors := make([]*actor, 0, len(m.peers)+len(m.retiredActors))
	actors = append(actors, m.retiredActors...)
	for _, a := range m.peers {
		actors = append(actors, a)
	}
	m.mu.Unlock()
	// Settle queued retries before waiting for actors, even if a worker is stalled.
	for _, task := range m.retries.Stop() {
		m.complete(task.request, nil, ErrFailover)
		m.wg.Done()
	}
	for _, a := range actors {
		a.requestStop(cause)
	}
	finished := make(chan struct{})
	go func() {
		for _, a := range m.allActors() {
			<-a.done
		}
		m.closeSessions()
		m.failoverAllPending()
		close(m.done)
		m.wg.Wait()
		if d := m.duplicates; d != nil {
			d.close()
		}
		m.observer.Close()
		close(m.closed)
		m.signalDrainedIfIdle()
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

// tryAddWork acquires a Manager.wg count behind m.mu/m.closing so asynchronous
// workers started outside existing tracked workers cannot race Manager.Close's
// WaitGroup.Wait.
func (m *Manager) tryAddWork() bool {
	m.mu.RLock()
	if m.closing {
		m.mu.RUnlock()
		return false
	}
	m.wg.Add(1)
	m.mu.RUnlock()
	return true
}

func (m *Manager) closeSessions() {
	forced := m.forced.Load()
	m.mu.RLock()
	ss := make([]*session, 0, len(m.sessions))
	for _, s := range m.sessions {
		ss = append(ss, s)
	}
	m.mu.RUnlock()
	for _, s := range ss {
		if forced || m.forced.Load() {
			s.forceCloseAsync()
		} else {
			s.close()
		}
	}
}
func (m *Manager) forceClose() {
	m.forced.Store(true)
	for _, a := range m.allActors() {
		a.requestForceClose()
	}
	m.mu.RLock()
	ss := make([]*session, 0, len(m.sessions))
	for _, s := range m.sessions {
		ss = append(ss, s)
	}
	m.mu.RUnlock()
	// Seal all session state and settle pending requests synchronously without
	// blocking on potentially slow physical transport Close calls or configured
	// slog.Handlers, then abort every transport asynchronously.
	for _, s := range ss {
		s.sealClose(true, true)
	}
	m.failoverAllPending()
	for _, s := range ss {
		s.scheduleAbort()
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
	if m.cfg.LogMode != 0 {
		m.events.Log(m.cfg.Logger, m.cfg.LogMode, diam.Event{Layer: diam.LayerProtocol, Kind: diam.EventMessageRejected, Reason: peerReason(err), Outcome: diam.OutcomeFailure})
		return
	}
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
			if m.cfg.LogMode != 0 {
				m.events.Log(m.cfg.Logger, m.cfg.LogMode, diam.Event{Layer: diam.LayerObservation, Kind: diam.EventObserverFailed, Reason: diam.ReasonInternalError, Outcome: diam.OutcomeFailure})
				return
			}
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
	if m.cfg.LogMode != 0 {
		return m.events.Logger(m.cfg.Logger, m.cfg.LogMode)
	}
	if m.cfg.Logger != nil {
		return m.cfg.Logger
	}
	return slog.Default()
}
func (m *Manager) notify(e PeerEvent) {
	if !m.queueEvent(e) {
		m.logDroppedEvent(e)
	}
}

// queueEvent allows registration changes and event ordering to share m.mu.
// Log overflow only after releasing the lock.
func (m *Manager) queueEvent(e PeerEvent) bool {
	select {
	case m.callbackQ <- e:
		return true
	default:
		m.callbackDrops.Add(1)
		return false
	}
}

func (m *Manager) logDroppedEvent(e PeerEvent) {
	if m.cfg.LogMode != 0 {
		m.events.Log(m.cfg.Logger, m.cfg.LogMode, diam.Event{Layer: diam.LayerObservation, Kind: diam.EventObserverDropped, Reason: diam.ReasonQueueFull, Outcome: diam.OutcomeDropped})
		return
	}
	m.logger().LogAttrs(context.Background(), slog.LevelWarn, "peer: event queue full; event dropped",
		slog.String("peer_host", string(e.Peer.Host)), slog.Any("error", e.Reason))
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
		s.close()
		return
	}
	a.requestStopSession(s)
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
	} else if d.drainReject {
		s.enqueueOverloadRejection(msg)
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
	cfg := base.Settings{DictionarySnapshot: m.dictSnapshot, OriginHost: m.cfg.Settings.OriginHost, OriginRealm: m.cfg.Settings.OriginRealm, VendorID: m.cfg.Settings.VendorID, ProductName: m.cfg.Settings.ProductName, OriginStateID: m.cfg.Settings.OriginStateID, FirmwareRevision: m.cfg.Settings.FirmwareRevision, HostIPAddresses: base.CloneAddresses(m.cfg.Settings.HostIPAddresses), SupportedVendorID: base.CloneAVPs(m.cfg.Settings.SupportedVendorID), AuthApplicationID: base.CloneAVPs(m.cfg.Settings.AuthApplicationID), AcctApplicationID: base.CloneAVPs(m.cfg.Settings.AcctApplicationID), VendorSpecificApplicationID: base.CloneAVPs(m.cfg.Settings.VendorSpecificApplicationID)}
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
	if m.localBaseApps != nil {
		cfg.Applications = append(cfg.Applications, m.localBaseApps...)
	} else {
		dictionary := m.dictionary()
		for _, app := range sm.PrepareSupportedApps(dictionary) {
			cfg.Applications = append(cfg.Applications, base.LocalApplication{ID: app.ID, AppType: app.AppType, Vendor: app.Vendor, SupportedVendors: app.SupportedVendors})
		}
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
