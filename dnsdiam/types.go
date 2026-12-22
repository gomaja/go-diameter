package dnsdiam

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/peer"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

// RRType identifies the DNS record requested from Resolver.
type RRType uint16

const (
	TypeA     RRType = 1
	TypeCNAME RRType = 5
	TypeAAAA  RRType = 28
	TypeSRV   RRType = 33
	TypeNAPTR RRType = 35
)

// RCode is a DNS response code. Success with no relevant records is NODATA.
type RCode uint16

const (
	RCodeSuccess   RCode = 0
	RCodeNameError RCode = 3
)

// NAPTR contains the fields used by the S-NAPTR application (RFC 3958 §2.2).
type NAPTR struct {
	Order, Preference                   uint16
	Flags, Service, Regexp, Replacement string
}

// SRV contains an advertised endpoint and its selection parameters (RFC 2782).
type SRV struct {
	Priority, Weight, Port uint16
	Target                 string
}

// Record is a package-owned DNS answer. TTL is in seconds; values with the
// high bit set are treated as zero (RFC 2181 §8).
type Record struct {
	Name    string
	Type    RRType
	TTL     uint32
	NAPTR   *NAPTR
	SRV     *SRV
	Address netip.Addr
	CNAME   string
}

// Answer records a single absolute-name query. Authenticated is true only if
// a trusted resolver has validated the data; it does not authorize a peer's
// Diameter role (RFC 6733 §5.2). Receipt time is required for positive records.
type Answer struct {
	Records           []Record
	RCode             RCode
	ReceivedAt        time.Time
	Authenticated     bool
	NegativeExpiresAt time.Time
}

// Resolver provides complete answer records without exposing a DNS client's
// types. Implementations must be safe for concurrent queries and honor ctx.
type Resolver interface {
	Lookup(ctx context.Context, name string, rrtype RRType) (Answer, error)
}

// Transport is an opaque S-NAPTR protocol tag, not a parsed namespace
// (RFC 6408 §3). DTLS uses the IANA-registered diameter.dtls.sctp tag
// (RFC 6733 §11.6); discovery also accepts the RFC 6733 §5.2 diameter.dtls alias.
type Transport string

const (
	TLS  Transport = "diameter.tls.tcp"
	DTLS Transport = "diameter.dtls.sctp"
	TCP  Transport = "diameter.tcp"
	SCTP Transport = "diameter.sctp"
)

// Request describes the service and transports a caller can use. An empty
// transport list uses TLS for Discover and the authorized profiles for
// DialContext and Watch. RequireAuthenticated requires trusted
// DNS validation in addition to transport and role authentication.
type Request struct {
	Realm                string
	ApplicationID        uint32
	Transports           []Transport
	RequireAuthenticated bool
}

// Candidate describes a connection attempt. Host remains a DNS name even when
// the transport dials Addresses. Names preserves all discovery names for site
// certificate validation (RFC 6733 §5.2).
type Candidate struct {
	Realm                               string
	ApplicationID                       uint32
	Transport                           Transport
	Host                                string
	Port                                uint16
	Addresses                           []netip.Addr
	Names                               []string
	Order, Preference, Priority, Weight uint16
	TTL                                 time.Duration
	ExpiresAt                           time.Time
}

// RefreshEvent reports the outcome of a Controller.Watch reconciliation cycle.
type RefreshEvent struct {
	Realm         string
	ApplicationID uint32
	Err           error
	ExpiresAt     time.Time
	NextRetry     time.Time
}

// TLSProfile authorizes mutual TLS/TCP. When credentials or trust are
// selected dynamically, Revision must report a new value on rotation.
// Controllers sample it on reconciliation and replace stale sessions.
type TLSProfile struct {
	X509     diam.X509Config
	Revision func() uint64
}

// DTLSProfile authorizes mutual DTLS/SCTP with reliable delivery.
// Revision has the same semantics as TLSProfile.Revision.
type DTLSProfile struct {
	Config   diam.DTLSSCTPConfig
	SCTP     diam.SCTPOptions
	Revision func() uint64
}

// ExternalProtectionPolicy declares how traffic outside TLS/DTLS is
// protected. Transports defaults to both TCP and SCTP.
type ExternalProtectionPolicy struct {
	Protection diam.ExternalProtection
	SCTP       diam.SCTPOptions
	Transports []Transport
}

// Policy supplies transport credentials and explicit Diameter role authority.
// NewController and DialContext snapshot the profiles. Callbacks and opaque
// signers must be safe for concurrent use. Authorize is required independently
// of certificate and DNS validation (RFC 6733 §5.2).
type Policy struct {
	TLS      *TLSProfile
	DTLS     *DTLSProfile
	External *ExternalProtectionPolicy
	// Runtime applies to DialContext. Configure a managed runtime on peer.Manager.
	Runtime *diam.Runtime
	// Family restricts remote and local addresses. LocalPort zero is ephemeral.
	// Multiple local addresses require SCTP.
	Family     diam.AddressFamily
	LocalAddrs []netip.Addr
	LocalPort  uint16
	// AuthorizationExpiry optionally limits a successful role grant. A zero
	// time means the grant has no additional deadline.
	AuthorizationExpiry func(Candidate, diam.Conn, *smpeer.Metadata) time.Time
	Authorize           func(Candidate, diam.Conn, *smpeer.Metadata) error
	AllowRealm          func(requested, actual string) bool

	// RequireExactRoute prevents a default route alone from suppressing DNS
	// discovery. By default any eligible configured route takes precedence
	// (RFC 6733 §5.2).
	RequireExactRoute bool

	// TargetPeers sets the desired number of discovered peers acquired per
	// (realm, application) binding by Controller. Zero defaults to 2; values
	// above 64 are rejected by NewController.
	TargetPeers int

	// MaxConcurrentReconciliations bounds parallel discovery and acquisition
	// operations across distinct (realm, application) bindings in Controller.
	// Zero defaults to 16; values above 256 are rejected by NewController.
	MaxConcurrentReconciliations int

	// SCTPMultihome, when true, constructs a primary multihomed SCTP bootstrap
	// endpoint containing the selected remote addresses on a shared port
	// before single-address fallbacks.
	SCTPMultihome bool

	// OrderAddresses optionally reorders a candidate's discovered IP addresses
	// before constructing endpoints. It receives a defensive copy and must return
	// a non-empty subset of those same addresses.
	OrderAddresses func([]netip.Addr) []netip.Addr

	// OnRefresh optionally observes Controller.Watch reconciliation cycles (both
	// initial and subsequent refreshes). Delivery is best-effort and ordered
	// among delivered events on a dedicated observer goroutine backed by a
	// bounded 256-event queue outside controller locks and watch timers; if the
	// queue fills while an observer is slow, new events are dropped rather than
	// blocking watch reconciliation or Controller.Close. Panics are recovered,
	// and calling Controller.Close from OnRefresh will not deadlock.
	OnRefresh func(RefreshEvent)

	// Clock optionally replaces time.AfterFunc for Controller background reaping
	// timers in tests. Nil uses the standard real clock.
	Clock peer.Clock
}

var (
	ErrNoService            = errors.New("dnsdiam: no supported service")
	ErrDNS                  = errors.New("dnsdiam: DNS lookup failed")
	ErrInvalid              = errors.New("dnsdiam: invalid configuration or DNS data")
	ErrLimit                = errors.New("dnsdiam: discovery resource limit exceeded")
	ErrExpired              = errors.New("dnsdiam: discovery expired")
	ErrUnauthorized         = errors.New("dnsdiam: peer not authorized")
	ErrUnsupportedTransport = errors.New("dnsdiam: transport is not supported")
	ErrConflict             = errors.New("dnsdiam: conflicting concurrent watch policy")
)
