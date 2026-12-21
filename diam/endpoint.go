package diam

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gomaja/go-sctp"
)

var (
	ErrInvalidEndpoint = errors.New("diam: invalid endpoint")
	// Deprecated: use ErrUnsupportedPlatform.
	ErrDTLSSCTPUnsupported = ErrUnsupportedPlatform
	ErrCertificateMissing  = errors.New("diam: missing certificate")
	ErrMutualAuthRequired  = errors.New("diam: mutual X.509 authentication required")
	ErrUnauthorizedPeer    = errors.New("diam: unauthorized peer")
)

type Transport uint8

const (
	TransportInvalid Transport = iota
	TCP
	TLSOverTCP
	SCTP
	DTLSOverSCTP
)

func (t Transport) String() string {
	switch t {
	case TCP:
		return "tcp"
	case TLSOverTCP:
		return "tls/tcp"
	case SCTP:
		return "sctp"
	case DTLSOverSCTP:
		return "dtls/sctp"
	}
	return "invalid"
}
func (t Transport) IsSCTP() bool   { return t == SCTP || t == DTLSOverSCTP }
func (t Transport) IsSecure() bool { return t == TLSOverTCP || t == DTLSOverSCTP }

// DefaultPort follows RFC 6733 §2.1, verified erratum 3997.
func (t Transport) DefaultPort() uint16 {
	if t.IsSecure() {
		return 5868
	}
	if t == TCP || t == SCTP {
		return 3868
	}
	return 0
}

// PPID is the SCTP payload protocol identifier from RFC 6733 §11.5.
func (t Transport) PPID() uint32 {
	switch t {
	case SCTP:
		return DiameterPPID
	case DTLSOverSCTP:
		return DiameterDTLSSCTPPPID
	}
	return 0
}

type AddressFamily uint8

const (
	AnyFamily AddressFamily = iota
	IPv4Only
	IPv6Only
)

func (f AddressFamily) Network(t Transport) string {
	if t.DefaultPort() == 0 || f > IPv6Only {
		return ""
	}
	n := "tcp"
	if t.IsSCTP() {
		n = "sctp"
	}
	return n + [...]string{"", "4", "6"}[f]
}

// Address selects a host or a set of SCTP literals and an optional outbound
// bind. A zero destination port selects the transport default.
type Address struct {
	Host          string
	RemoteAddrs   []netip.Addr
	Port          uint16
	Family        AddressFamily
	LocalAddrs    []netip.Addr
	LocalPort     uint16
	ReferenceName string
}

func parseHost(host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap(), nil
	}
	name := strings.TrimSuffix(host, ".")
	if name == "" || len(name) > 253 {
		return netip.Addr{}, ErrInvalidEndpoint
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return netip.Addr{}, ErrInvalidEndpoint
		}
		for _, r := range label {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
				continue
			}
			return netip.Addr{}, ErrInvalidEndpoint
		}
	}
	return netip.Addr{}, nil
}

// ParseAddress accepts host:port or slash-separated SCTP literals sharing a port.
// Bracket IPv6 literals individually, including their interface zones.
func ParseAddress(raw string) (Address, error) {
	parts := strings.Split(raw, "/")
	host, p, err := net.SplitHostPort(parts[len(parts)-1])
	if err != nil {
		return Address{}, fmt.Errorf("%w: %w", ErrInvalidEndpoint, err)
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return Address{}, fmt.Errorf("%w: invalid port", ErrInvalidEndpoint)
	}
	a := Address{Port: uint16(port)}
	if len(parts) == 1 {
		if _, err = parseHost(host); err != nil {
			return Address{}, err
		}
		a.Host = host
		return a, nil
	}
	parts[len(parts)-1] = host
	for _, s := range parts {
		if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
			s = s[1 : len(s)-1]
		}
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return Address{}, fmt.Errorf("%w: expected SCTP IP literal", ErrInvalidEndpoint)
		}
		a.RemoteAddrs = append(a.RemoteAddrs, ip.Unmap())
	}
	return a, nil
}

// ExternalProtection is a caller declaration. Only the development setting
// permits an unprotected connection.
type ExternalProtection uint8

const (
	ExternalProtectionInvalid ExternalProtection = iota
	ExternalIPsec
	AllowUnprotectedDevelopment
)

type AuthenticationMode uint8

const (
	RequireMutualX509 AuthenticationMode = iota
	AllowServerAuthenticationOnly
)

// CertificateSource owns the static chain or selects a certificate per handshake.
// Signers and callback implementations must be safe for concurrent use.
type CertificateSource struct {
	Certificate          tls.Certificate
	GetCertificate       func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	GetClientCertificate func(*tls.CertificateRequestInfo) (*tls.Certificate, error)
	// GetClientCertificateContext takes precedence. DTLS supplies the
	// handshake context separately because its request has no TLS context.
	GetClientCertificateContext func(context.Context, *tls.CertificateRequestInfo) (*tls.Certificate, error)
}

// PeerAuthorizer runs once before protocol initialization. It must honor ctx.
type PeerAuthorizer func(ctx context.Context, state SecurityState) error
type X509Config struct {
	Identity       CertificateSource
	TrustRoots     *x509.CertPool
	ReferenceName  string
	Authentication AuthenticationMode
	MinVersion     uint16
	CipherSuites   []uint16
	AuthorizePeer  PeerAuthorizer
	// TLSConfig supplies additional TLS preferences. Managed credentials,
	// verification and session policy take precedence.
	TLSConfig *tls.Config
}

// SCTPOptions applies InitMsg stream counts over Config defaults. A non-nil
// Config.PartialReliability overrides PartialReliability.
type SCTPOptions struct {
	InitMsg              sctp.InitMsg
	PartialReliability   bool
	Config               *SCTPConfig
	PartialDeliveryPoint int
}

// DTLSSCTPLimits bounds one association. Zero selects engine defaults.
// The engine shares a byte ceiling across pending epochs and buffered
// records, so the smaller nonzero byte limit applies to both. MaxLifetime
// bounds the established association when set. MaxRecords is per epoch.
type DTLSSCTPLimits struct {
	MaxHandshakeMessage, MaxHandshakeBytes, MaxHandshakeFragments                int
	MaxCertificateBytes, MaxCertificates                                         int
	MaxBufferedRecords, MaxBufferedBytes, MaxPendingEpochBytes, MaxDrainMessages int
	MaxLifetime                                                                  time.Duration
	MaxRecords                                                                   uint64
}

type DTLSSCTPConfig struct {
	Limits                    DTLSSCTPLimits
	X509                      X509Config
	RequirePeerForwardTSNAuth bool
	StrictFinishedAuthKey     bool
	HandshakeTimeout          time.Duration
}

// Endpoint is a frozen transport policy. Its zero value cannot be used.
type Endpoint struct {
	kind       Transport
	address    Address
	options    SCTPOptions
	protection ExternalProtection
	security   DTLSSCTPConfig
	revision   uint64
	advanced   bool
}

// RequiresMutualX509 reports whether both credentials must be verified.
func (e Endpoint) RequiresMutualX509() bool {
	return e.kind.IsSecure() && e.security.X509.Authentication == RequireMutualX509
}

func (e Endpoint) Transport() Transport { return e.kind }
func (e Endpoint) Address() Address {
	a := e.address
	a.RemoteAddrs = slices.Clone(a.RemoteAddrs)
	a.LocalAddrs = slices.Clone(a.LocalAddrs)
	return a
}
func cloneOption[T any](p *T) *T {
	if p == nil {
		return nil
	}
	return new(*p)
}
func (e Endpoint) SCTPOptions() SCTPOptions {
	o := e.options
	if c := cloneOption(o.Config); c != nil {
		c.NoDelay = cloneOption(c.NoDelay)
		c.DelayedSACK = cloneOption(c.DelayedSACK)
		c.ReadBuffer = cloneOption(c.ReadBuffer)
		c.WriteBuffer = cloneOption(c.WriteBuffer)
		c.PartialReliability = cloneOption(c.PartialReliability)
		o.Config = c
	}
	return o
}
func (e Endpoint) Protection() ExternalProtection { return e.protection }
func (e Endpoint) Valid() bool                    { return e.kind.DefaultPort() != 0 }

var policyRevision atomic.Uint64

// EqualPolicy compares normalized addresses, credentials and trust. Opaque
// callbacks and advanced TLS configurations get a fresh revision per freeze.
func (e Endpoint) EqualPolicy(other Endpoint) bool {
	if !e.Valid() || e.kind != other.kind || e.protection != other.protection || e.revision != other.revision ||
		!reflect.DeepEqual(e.address, other.address) || !reflect.DeepEqual(e.options, other.options) {
		return false
	}
	a, b := e.security, other.security
	x, y := a.X509, b.X509
	cx, cy := x.Identity.Certificate, y.Identity.Certificate
	return a.RequirePeerForwardTSNAuth == b.RequirePeerForwardTSNAuth &&
		a.StrictFinishedAuthKey == b.StrictFinishedAuthKey &&
		a.HandshakeTimeout == b.HandshakeTimeout && a.Limits == b.Limits &&
		x.Authentication == y.Authentication && x.ReferenceName == y.ReferenceName &&
		x.MinVersion == y.MinVersion && slices.Equal(x.CipherSuites, y.CipherSuites) &&
		x.TrustRoots.Equal(y.TrustRoots) &&
		reflect.DeepEqual(cx.Certificate, cy.Certificate) &&
		reflect.DeepEqual(cx.SignedCertificateTimestamps, cy.SignedCertificateTimestamps) &&
		slices.Equal(cx.OCSPStaple, cy.OCSPStaple) &&
		slices.Equal(cx.SupportedSignatureAlgorithms, cy.SupportedSignatureAlgorithms)
}

func NewTCP(a Address, p ExternalProtection) (Endpoint, error) {
	return freezeEndpoint(Endpoint{kind: TCP, address: a, protection: p})
}
func NewSCTP(a Address, o SCTPOptions, p ExternalProtection) (Endpoint, error) {
	return freezeEndpoint(Endpoint{kind: SCTP, address: a, options: o, protection: p})
}
func NewTLS(a Address, x X509Config) (Endpoint, error) {
	return freezeEndpoint(Endpoint{kind: TLSOverTCP, address: a, security: DTLSSCTPConfig{X509: x}})
}
func NewDTLSSCTP(a Address, o SCTPOptions, d DTLSSCTPConfig) (Endpoint, error) {
	return freezeEndpoint(Endpoint{kind: DTLSOverSCTP, address: a, options: o, security: d})
}

func normalizeIPs(ips []netip.Addr, f AddressFamily) ([]netip.Addr, error) {
	for i, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsValid() || f == IPv4Only && !ip.Is4() || f == IPv6Only && !ip.Is6() {
			return nil, ErrInvalidEndpoint
		}
		ips[i] = ip
	}
	if len(ips) == 0 {
		return nil, nil
	}
	slices.SortFunc(ips, netip.Addr.Compare)
	return slices.Compact(ips), nil
}
func freezeEndpoint(e Endpoint) (Endpoint, error) {
	a := e.Address()
	if a.Family > IPv6Only || (a.Host == "") == (len(a.RemoteAddrs) == 0) || !e.kind.IsSCTP() && (len(a.RemoteAddrs) > 0 || len(a.LocalAddrs) > 1) {
		return Endpoint{}, fmt.Errorf("%w: invalid address combination", ErrInvalidEndpoint)
	}
	if a.Host != "" {
		ip, err := parseHost(a.Host)
		if err != nil {
			return Endpoint{}, err
		}
		if ip.IsValid() {
			if _, err = normalizeIPs([]netip.Addr{ip}, a.Family); err != nil {
				return Endpoint{}, err
			}
			a.Host = ip.String()
		} else {
			a.Host = strings.ToLower(a.Host)
		}
	}
	var err error
	if a.LocalAddrs, err = normalizeIPs(a.LocalAddrs, a.Family); err != nil {
		return Endpoint{}, err
	}
	if a.RemoteAddrs, err = normalizeIPs(a.RemoteAddrs, a.Family); err != nil {
		return Endpoint{}, err
	}
	if a.Port == 0 {
		a.Port = e.kind.DefaultPort()
	}
	if a.ReferenceName != "" {
		if _, err = parseHost(a.ReferenceName); err != nil {
			return Endpoint{}, err
		}
	}
	e.address = a
	e.options = e.SCTPOptions()
	if !e.options.valid() || e.security.HandshakeTimeout < 0 {
		return Endpoint{}, fmt.Errorf("%w: invalid transport options", ErrInvalidEndpoint)
	}
	if e.kind == DTLSOverSCTP {
		if err := e.validateDTLS(); err != nil {
			return Endpoint{}, err
		}
	}
	if e.kind.IsSecure() {
		if err = e.freezeX509(); err != nil {
			return Endpoint{}, err
		}
	} else if e.protection != ExternalIPsec && e.protection != AllowUnprotectedDevelopment {
		return Endpoint{}, fmt.Errorf("%w: declare external protection", ErrInvalidEndpoint)
	}
	return e, nil
}

// Validate the socket option widths before opening a listener or association.
func (o SCTPOptions) valid() bool {
	d := o.InitMsg.MaxInitTimeout
	if o.PartialDeliveryPoint < 0 || int64(o.PartialDeliveryPoint) > math.MaxUint32 || d < 0 || d > math.MaxUint16*time.Millisecond || d%time.Millisecond != 0 {
		return false
	}
	c := o.Config
	if c == nil {
		return true
	}
	for _, n := range []*int{c.ReadBuffer, c.WriteBuffer} {
		if n != nil && (*n <= 0 || *n > math.MaxInt32) {
			return false
		}
	}
	if sack := c.DelayedSACK; sack != nil {
		// RFC 9260 §6.2 limits delayed acknowledgments to 500 ms.
		if sack.Delay < 0 || sack.Delay > 500*time.Millisecond || sack.Delay%time.Millisecond != 0 {
			return false
		}
	}
	return c.CloseTimeout >= 0
}
