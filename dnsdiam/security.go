package dnsdiam

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/peer"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

type clientExpiryKey struct{}

// tlsEvidence keeps callback selection evidence with the configuration that
// produced it. Its owner may retain it only for compatible discovery proofs.
// On Go 1.27+, real TLS connections read their presented client certificate
// directly from tls.ConnectionState.LocalCertificate. On Go 1.26 (and for
// synthetic test connections without an underlying net.Conn), tlsEvidence
// tracks verified-handshake and client-selection counts conservatively so
// overlapping or failed handshakes can never grant a longer deadline or admit
// an uncertified connection. Each admitted connection pins its own client
// certificate expiry in conn.Context() so subsequent rotations neither shorten
// active connections nor carry stale caps forward once prior handshakes settle.
type tlsEvidence struct {
	config         *tls.Config
	staticFallback []tls.Certificate // non-empty only when caller provided static Certificates without GetClientCertificate

	mu          sync.Mutex
	verified    int
	selected    int
	cohortCount int
	cohortMin   time.Time
}

func (e *tlsEvidence) noteVerified() {
	e.mu.Lock()
	e.verified++
	e.mu.Unlock()
}

// abortVerified retires the verification counter for a handshake whose
// GetClientCertificate callback aborted the handshake with an error or panic,
// preventing a transient credential-selection failure from poisoning subsequent
// reconnects on the same tlsEvidence (Go 1.26 fallback path).
func (e *tlsEvidence) abortVerified() {
	e.mu.Lock()
	if e.verified > e.selected {
		e.verified--
	}
	e.mu.Unlock()
}

func (e *tlsEvidence) recordSelection(deadline time.Time) {
	e.mu.Lock()
	e.selected++
	e.cohortCount++
	e.cohortMin = earlier(e.cohortMin, deadline)
	e.mu.Unlock()
}

func (e *tlsEvidence) hasVerified() bool {
	e.mu.Lock()
	v := e.verified > 0
	e.mu.Unlock()
	return v
}

func (e *tlsEvidence) consumeSelection() (time.Time, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if (e.verified > 0 && e.selected < e.verified) || e.cohortCount == 0 || e.cohortMin.IsZero() {
		return time.Time{}, false
	}
	deadline := e.cohortMin
	e.cohortCount--
	if e.selected > 0 {
		e.selected--
	}
	if e.verified > 0 {
		e.verified--
	}
	if e.cohortCount == 0 {
		e.cohortMin = time.Time{}
	}
	return deadline, true
}

// prepare keeps DNS policy outside peer.Manager. The same validator applies to
// both CER and CEA admission (RFC 6733 §§5.2, 13.1–13.2).
func (p Policy) prepare(c Candidate, now func() time.Time) (peer.Discovery, error) {
	spec, _, err := p.prepareWithEvidence(c, now, nil)
	return spec, err
}

// prepareForEndpoint prepares fresh TLS evidence and validation bound to a
// single pre-ordered endpoint without re-invoking Policy.OrderAddresses.
func (p Policy) prepareForEndpoint(c Candidate, endpoint peer.Endpoint, now func() time.Time) (peer.Discovery, error) {
	clone := p
	clone.OrderAddresses = nil
	spec, _, err := clone.prepareWithEvidence(c, now, nil)
	if err != nil {
		return peer.Discovery{}, err
	}
	ep := endpoint
	if len(spec.Peer.Endpoints) > 0 {
		ep.TLSConfig = spec.Peer.Endpoints[0].TLSConfig
	}
	spec.Peer.Endpoints = []peer.Endpoint{ep}
	return spec, nil
}

func (p Policy) prepareWithEvidence(c Candidate, now func() time.Time, retained *tlsEvidence) (peer.Discovery, *tlsEvidence, error) {
	if now == nil || p.Authorize == nil || c.Host == "" || c.Realm == "" || c.Port == 0 || len(c.Addresses) == 0 || c.ExpiresAt.IsZero() {
		return peer.Discovery{}, nil, fmt.Errorf("%w: candidate, port, clock and role policy required", ErrInvalid)
	}
	c.Addresses = append(c.Addresses[:0:0], c.Addresses...)
	c.Names = append(c.Names[:0:0], c.Names...)
	var config *tls.Config
	var evidence *tlsEvidence
	network := "tcp"
	switch c.Transport {
	case TLS:
		if p.TLSConfig == nil || p.TLSConfig.InsecureSkipVerify || (len(p.TLSConfig.Certificates) == 0 && p.TLSConfig.GetClientCertificate == nil) {
			return peer.Discovery{}, nil, fmt.Errorf("%w: verified TLS and client credentials required", ErrUnauthorized)
		}
		evidence = retained
		if evidence == nil {
			evidence = &tlsEvidence{config: p.TLSConfig.Clone()}
			config = evidence.config
			config.ServerName = c.Host
			config.Time = now
			// Disable client session resumption so every connection executes a
			// full handshake with fresh mutual certificate verification
			// (RFC 9846 §4.4.2 forbids CertificateRequest on PSK resumption).
			config.ClientSessionCache = nil
			config.SessionTicketsDisabled = true
			if config.MinVersion < tls.VersionTLS12 {
				config.MinVersion = tls.VersionTLS12
			}
			prior := config.VerifyConnection
			config.VerifyConnection = func(state tls.ConnectionState) error {
				if state.DidResume {
					return fmt.Errorf("%w: TLS session resumption is not permitted", ErrUnauthorized)
				}
				if _, err := certificateDeadline(state, c, now()); err != nil {
					return err
				}
				if prior != nil {
					if err := prior(state); err != nil {
						return err
					}
				}
				evidence.noteVerified()
				return nil
			}
			if get := config.GetClientCertificate; get != nil {
				config.GetClientCertificate = func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
					succeeded := false
					defer func() {
						if !succeeded {
							evidence.abortVerified()
						}
					}()
					cert, err := get(info)
					if err != nil {
						return nil, err
					}
					if cert == nil || len(cert.Certificate) == 0 {
						return nil, fmt.Errorf("%w: client certificate required", ErrUnauthorized)
					}
					deadline, err := localCertificateDeadline(*cert, now())
					if err != nil {
						return nil, err
					}
					evidence.recordSelection(deadline)
					succeeded = true
					return cert, nil
				}
			} else {
				// Route static Certificates through GetClientCertificate as well
				// so mutual TLS presentation is verified on every real handshake
				// (RFC 6733 §13.1), rejecting servers that omit CertificateRequest.
				staticCerts := slices.Clone(config.Certificates)
				evidence.staticFallback = staticCerts
				config.Certificates = nil
				config.GetClientCertificate = func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
					succeeded := false
					defer func() {
						if !succeeded {
							evidence.abortVerified()
						}
					}()
					for i := range staticCerts {
						if info == nil || info.SupportsCertificate(&staticCerts[i]) == nil {
							deadline, err := localCertificateDeadline(staticCerts[i], now())
							if err != nil {
								return nil, err
							}
							evidence.recordSelection(deadline)
							succeeded = true
							chosen := staticCerts[i]
							return &chosen, nil
						}
					}
					return nil, fmt.Errorf("%w: no compatible client certificate", ErrUnauthorized)
				}
			}
		}
		config = evidence.config
	case TCP, SCTP:
		if !p.AllowPlaintext {
			return peer.Discovery{}, nil, fmt.Errorf("%w: plaintext requires explicit external security policy", ErrUnauthorized)
		}
		if c.Transport == SCTP {
			network = "sctp"
		}
	default:
		return peer.Discovery{}, nil, ErrUnsupportedTransport
	}
	spec := peer.Discovery{Peer: peer.PeerConfig{Host: datatype.DiameterIdentity(c.Host)}, Realm: datatype.DiameterIdentity(c.Realm), ApplicationIDs: []uint32{c.ApplicationID}, ExpiresAt: c.ExpiresAt}
	if p.AllowRealm != nil {
		spec.AllowRealm = func(expected, actual datatype.DiameterIdentity) bool {
			return p.AllowRealm(identityName(string(expected)), identityName(string(actual)))
		}
	}
	addrs, err := orderAndValidateAddresses(c.Addresses, p.OrderAddresses)
	if err != nil {
		return peer.Discovery{}, nil, err
	}
	if c.Transport == SCTP && p.SCTPMultihome && len(addrs) > 1 {
		spec.Peer.Endpoints = append(spec.Peer.Endpoints, peer.Endpoint{
			Network:   network,
			Address:   formatSCTPBootstrapAddress(addrs, c.Port),
			TLSConfig: config,
		})
	}
	for _, ip := range addrs {
		spec.Peer.Endpoints = append(spec.Peer.Endpoints, peer.Endpoint{Network: network, Address: net.JoinHostPort(ip.String(), strconv.Itoa(int(c.Port))), TLSConfig: config})
	}
	spec.Validate = func(conn diam.Conn, meta *smpeer.Metadata) (time.Time, error) {
		if conn == nil || meta == nil || conn.Closed() {
			return time.Time{}, fmt.Errorf("%w: connection or metadata unavailable", ErrUnauthorized)
		}
		actualHost, hostErr := absolute(string(meta.OriginHost), false)
		actualRealmName, realmErr := absolute(string(meta.OriginRealm), false)
		if hostErr != nil || realmErr != nil || identityName(actualHost) != identityName(c.Host) {
			return time.Time{}, fmt.Errorf("%w: Origin-Host mismatch", ErrUnauthorized)
		}
		actualRealm := identityName(actualRealmName)
		if actualRealm != identityName(c.Realm) && (p.AllowRealm == nil || !p.AllowRealm(c.Realm, actualRealm)) {
			return time.Time{}, fmt.Errorf("%w: Origin-Realm mismatch", ErrUnauthorized)
		}
		supported := c.ApplicationID == 0
		for _, app := range meta.Applications {
			if app == c.ApplicationID || app == ^uint32(0) {
				supported = true
			}
		}
		if !supported {
			return time.Time{}, fmt.Errorf("%w: application mismatch", ErrUnauthorized)
		}
		expires := c.ExpiresAt
		if c.Transport == TLS {
			state := conn.TLS()
			if state == nil || !state.HandshakeComplete {
				return time.Time{}, fmt.Errorf("%w: TLS required", ErrUnauthorized)
			}
			if state.DidResume {
				return time.Time{}, fmt.Errorf("%w: TLS session resumption is not permitted", ErrUnauthorized)
			}
			capAt, err := certificateDeadline(*state, c, now())
			if err != nil {
				return time.Time{}, err
			}
			expires = earlier(expires, capAt)
			connectionContext := conn.Context()
			if connectionContext == nil {
				connectionContext = context.Background()
			}
			localAt, _ := connectionContext.Value(clientExpiryKey{}).(time.Time)
			if localAt.IsZero() {
				if localChain := tlsLocalCertificate(*state); len(localChain) > 0 {
					localAt, err = localCertificateDERDeadline(localChain, now())
					if err != nil {
						return time.Time{}, err
					}
				} else if hasTLSLocalCertificate && isRealTLSConn(conn) {
					// On Go 1.27+, an empty LocalCertificate on a real *tls.Conn
					// proves no client certificate was sent (both static and
					// callback credentials require mutual authentication).
					return time.Time{}, fmt.Errorf("%w: client certificate was not sent", ErrUnauthorized)
				} else if len(evidence.staticFallback) > 0 && !isRealTLSConn(conn) && !evidence.hasVerified() {
					// Synthetic non-TLS test connections with static credentials
					// that never ran VerifyConnection still validate all static
					// credentials directly.
					for _, cert := range evidence.staticFallback {
						certAt, err := localCertificateDeadline(cert, now())
						if err != nil {
							return time.Time{}, err
						}
						localAt = earlier(localAt, certAt)
					}
				} else {
					var ok bool
					localAt, ok = evidence.consumeSelection()
					if !ok {
						return time.Time{}, fmt.Errorf("%w: client certificate was not requested", ErrUnauthorized)
					}
				}
			} else if !now().Before(localAt) {
				return time.Time{}, ErrExpired
			}
			if !localAt.IsZero() {
				expires = earlier(expires, localAt)
				if prev, _ := connectionContext.Value(clientExpiryKey{}).(time.Time); prev.IsZero() {
					conn.SetContext(context.WithValue(connectionContext, clientExpiryKey{}, localAt))
				}
			}
		}
		if conn.Closed() {
			return time.Time{}, fmt.Errorf("%w: connection closed during authorization", ErrUnauthorized)
		}
		if !now().Before(expires) {
			return time.Time{}, ErrExpired
		}
		proof := c
		proof.Names = append([]string(nil), c.Names...)
		proof.Addresses = append(c.Addresses[:0:0], c.Addresses...)
		if err := p.Authorize(proof, conn, meta.Clone()); err != nil {
			return time.Time{}, fmt.Errorf("%w: %w", ErrUnauthorized, err)
		}
		if conn.Closed() {
			return time.Time{}, fmt.Errorf("%w: connection closed during authorization", ErrUnauthorized)
		}
		if !now().Before(expires) {
			return time.Time{}, ErrExpired
		}
		return expires, nil
	}
	return spec, evidence, nil
}

func isRealTLSConn(conn diam.Conn) (real bool) {
	defer func() {
		if recover() != nil {
			real = false
		}
	}()
	_, ok := conn.Connection().(*tls.Conn)
	return ok
}

func localCertificateDeadline(cert tls.Certificate, now time.Time) (time.Time, error) {
	if len(cert.Certificate) == 0 || cert.PrivateKey == nil {
		return time.Time{}, fmt.Errorf("%w: client credential missing", ErrUnauthorized)
	}
	return localCertificateDERDeadline(cert.Certificate, now)
}

func localCertificateDERDeadline(chain [][]byte, now time.Time) (time.Time, error) {
	if len(chain) == 0 {
		return time.Time{}, fmt.Errorf("%w: client credential missing", ErrUnauthorized)
	}
	var expires time.Time
	for _, raw := range chain {
		parsed, err := x509.ParseCertificate(raw)
		if err != nil || now.Before(parsed.NotBefore) || !now.Before(parsed.NotAfter) {
			return time.Time{}, fmt.Errorf("%w: expired or invalid client certificate", ErrUnauthorized)
		}
		expires = earlier(expires, parsed.NotAfter)
	}
	return expires, nil
}

// RFC 6733 §5.2: a site certificate must cover the NAPTR owner/replacement and
// SRV owner/target, as well as the identity authenticated on the connection.
func certificateDeadline(state tls.ConnectionState, c Candidate, now time.Time) (time.Time, error) {
	if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		return time.Time{}, fmt.Errorf("%w: certificate chain unverified", ErrUnauthorized)
	}
	leaf := state.PeerCertificates[0]
	for _, name := range append(append([]string(nil), c.Names...), c.Host) {
		if err := leaf.VerifyHostname(identityName(name)); err != nil {
			return time.Time{}, fmt.Errorf("%w: discovery certificate name %s: %w", ErrUnauthorized, name, err)
		}
	}
	var expires time.Time
	for _, chain := range state.VerifiedChains {
		for _, cert := range chain {
			if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				return time.Time{}, fmt.Errorf("%w: certificate expired", ErrUnauthorized)
			}
			expires = earlier(expires, cert.NotAfter)
		}
	}
	return expires, nil
}

func orderAndValidateAddresses(raw []netip.Addr, orderFn func([]netip.Addr) []netip.Addr) ([]netip.Addr, error) {
	allowed := make(map[netip.Addr]bool, len(raw))
	clean := make([]netip.Addr, 0, len(raw))
	for _, ip := range raw {
		if !ip.IsValid() || ip.Zone() != "" {
			return nil, fmt.Errorf("%w: invalid address", ErrInvalid)
		}
		u := ip.Unmap()
		if u.IsUnspecified() || u.IsMulticast() {
			return nil, fmt.Errorf("%w: unusable remote address %s", ErrInvalid, u)
		}
		if !allowed[u] {
			allowed[u] = true
			clean = append(clean, u)
		}
	}
	if len(clean) == 0 {
		return nil, fmt.Errorf("%w: empty address set", ErrInvalid)
	}
	if orderFn == nil {
		return clean, nil
	}
	ordered := orderFn(append([]netip.Addr(nil), clean...))
	if len(ordered) == 0 {
		return nil, fmt.Errorf("%w: OrderAddresses returned empty slice", ErrInvalid)
	}
	seen := make(map[netip.Addr]bool, len(ordered))
	out := make([]netip.Addr, 0, len(ordered))
	for _, ip := range ordered {
		if !ip.IsValid() || ip.Zone() != "" {
			return nil, fmt.Errorf("%w: OrderAddresses returned invalid address", ErrInvalid)
		}
		u := ip.Unmap()
		if !allowed[u] {
			return nil, fmt.Errorf("%w: OrderAddresses returned unauthorized address", ErrInvalid)
		}
		if !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	return out, nil
}

// formatSCTPBootstrapAddress builds the go-sctp multihomed address string
// "host1/host2/...:port", bracketing IPv6 literals per sctp.ResolveAddr.
func formatSCTPBootstrapAddress(addrs []netip.Addr, port uint16) string {
	var b strings.Builder
	for i, ip := range addrs {
		if i > 0 {
			b.WriteByte('/')
		}
		if ip.Is6() {
			b.WriteByte('[')
			b.WriteString(ip.String())
			b.WriteByte(']')
		} else {
			b.WriteString(ip.String())
		}
	}
	b.WriteByte(':')
	b.WriteString(strconv.Itoa(int(port)))
	return b.String()
}
