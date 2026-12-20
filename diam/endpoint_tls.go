package diam

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// RFC 9325 §§3.1.1, 4.2 and RFC 10015 §§2–4 supersede the historical
// cipher recommendations in RFC 6733 §13.1. TLS 1.3 suites are managed by Go.
var endpointSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

func cloneChain(chain [][]byte) [][]byte {
	out := slices.Clone(chain)
	for i, b := range out {
		out[i] = bytes.Clone(b)
	}
	return out
}

func (e *Endpoint) freezeX509() error {
	x := &e.security.X509
	id := &x.Identity
	cert := &id.Certificate
	if x.Authentication > AllowServerAuthenticationOnly {
		return ErrInvalidEndpoint
	}
	if x.Authentication == RequireMutualX509 && (x.TrustRoots == nil || len(cert.Certificate) == 0 && id.GetCertificate == nil && id.GetClientCertificate == nil && id.GetClientCertificateContext == nil) {
		return fmt.Errorf("%w: %w: provide trust roots and identity", ErrInvalidEndpoint, ErrMutualAuthRequired)
	}
	if x.ReferenceName != "" {
		if _, err := parseHost(x.ReferenceName); err != nil {
			return err
		}
		if e.address.ReferenceName != "" && !strings.EqualFold(e.address.ReferenceName, x.ReferenceName) {
			return fmt.Errorf("%w: conflicting reference names", ErrInvalidEndpoint)
		}
	} else {
		x.ReferenceName = e.address.ReferenceName
	}
	if x.TrustRoots != nil {
		x.TrustRoots = x.TrustRoots.Clone()
	}
	if len(cert.Certificate) > 0 {
		if cert.PrivateKey == nil {
			return fmt.Errorf("%w: missing private key", ErrInvalidEndpoint)
		}
		cert.Certificate = cloneChain(cert.Certificate)
		cert.OCSPStaple = bytes.Clone(cert.OCSPStaple)
		cert.SignedCertificateTimestamps = cloneChain(cert.SignedCertificateTimestamps)
		cert.SupportedSignatureAlgorithms = slices.Clone(cert.SupportedSignatureAlgorithms)
		for i, der := range cert.Certificate {
			parsed, err := x509.ParseCertificate(der)
			if err != nil {
				return fmt.Errorf("%w: %w", ErrInvalidEndpoint, err)
			}
			if i == 0 {
				cert.Leaf = parsed
			}
		}
		signer, ok := cert.PrivateKey.(crypto.Signer)
		if !ok {
			return fmt.Errorf("%w: expected certificate signer", ErrInvalidEndpoint)
		}
		pub, err := x509.MarshalPKIXPublicKey(signer.Public())
		if err != nil || !bytes.Equal(pub, cert.Leaf.RawSubjectPublicKeyInfo) {
			return fmt.Errorf("%w: private key does not match certificate", ErrInvalidEndpoint)
		}
	}
	e.advanced = id.GetCertificate != nil || id.GetClientCertificate != nil || id.GetClientCertificateContext != nil || x.TLSConfig != nil
	if e.advanced || x.AuthorizePeer != nil {
		e.revision = policyRevision.Add(1)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true}
	if t := x.TLSConfig; t != nil {
		if t.InsecureSkipVerify || t.GetConfigForClient != nil || t.Time != nil || t.Rand != nil || t.Renegotiation != tls.RenegotiateNever {
			return fmt.Errorf("%w: unsafe TLS override", ErrInvalidEndpoint)
		}
		cfg.NextProtos = slices.Clone(t.NextProtos)
		cfg.CurvePreferences = slices.Clone(t.CurvePreferences)
		cfg.VerifyConnection = t.VerifyConnection
		cfg.VerifyPeerCertificate = t.VerifyPeerCertificate
		cfg.DynamicRecordSizingDisabled = t.DynamicRecordSizingDisabled
		cfg.MaxVersion = t.MaxVersion
		if t.MinVersion > cfg.MinVersion {
			cfg.MinVersion = t.MinVersion
		}
		if x.CipherSuites == nil {
			x.CipherSuites = t.CipherSuites
		}
	}
	if x.MinVersion != 0 && x.MinVersion < tls.VersionTLS12 {
		return ErrInvalidEndpoint
	}
	if x.MinVersion < cfg.MinVersion {
		x.MinVersion = cfg.MinVersion
	}
	if x.MinVersion > tls.VersionTLS13 || cfg.MaxVersion != 0 && (cfg.MaxVersion < x.MinVersion || cfg.MaxVersion > tls.VersionTLS13) {
		return ErrInvalidEndpoint
	}
	if x.CipherSuites == nil {
		x.CipherSuites = endpointSuites
	}
	if len(x.CipherSuites) == 0 {
		return ErrInvalidEndpoint
	}
	for _, suite := range x.CipherSuites {
		if !slices.Contains(endpointSuites, suite) {
			return fmt.Errorf("%w: unsupported cipher suite", ErrInvalidEndpoint)
		}
	}
	x.CipherSuites = slices.Clone(x.CipherSuites)
	cfg.MinVersion = x.MinVersion
	cfg.CipherSuites = x.CipherSuites
	x.TLSConfig = cfg
	return nil
}

func (e Endpoint) peerName(role Role) string {
	name := e.security.X509.ReferenceName
	if name == "" && role == RoleClient {
		name = e.address.Host
		if name == "" && len(e.address.RemoteAddrs) == 1 {
			name = e.address.RemoteAddrs[0].String()
		}
	}
	if ip, err := netip.ParseAddr(name); err == nil {
		return ip.WithZone("").String()
	}
	return name
}

type tlsEvidence struct {
	selected [][]byte
	supplied bool
}

func (e Endpoint) validateRole(role Role) error {
	if !e.Valid() || role != RoleClient && role != RoleServer {
		return ErrInvalidEndpoint
	}
	if !e.kind.IsSecure() {
		return nil
	}
	x := e.security.X509
	if e.kind == DTLSOverSCTP && role == RoleClient && (x.TrustRoots == nil || e.peerName(role) == "") {
		return fmt.Errorf("%w: DTLS client requires trust roots and a reference name", ErrInvalidEndpoint)
	}
	id := x.Identity
	if len(id.Certificate.Certificate) == 0 && (role == RoleServer && id.GetCertificate == nil || role == RoleClient && x.Authentication == RequireMutualX509 && id.GetClientCertificate == nil && id.GetClientCertificateContext == nil) {
		return fmt.Errorf("%w: missing identity for role: %w", ErrInvalidEndpoint, ErrCertificateMissing)
	}
	return nil
}

// Selection is per handshake. On Go 1.26 the recorder is consumed only after
// handshake success. Go 1.27+ provides the actual local chain directly.
func (e Endpoint) wrapTLS(raw net.Conn, role Role, ev *tlsEvidence) *tls.Conn {
	x := e.security.X509
	cfg := x.TLSConfig.Clone()
	id := x.Identity
	record := func(cert *tls.Certificate, err error) (*tls.Certificate, error) {
		if err != nil {
			return nil, err
		}
		if cert == nil {
			cert = &id.Certificate
		}
		if len(cert.Certificate) == 0 || cert.PrivateKey == nil {
			return nil, ErrMutualAuthRequired
		}
		ev.selected = cert.Certificate
		return cert, nil
	}
	if role == RoleServer {
		if x.Authentication == RequireMutualX509 {
			cfg.ClientAuth = tls.RequireAndVerifyClientCert
			cfg.ClientCAs = x.TrustRoots
		}
		cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if id.GetCertificate != nil {
				return record(id.GetCertificate(hello))
			}
			return record(&id.Certificate, nil)
		}
		return tls.Server(raw, cfg)
	}
	cfg.ServerName = e.peerName(role)
	cfg.RootCAs = x.TrustRoots
	if x.Authentication == RequireMutualX509 {
		cfg.GetClientCertificate = func(req *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if id.GetClientCertificateContext != nil {
				return record(id.GetClientCertificateContext(req.Context(), req))
			}
			if id.GetClientCertificate != nil {
				return record(id.GetClientCertificate(req))
			}
			if err := req.SupportsCertificate(&id.Certificate); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrMutualAuthRequired, err)
			}
			return record(&id.Certificate, nil)
		}
	}
	return tls.Client(raw, cfg)
}

// Rebuild trust for externally supplied TLS. The original verified chains
// might have been built against a different pool or for a different identity.
func (e Endpoint) verifySupplied(cs *tls.ConnectionState, role Role, local [][]byte) error {
	x := e.security.X509
	if e.advanced {
		return ErrUnauthorizedPeer
	}
	if role == RoleServer || x.Authentication == RequireMutualX509 {
		if len(local) == 0 || !bytes.Equal(local[0], x.Identity.Certificate.Certificate[0]) {
			return ErrMutualAuthRequired
		}
	}
	return e.verifyPeerChain(cs, role)
}

func (e Endpoint) verifyPeerChain(cs *tls.ConnectionState, role Role) error {
	x := e.security.X509
	needPeer := role == RoleClient || x.Authentication == RequireMutualX509
	if !needPeer && len(cs.PeerCertificates) == 0 {
		cs.VerifiedChains = nil
		return nil
	}
	if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 || x.TrustRoots == nil {
		return ErrUnauthorizedPeer
	}
	opts := x509.VerifyOptions{Roots: x.TrustRoots, DNSName: e.peerName(role), Intermediates: x509.NewCertPool()}
	if role == RoleServer {
		opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	for _, c := range cs.PeerCertificates[1:] {
		opts.Intermediates.AddCert(c)
	}
	chains, err := cs.PeerCertificates[0].Verify(opts)
	if err != nil {
		return err
	}
	cs.VerifiedChains = chains
	return nil
}

func (e Endpoint) tlsState(ctx context.Context, cs tls.ConnectionState, role Role, ev tlsEvidence) (SecurityState, error) {
	local := presentedChain(cs, ev.selected)
	var expiry time.Time
	for _, der := range local {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return SecurityState{}, err
		}
		expiry = earliestExpiry(expiry, cert.NotAfter)
	}
	if !e.Valid() {
		return SecurityStateFromTLS(cs, len(local) > 0, expiry), nil
	}
	x := e.security.X509
	if !cs.HandshakeComplete || cs.DidResume || cs.Version < x.MinVersion || cs.Version == tls.VersionTLS12 && !slices.Contains(x.CipherSuites, cs.CipherSuite) {
		return SecurityState{}, ErrUnauthorizedPeer
	}
	if ev.supplied {
		if err := e.verifySupplied(&cs, role, local); err != nil {
			return SecurityState{}, err
		}
	}
	s := SecurityStateFromTLS(cs, len(local) > 0, expiry)
	return e.authorizeSecurity(ctx, role, s)
}

func (e Endpoint) authorizeSecurity(ctx context.Context, role Role, s SecurityState) (SecurityState, error) {
	x := e.security.X509
	if x.Authentication == RequireMutualX509 && (!s.MutualAuth || !s.LocalCertPresented || !s.PeerVerified) {
		return SecurityState{}, ErrMutualAuthRequired
	}
	if role == RoleClient && !s.PeerVerified {
		return SecurityState{}, ErrUnauthorizedPeer
	}
	if name := e.peerName(role); name != "" && (role == RoleClient || s.PeerVerified) {
		if err := s.VerifyPeerName(name); err != nil {
			return SecurityState{}, fmt.Errorf("%w: %w", ErrUnauthorizedPeer, err)
		}
	}
	if !s.ValidUntil.IsZero() && !time.Now().Before(s.ValidUntil) {
		return SecurityState{}, ErrUnauthorizedPeer
	}
	if x.AuthorizePeer != nil {
		if err := x.AuthorizePeer(ctx, s); err != nil {
			return SecurityState{}, fmt.Errorf("%w: %w", ErrUnauthorizedPeer, err)
		}
	}
	return s, ctx.Err()
}
