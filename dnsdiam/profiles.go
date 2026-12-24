package dnsdiam

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
)

func (p Policy) transports() []Transport {
	var out []Transport
	if p.DTLS != nil {
		out = append(out, DTLS)
	}
	if p.TLS != nil {
		out = append(out, TLS)
	}
	if e := p.External; e != nil {
		if len(e.Transports) == 0 {
			return append(out, TCP, SCTP)
		}
		out = append(out, e.Transports...)
	}
	return out
}

func (p Policy) revision(t Transport) uint64 {
	switch t {
	case TLS:
		if p.TLS.Revision != nil {
			return p.TLS.Revision()
		}
	case DTLS:
		if p.DTLS.Revision != nil {
			return p.DTLS.Revision()
		}
	}
	return 0
}

// Validate even profiles which the first DNS answer does not select. Use
// the root constructors as the source of transport option validation and
// obtain private copies of the nested SCTP configuration from the endpoint.
func (p Policy) freeze() (Policy, error) {
	if p.Authorize == nil {
		return Policy{}, ErrInvalid
	}
	if len(p.transports()) == 0 {
		return Policy{}, ErrUnauthorized
	}
	p.LocalAddrs = slices.Clone(p.LocalAddrs)
	if p.External != nil {
		e := *p.External
		e.Transports = slices.Clone(e.Transports)
		for i, t := range e.Transports {
			if t != TCP && t != SCTP || slices.Contains(e.Transports[:i], t) {
				return Policy{}, ErrInvalid
			}
		}
		p.External = &e
	}
	if p.TLS != nil {
		profile := *p.TLS
		if err := freezeX509(&profile.X509); err != nil {
			return Policy{}, err
		}
		p.TLS = &profile
	}
	if p.DTLS != nil {
		dtls := *p.DTLS
		if err := freezeX509(&dtls.Config.X509); err != nil {
			return Policy{}, err
		}
		p.DTLS = &dtls
	}
	ip := netip.IPv4Unspecified()
	if p.Family == diam.IPv6Only {
		ip = netip.IPv6Unspecified()
	}
	for _, t := range p.transports() {
		ep, err := p.endpoint(t, "", 0, []netip.Addr{ip})
		if err != nil {
			return Policy{}, err
		}
		switch t {
		case SCTP:
			p.External.SCTP = ep.SCTPOptions()
		case DTLS:
			p.DTLS.SCTP = ep.SCTPOptions()
		}
	}
	return p, nil
}

func cloneBytes(in [][]byte) [][]byte {
	out := slices.Clone(in)
	for i, b := range out {
		out[i] = slices.Clone(b)
	}
	return out
}

func checkClientChain(cert *tls.Certificate) error {
	if cert == nil || len(cert.Certificate) == 0 || cert.PrivateKey == nil {
		return diam.ErrMutualAuthRequired
	}
	now := time.Now()
	for _, der := range cert.Certificate {
		parsed, err := x509.ParseCertificate(der)
		if err != nil || now.Before(parsed.NotBefore) || !now.Before(parsed.NotAfter) {
			return fmt.Errorf("%w: invalid client certificate", ErrUnauthorized)
		}
	}
	return nil
}

func freezeX509(x *diam.X509Config) error {
	// Match the DNS identity used for TLS and DTLS verification, not
	// the socket address (RFC 6733 §§5.2, 13.1). Validate before
	// removing the root dot so malformed names cannot become valid.
	if x.ReferenceName != "" {
		if !datatype.DiameterIdentity(x.ReferenceName).Valid() {
			return fmt.Errorf("%w: invalid discovery reference name", ErrInvalid)
		}
		x.ReferenceName = identityName(x.ReferenceName)
	}
	id := &x.Identity
	cert := &id.Certificate
	if x.Authentication != diam.RequireMutualX509 || x.TrustRoots == nil ||
		len(cert.Certificate) == 0 && id.GetClientCertificate == nil && id.GetClientCertificateContext == nil {
		return fmt.Errorf("%w: %w", ErrInvalid, diam.ErrMutualAuthRequired)
	}
	// Check the selected local chain's validity interval. A SecurityState
	// carries the expiry but does not expose a local NotBefore.
	if id.GetClientCertificateContext != nil || id.GetClientCertificate != nil {
		withContext, get := id.GetClientCertificateContext, id.GetClientCertificate
		id.GetClientCertificate = nil
		id.GetClientCertificateContext = func(ctx context.Context, req *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			var selected *tls.Certificate
			var err error
			if withContext != nil {
				selected, err = withContext(ctx, req)
			} else {
				selected, err = get(req)
			}
			if err != nil {
				return nil, err
			}
			if err := checkClientChain(selected); err != nil {
				return nil, err
			}
			return selected, nil
		}
	} else if err := checkClientChain(cert); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	x.TrustRoots = x.TrustRoots.Clone()
	x.CipherSuites = slices.Clone(x.CipherSuites)
	cert.Certificate = cloneBytes(cert.Certificate)
	cert.Leaf = nil // Reparsed from private DER by the endpoint constructor.
	cert.SignedCertificateTimestamps = cloneBytes(cert.SignedCertificateTimestamps)
	cert.SupportedSignatureAlgorithms = slices.Clone(cert.SupportedSignatureAlgorithms)
	cert.OCSPStaple = slices.Clone(cert.OCSPStaple)
	// Keep hardware-backed signers opaque. Snapshot ordinary software keys
	// without mutating caller-owned structures (rsa.PrivateKey.Precompute via
	// x509.MarshalPKCS8PrivateKey would race with concurrent callers).
	switch k := cert.PrivateKey.(type) {
	case *rsa.PrivateKey:
		if k == nil || k.N == nil || k.D == nil {
			return fmt.Errorf("%w: invalid RSA private key", ErrInvalid)
		}
		cloned := &rsa.PrivateKey{
			PublicKey: rsa.PublicKey{N: new(big.Int).Set(k.N), E: k.E},
			D:         new(big.Int).Set(k.D),
			Primes:    make([]*big.Int, len(k.Primes)),
		}
		for i, p := range k.Primes {
			if p == nil {
				return fmt.Errorf("%w: invalid RSA private key", ErrInvalid)
			}
			cloned.Primes[i] = new(big.Int).Set(p)
		}
		if err := cloned.Validate(); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		cloned.Precompute()
		cert.PrivateKey = cloned
	case *ecdsa.PrivateKey:
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		defer clear(der)
		cert.PrivateKey, err = x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
	case ed25519.PrivateKey:
		cert.PrivateKey = slices.Clone(k)
	}
	if x.TLSConfig != nil {
		cfg := x.TLSConfig.Clone()
		cfg.NextProtos = slices.Clone(cfg.NextProtos)
		cfg.CurvePreferences = slices.Clone(cfg.CurvePreferences)
		cfg.CipherSuites = slices.Clone(cfg.CipherSuites)
		x.TLSConfig = cfg
	}
	return nil
}

func (p Policy) endpoint(t Transport, host string, port uint16, ips []netip.Addr) (diam.Endpoint, error) {
	a := diam.Address{Port: port, Family: p.Family, LocalAddrs: p.LocalAddrs, LocalPort: p.LocalPort}
	if t == DTLS || t == SCTP {
		a.RemoteAddrs = ips
	} else {
		a.Host = ips[0].String()
	}
	var ep diam.Endpoint
	var err error
	switch t {
	case TLS:
		a.ReferenceName = identityName(host)
		ep, err = diam.NewTLS(a, p.TLS.X509)
	case DTLS:
		a.ReferenceName = identityName(host)
		ep, err = diam.NewDTLSSCTP(a, p.DTLS.SCTP, p.DTLS.Config)
	case TCP:
		ep, err = diam.NewTCP(a, p.External.Protection)
	case SCTP:
		ep, err = diam.NewSCTP(a, p.External.SCTP, p.External.Protection)
	default:
		return diam.Endpoint{}, ErrUnsupportedTransport
	}
	if err != nil {
		return diam.Endpoint{}, fmt.Errorf("%w: %s: %w", ErrInvalid, t, err)
	}
	return ep, nil
}
