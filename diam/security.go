package diam

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"

	dtlssctp "github.com/gomaja/go-dtls-sctp"
)

// TransportConn is the optional established-transport view of a Conn.
// Use ConnAs[TransportConn] to find it through Diameter wrappers.
type TransportConn interface {
	Conn
	Security() SecurityState
	Transport() Transport
	Streams() StreamInfo
}

type TransportSecurity uint8

// SecurityKind identifies the transport security mechanism in metric buckets.
type SecurityKind = TransportSecurity

const (
	SecurityNone TransportSecurity = iota
	SecurityExternalIPsec
	SecurityTLS
	SecurityDTLS
)

func (k TransportSecurity) String() string {
	switch k {
	case SecurityNone:
		return "none"
	case SecurityExternalIPsec:
		return "external-ipsec"
	case SecurityTLS:
		return "tls"
	case SecurityDTLS:
		return "dtls"
	}
	return "invalid"
}

type AuthStatus uint8

const (
	AuthNotApplicable AuthStatus = iota
	AuthUnverified
	AuthVerified
)

func (a AuthStatus) String() string {
	switch a {
	case AuthNotApplicable:
		return "not-applicable"
	case AuthUnverified:
		return "unverified"
	case AuthVerified:
		return "verified"
	}
	return "invalid"
}

// SecurityState is a snapshot of a physical connection's security evidence.
// External IPsec is a declaration and supplies no certificate evidence.
type SecurityState struct {
	Kind                                                  TransportSecurity
	HandshakeComplete                                     bool
	Version, ProtocolVersion, CipherSuite                 uint16
	ServerName                                            string
	SCTPAuthActive, PeerFinishedAuthKnown                 bool
	ActiveAuthKeyID, PeerFinishedAuthKeyID                uint16
	RestartGeneration                                     uint64
	Resumed, PeerVerified, LocalCertPresented, MutualAuth bool
	SCTPAuth                                              AuthStatus
	SCTPAuthAlgorithm                                     uint16
	LocalNotAfter, PeerNotAfter, ValidUntil               time.Time
	peerChain                                             []string // immutable DER, leaf first
	commonName                                            string
}

func (s SecurityState) Protected() bool {
	return s.Kind == SecurityExternalIPsec || s.SupportsInbandSecurityID(1)
}

// SupportsInbandSecurityID implements the completed TLS/DTLS check in RFC 6733 §6.10.
func (s SecurityState) SupportsInbandSecurityID(id uint32) bool {
	return id == 0 || id == 1 && (s.Kind == SecurityTLS || s.Kind == SecurityDTLS) && s.HandshakeComplete
}
func (s SecurityState) PeerCertCount() int            { return len(s.peerChain) }
func (s SecurityState) PeerSubjectCommonName() string { return s.commonName }
func (s SecurityState) VerifyPeerName(name string) error {
	if !s.PeerVerified || len(s.peerChain) == 0 {
		return errors.New("diam: no verified peer certificate")
	}
	// HostnameError exposes its certificate. Parse a private copy for each call.
	leaf, err := x509.ParseCertificate([]byte(s.peerChain[0]))
	if err != nil {
		return err
	}
	return leaf.VerifyHostname(name)
}
func SecurityStatePlaintext(p ExternalProtection) SecurityState {
	if p == ExternalIPsec {
		return SecurityState{Kind: SecurityExternalIPsec}
	}
	return SecurityState{}
}
func earliestExpiry(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

// SecurityStateFromTLS takes the earliest expiry across every verified path.
// An unverified PeerCertificates slice alone never authenticates an identity.
func SecurityStateFromTLS(cs tls.ConnectionState, localPresented bool, localNotAfter time.Time) SecurityState {
	s := SecurityState{
		Kind: SecurityTLS, HandshakeComplete: cs.HandshakeComplete,
		Version: cs.Version, ProtocolVersion: cs.Version, ServerName: cs.ServerName, CipherSuite: cs.CipherSuite, Resumed: cs.DidResume,
		LocalCertPresented: localPresented, LocalNotAfter: localNotAfter, ValidUntil: localNotAfter,
	}
	if !cs.HandshakeComplete {
		return s
	}
	for _, chain := range cs.VerifiedChains {
		if len(chain) == 0 {
			continue
		}
		for _, cert := range chain {
			if cert == nil {
				return s
			}
			s.PeerNotAfter = earliestExpiry(s.PeerNotAfter, cert.NotAfter)
		}
		if len(s.peerChain) == 0 {
			for _, cert := range chain {
				s.peerChain = append(s.peerChain, string(cert.Raw))
			}
			s.commonName = chain[0].Subject.CommonName
		}
	}
	s.ValidUntil = earliestExpiry(s.LocalNotAfter, s.PeerNotAfter)
	s.PeerVerified = len(s.peerChain) > 0
	s.MutualAuth = s.PeerVerified && localPresented
	return s
}

// PeerCertificates returns independent copies of the peer certificate DER.
func (s SecurityState) PeerCertificates() [][]byte {
	out := make([][]byte, len(s.peerChain))
	for i, der := range s.peerChain {
		out[i] = []byte(der)
	}
	return out
}

// SecurityStateFromDTLS freezes the evidence from one SCTP association.
// The engine includes both the local chain and verified peer path in ValidUntil.
func SecurityStateFromDTLS(st dtlssctp.ConnectionState) SecurityState {
	s := SecurityState{
		Kind: SecurityDTLS, HandshakeComplete: st.HandshakeComplete,
		Version: st.Version, ProtocolVersion: st.Version, CipherSuite: st.CipherSuite, ServerName: st.ServerName,
		PeerVerified: len(st.VerifiedChains) > 0, LocalCertPresented: st.LocalCertPresented,
		MutualAuth: st.MutualAuthentication, LocalNotAfter: st.LocalNotAfter, PeerNotAfter: st.PeerNotAfter, ValidUntil: st.ValidUntil,
		SCTPAuthActive: st.HandshakeComplete, ActiveAuthKeyID: st.ActiveAuthKeyID,
		PeerFinishedAuthKeyID: st.PeerFinishedAuthKeyID, PeerFinishedAuthKnown: st.PeerFinishedAuthKnown, RestartGeneration: st.RestartGeneration,
	}
	if st.HandshakeComplete {
		s.SCTPAuth = AuthVerified
	}
	for i, cert := range st.PeerCertificates {
		if cert == nil {
			break
		}
		if i == 0 {
			s.commonName = cert.Subject.CommonName
		}
		s.peerChain = append(s.peerChain, string(cert.Raw))
	}
	return s
}

func (c *conn) Security() SecurityState {
	if state := c.owner.security.Load(); state != nil {
		return *state
	}
	return SecurityState{}
}
func (c *conn) Transport() Transport        { return c.owner.kind }
func (w *response) Security() SecurityState { return w.conn.Security() }
func (w *response) Transport() Transport    { return w.conn.Transport() }

// Streams returns the current negotiated counts, or zero when unavailable.
func (c *conn) Streams() StreamInfo {
	if sc, ok := c.rwc.(streamCounts); ok {
		return sc.Streams()
	}
	return StreamInfo{}
}
func (w *response) Streams() StreamInfo { return w.conn.Streams() }
