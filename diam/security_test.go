package diam

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"
)

func endpointIdentity(t *testing.T) X509Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "peer"}, DNSNames: []string{"peer.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return X509Config{TrustRoots: pool, ReferenceName: "peer.test", Identity: CertificateSource{Certificate: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}}
}
func TestSecurityStateEvidence(t *testing.T) {
	for _, k := range []TransportSecurity{SecurityNone, SecurityExternalIPsec, SecurityTLS, SecurityDTLS} {
		for _, done := range []bool{false, true} {
			s := SecurityState{Kind: k, HandshakeComplete: done}
			secure := done && (k == SecurityTLS || k == SecurityDTLS)
			if !s.SupportsInbandSecurityID(0) || s.SupportsInbandSecurityID(1) != secure || s.SupportsInbandSecurityID(2) || s.Protected() != (secure || k == SecurityExternalIPsec) {
				t.Fatal(k, done)
			}
		}
	}
	if s := SecurityStatePlaintext(ExternalIPsec); s.PeerVerified || s.Kind != SecurityExternalIPsec || s.VerifyPeerName("peer.test") == nil {
		t.Fatal(s)
	}
	leaf := endpointIdentity(t).Identity.Certificate.Leaf
	expiry := leaf.NotAfter.Add(-time.Minute)
	cs := tls.ConnectionState{HandshakeComplete: true, VerifiedChains: [][]*x509.Certificate{{leaf, {NotAfter: expiry}}}}
	s := SecurityStateFromTLS(cs, true, leaf.NotAfter)
	earlier := expiry.Add(-time.Minute)
	if SecurityStateFromTLS(cs, true, earlier).ValidUntil != earlier {
		t.Fatal("local expiry")
	}
	leaf.Raw[0] = 0
	leaf.DNSNames[0] = "changed"
	if s.ValidUntil != expiry || s.PeerNotAfter != expiry || !s.MutualAuth || s.PeerCertCount() != 2 || s.PeerSubjectCommonName() != "peer" || s.VerifyPeerName("peer.test") != nil {
		t.Fatal("lost verified identity")
	}
	var mismatch x509.HostnameError
	if !errors.As(s.VerifyPeerName("wrong.test"), &mismatch) {
		t.Fatal("wrong name accepted")
	}
	mismatch.Certificate.DNSNames[0] = "changed"
	if s.VerifyPeerName("peer.test") != nil {
		t.Fatal("certificate escaped through error")
	}
}
