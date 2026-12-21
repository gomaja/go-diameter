package diamtest

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
)

func testDTLSCredentials(t *testing.T) diam.X509Config {
	t.Helper()
	cert, err := newLocalhostCertificate()
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	leaf.ExtKeyUsage = append(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, leaf.PublicKey, cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert.Certificate[0] = der
	cert.Leaf, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	return diam.X509Config{Identity: diam.CertificateSource{Certificate: cert}, TrustRoots: roots, ReferenceName: "localhost"}
}

func TestEndpointServerErrors(t *testing.T) {
	if s, err := NewEndpointServer(diam.Endpoint{}, nil, nil); s != nil || !errors.Is(err, diam.ErrInvalidEndpoint) {
		t.Fatal(s, err)
	}
	ep, err := diam.NewTLS(diam.Address{Host: "127.0.0.1"}, diam.X509Config{Authentication: diam.AllowServerAuthenticationOnly})
	if err != nil {
		t.Fatal(err)
	}
	if s, err := NewEndpointServer(ep, nil, nil); s != nil || !errors.Is(err, diam.ErrCertificateMissing) {
		t.Fatal(s, err)
	}
}

func TestDTLSUnsupportedPlatform(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("native transport")
	}
	ep, err := diam.NewDTLSSCTP(diam.Address{Host: "127.0.0.1"}, diam.SCTPOptions{}, diam.DTLSSCTPConfig{X509: testDTLSCredentials(t)})
	if err != nil {
		t.Fatal(err)
	}
	if s, err := NewEndpointServer(ep, nil, nil); s != nil || !errors.Is(err, diam.ErrUnsupportedPlatform) {
		t.Fatal(s, err)
	}
}

func TestEndpointServerTCP(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr, err := diam.ParseAddress(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ep, err := diam.NewTCP(addr, diam.AllowUnprotectedDevelopment)
	if err != nil {
		t.Fatal(err)
	}
	if s, err := NewEndpointServer(ep, nil, nil); s != nil || err == nil {
		t.Fatal("did not report bind failure")
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	srv, err := NewEndpointServer(ep, diam.NewServeMux(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	c, err := new(diam.Server).DialEndpoint(ctx, ep)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if err := srv.CloseContext(ctx); err != nil {
		t.Fatal(err)
	}
}
