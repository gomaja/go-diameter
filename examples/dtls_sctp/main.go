// Run both peers in one Linux container with SCTP-AUTH enabled.
// The two short-lived identities and their trust stores stay in memory.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log"
	"math/big"
	"syscall"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/sm"
)

func main() {
	if err := run(); errors.Is(err, diam.ErrUnsupportedPlatform) {
		log.Print("DTLS/SCTP requires Linux with SCTP-AUTH enabled (net.sctp.auth_enable=1)")
	} else if err != nil {
		log.Fatal(err)
	}
}

func run() error {
	rt, err := diam.NewRuntime(diam.ServerLimits{MaxConnections: 2}, diam.Timeouts{})
	if err != nil {
		return err
	}
	defer rt.Close()

	serverCert, err := identity("server.example.org", x509.ExtKeyUsageServerAuth)
	if err != nil {
		return err
	}
	clientCert, err := identity("client.example.org", x509.ExtKeyUsageClientAuth)
	if err != nil {
		return err
	}
	listen, err := endpoint(serverCert, clientCert)
	if err != nil {
		return err
	}
	remote, err := endpoint(clientCert, serverCert)
	if err != nil {
		return err
	}

	handler, err := machine("server.example.org")
	if err != nil {
		return err
	}
	srv := &diam.Server{Runtime: rt, Handler: handler}
	mux, err := machine("client.example.org")
	if err != nil {
		return err
	}
	client := &sm.Client{Runtime: rt, Handler: mux}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServeEndpoint(ctx, listen) }()
	// The listener may still be starting. Retry only connection refusals.
	for {
		conn, err := client.DialEndpoint(ctx, remote)
		if err == nil {
			log.Printf("Mutual DTLS and CER/CEA complete, server connections: %d", len(srv.Connections()))
			conn.Close()
			shutdown, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			err = srv.Shutdown(shutdown)
			cancel()
			serveErr := <-done
			if errors.Is(serveErr, diam.ErrServerClosed) || errors.Is(serveErr, context.Canceled) {
				serveErr = nil
			}
			return errors.Join(err, serveErr)
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return err
		}
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func machine(host datatype.DiameterIdentity) (*sm.StateMachine, error) {
	return sm.New(&sm.Settings{
		OriginHost: host, OriginRealm: "example.org", VendorID: 32473, ProductName: "dtls-sctp",
		AcctApplicationID: []*diam.AVP{diam.NewAVP(avp.AcctApplicationID, avp.Mbit, 0, datatype.Unsigned32(3))},
	})
}

func endpoint(local, peer tls.Certificate) (diam.Endpoint, error) {
	// Each peer trusts only the other peer's certificate.
	roots := x509.NewCertPool()
	roots.AddCert(peer.Leaf)
	return diam.NewDTLSSCTP(diam.Address{Host: "127.0.0.1", Port: 5868}, diam.SCTPOptions{}, diam.DTLSSCTPConfig{
		X509: diam.X509Config{
			Identity:   diam.CertificateSource{Certificate: local},
			TrustRoots: roots, ReferenceName: peer.Leaf.DNSNames[0],
		},
		RequirePeerForwardTSNAuth: true,
	})
}

func identity(name string, usage x509.ExtKeyUsage) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}
