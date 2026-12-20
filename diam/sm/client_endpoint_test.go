package sm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/internal/base"
)

func endpointCredentials(t *testing.T) diam.X509Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"peer.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return diam.X509Config{Identity: diam.CertificateSource{Certificate: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}, TrustRoots: roots, ReferenceName: "peer.test"}
}

func TestClientEndpointMutualTLS(t *testing.T) {
	for _, scenario := range []string{"dial", "adopt", "legacy", "missing", "untrusted", "no request"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cli := newLivenessClient(t)
			cli.EnableWatchdog = false
			cli.RetransmitInterval = time.Second
			cli.InbandSecurityID = 1
			server := endpointCredentials(t)
			client := server
			auth := tls.RequireAndVerifyClientCert
			switch scenario {
			case "missing":
				client.Identity = diam.CertificateSource{GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &tls.Certificate{}, nil }}
			case "untrusted":
				client.Identity = endpointCredentials(t).Identity
			case "no request":
				auth = tls.NoClientCert
			}
			var accept func() (net.Conn, error)
			var addr diam.Address
			var pipe net.Conn
			var err error
			if scenario == "legacy" {
				var serverPipe net.Conn
				pipe, serverPipe = net.Pipe()
				accept = func() (net.Conn, error) { return serverPipe, nil }
				addr = diam.Address{Host: "peer.test"}
				cli.Handler.baseCaps.HostIPAddresses = []datatype.Address{localhostAddress}
			} else {
				l, listenErr := net.Listen("tcp", "127.0.0.1:0")
				if listenErr != nil {
					t.Fatal(listenErr)
				}
				defer func() { _ = l.Close() }()
				accept = l.Accept
				addr, err = diam.ParseAddress(l.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
			}
			ep, err := diam.NewTLS(addr, client)
			if err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			received := make(chan struct{})
			// Keep the accepted side alive through CEA publication. A failed
			// handshake must never deliver a Diameter record to the reader.
			remote := cli.capabilitySettings([]datatype.Address{localhostAddress})
			remote.OriginHost = "peer.test"
			go func() {
				raw, acceptErr := accept()
				if acceptErr != nil {
					result <- acceptErr
					return
				}
				defer func() { _ = raw.Close() }()
				_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
				c := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{server.Identity.Certificate}, ClientCAs: server.TrustRoots, ClientAuth: auth, MinVersion: tls.VersionTLS12})
				req, readErr := diam.ReadMessage(c, cli.Dict)
				if readErr != nil {
					result <- readErr
					return
				}
				close(received)
				if _, parseErr := new(base.CER).Parse(req, base.ParseOptions{Role: base.Server, LocalApplications: base.AdvertisedApplicationIDs(remote), Security: diam.SecurityStateFromTLS(c.ConnectionState(), true, server.Identity.Certificate.Leaf.NotAfter)}); parseErr != nil {
					result <- parseErr
					return
				}
				answer, buildErr := base.BuildCEA(req, remote, diam.Success)
				if buildErr != nil {
					result <- buildErr
					return
				}
				_, writeErr := answer.WriteTo(c)
				result <- writeErr
				<-ctx.Done()
			}()
			var conn diam.Conn
			switch scenario {
			case "legacy":
				raw := tls.Client(pipe, &tls.Config{ServerName: "peer.test", Certificates: []tls.Certificate{client.Identity.Certificate}, RootCAs: client.TrustRoots, MinVersion: tls.VersionTLS12})
				conn, err = cli.NewConn(raw, "peer.test")
			case "adopt":
				raw, dialErr := new(net.Dialer).DialContext(ctx, "tcp", net.JoinHostPort(addr.Host, strconv.Itoa(int(addr.Port))))
				if dialErr != nil {
					t.Fatal(dialErr)
				}
				conn, err = cli.AdoptConn(ctx, raw, ep)
			default:
				conn, err = cli.DialEndpoint(ctx, ep)
			}
			if conn != nil {
				defer conn.Close()
				defer cancel()
			}
			if scenario != "dial" && scenario != "adopt" && scenario != "legacy" {
				if err == nil || conn != nil || ctx.Err() != nil {
					t.Fatalf("expected authentication failure: %v", err)
				}
				if serverErr := <-result; serverErr == nil || ctx.Err() != nil {
					t.Fatalf("expected rejection before CER, server returned %v", serverErr)
				}
				select {
				case <-received:
					t.Fatal("server processed CER before mutual authentication")
				default:
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = <-result; err != nil {
				t.Fatal(err)
			}
			state := base.ConnectionSecurity(conn)
			if !state.PeerVerified || scenario != "legacy" && !state.MutualAuth || !state.ValidUntil.Equal(server.Identity.Certificate.Leaf.NotAfter) {
				t.Fatalf("security: %+v", state)
			}
		})
	}
}

func TestClientAdoptCanceled(t *testing.T) {
	raw, other := net.Pipe()
	defer func() { _ = other.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := newLivenessClient(t).AdoptConn(ctx, raw, diam.Endpoint{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := other.Write([]byte{1}); err == nil {
		t.Fatal("caller still owns raw connection")
	}
}
