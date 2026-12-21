//go:build dtlswire && linux

// Linux-only Diameter wire probes. Run each role in a separate network namespace.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"
	"github.com/gomaja/go-diameter/diam/sm"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
	dtlssctp "github.com/gomaja/go-dtls-sctp"
	"github.com/gomaja/go-sctp"
)

const (
	serverName = "server.example.net"
	clientName = "client.example.net"
	realm      = "example.net"
	maximum    = diam.MaxDTLSSCTPMessageBytes
)

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func require(ok bool, format string, args ...any) {
	if !ok {
		log.Fatalf(format, args...)
	}
}

func ips(list string) []netip.Addr {
	var addrs []netip.Addr
	if list != "" {
		for raw := range strings.SplitSeq(list, ",") {
			ip, err := netip.ParseAddr(strings.TrimSpace(raw))
			must(err)
			require(ip.Is4(), "expected IPv4 address, got %s", ip)
			addrs = append(addrs, ip)
		}
	}
	return addrs
}

func port(n int) uint16 {
	require(n >= 0 && n <= 65535, "invalid port %d", n)
	return uint16(n)
}

func generate(dir string, serverIPs, clientIPs []netip.Addr) {
	must(os.MkdirAll(dir, 0700))
	save := func(name, kind string, der []byte) {
		must(os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0600))
	}
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(err)
		return k
	}
	now := time.Now()
	// Use the same issuer DN with independent keys so the rogue identity
	// passes CertificateRequest issuer selection and reaches chain validation.
	for _, rogue := range []bool{false, true} {
		rootKey := key()
		root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Wire test CA"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, root, root, rootKey.Public(), rootKey)
		must(err)
		root, err = x509.ParseCertificate(der)
		must(err)
		issue := func(file, dns string, addrs []netip.Addr, usage x509.ExtKeyUsage, serial int64) {
			k := key()
			leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: dns}, DNSNames: []string{dns},
				NotBefore: root.NotBefore, NotAfter: root.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
			for _, ip := range addrs {
				leaf.IPAddresses = append(leaf.IPAddresses, net.IP(ip.AsSlice()))
			}
			b, err := x509.CreateCertificate(rand.Reader, leaf, root, k.Public(), rootKey)
			must(err)
			save(file+".pem", "CERTIFICATE", b)
			b, err = x509.MarshalPKCS8PrivateKey(k)
			must(err)
			save(file+".key", "PRIVATE KEY", b)
		}
		if rogue {
			issue("rogue-client", clientName, clientIPs, x509.ExtKeyUsageClientAuth, 4)
			continue
		}
		save("ca.pem", "CERTIFICATE", der)
		issue("server", serverName, serverIPs, x509.ExtKeyUsageServerAuth, 2)
		issue("client", clientName, clientIPs, x509.ExtKeyUsageClientAuth, 3)
	}
}

type probe struct {
	address       diam.Address
	parser        *dict.Parser
	dir, scenario string
	server        bool
}

func (p probe) endpoint(plain bool) diam.Endpoint {
	opts := diam.SCTPOptions{InitMsg: sctp.InitMsg{OutStreams: 4, MaxInStreams: 4}}
	if plain {
		ep, err := diam.NewSCTP(p.address, opts, diam.AllowUnprotectedDevelopment)
		must(err)
		return ep
	}
	name, peer := "client", serverName
	if p.server {
		name, peer = "server", clientName
	} else if p.scenario == "auth-fail" {
		name = "rogue-client"
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(p.dir, name+".pem"), filepath.Join(p.dir, name+".key"))
	must(err)
	ca, err := os.ReadFile(filepath.Join(p.dir, "ca.pem"))
	must(err)
	roots := x509.NewCertPool()
	require(roots.AppendCertsFromPEM(ca), "bad CA")
	ep, err := diam.NewDTLSSCTP(p.address, opts, diam.DTLSSCTPConfig{
		RequirePeerForwardTSNAuth: true, HandshakeTimeout: 10 * time.Second,
		X509: diam.X509Config{Identity: diam.CertificateSource{Certificate: cert}, TrustRoots: roots, ReferenceName: peer,
			Authentication: diam.RequireMutualX509, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}},
	})
	must(err)
	return ep
}

func value(code uint32, data datatype.Type) *diam.AVP {
	return diam.NewAVP(code, avp.Mbit, 0, data)
}

func field(m *diam.Message, code uint32) *diam.AVP {
	a, err := m.FindAVP(code, 0)
	must(err)
	return a
}

func origin(m *diam.Message, host string) {
	m.AddAVP(value(avp.OriginHost, datatype.DiameterIdentity(host)))
	m.AddAVP(value(avp.OriginRealm, datatype.DiameterIdentity(realm)))
}

func (p probe) machine(plain bool) *sm.StateMachine {
	settings := &sm.Settings{Dict: p.parser, OriginHost: clientName, OriginRealm: realm, ProductName: "dtlswire",
		AuthApplicationID: []*diam.AVP{value(avp.AuthApplicationID, datatype.Unsigned32(4))}}
	local := p.address.LocalAddrs
	if p.server {
		local = p.address.RemoteAddrs
		settings.OriginHost = serverName
		if !plain {
			// RFC 6733 §§5.3.1–2, 6.10. Both endpoints assert the established protection.
			settings.OnCER = func(_ diam.Conn, m *diam.Message) {
				require(field(m, avp.InbandSecurityID).Data == datatype.Unsigned32(1), "invalid CER security")
			}
			settings.OnCEA = func(_ diam.Conn, m *diam.Message) {
				// The state machine can already have populated this AVP.
				ids, err := m.FindAVPs(avp.InbandSecurityID, 0)
				if errors.Is(err, diam.ErrAVPNotFound) {
					m.AddAVP(value(avp.InbandSecurityID, datatype.Unsigned32(1)))
					ids, err = m.FindAVPs(avp.InbandSecurityID, 0)
				}
				must(err)
				require(len(ids) == 1 && ids[0].Data == datatype.Unsigned32(1), "invalid CEA security")
				slog.Info("CEA", "inband", 1)
			}
		}
	}
	for _, ip := range local {
		settings.HostIPAddresses = append(settings.HostIPAddresses, datatype.AddressFromIP(ip))
	}
	h, err := sm.New(settings)
	must(err)
	return h
}

// RFC 8506 §§3.1–3.2. Destination-Realm and Service-Context-Id occupy
// 20+24 bytes. Result-Code and a 24-byte Class value occupy 12+32 bytes.
// Both Origin-Hosts have equal length, so the User-Name echoes unchanged.
func creditResponse(req *diam.Message) *diam.Message {
	ans := req.Answer(0)
	ans.AddAVP(field(req, avp.SessionID))
	ans.AddAVP(value(avp.ResultCode, datatype.Unsigned32(diam.Success)))
	origin(ans, serverName)
	for _, code := range []uint32{avp.AuthApplicationID, avp.CCRequestType, avp.CCRequestNumber, avp.UserName} {
		ans.AddAVP(field(req, code))
	}
	ans.AddAVP(value(avp.Class, datatype.OctetString(make([]byte, 24))))
	require(ans.Len() == req.Len(), "CCR/CCA length mismatch %d/%d", req.Len(), ans.Len())
	return ans
}

func creditAnswer(c diam.Conn, req *diam.Message) {
	info := req.TransportInfo()
	ans := creditResponse(req)
	n, err := ans.WriteWithOptions(context.Background(), c, diam.SendOptions{Stream: info.Stream, Explicit: true, Unordered: info.Unordered})
	must(err)
	require(n == req.Len(), "short CCA")
	slog.Info("CCR", "bytes", n, "stream", info.Stream, "unordered", info.Unordered, "ppid", info.PPID)
}

func checkTransport(c diam.Conn, plain bool) {
	tc, ok := diam.ConnAs[diam.TransportConn](c)
	require(ok, "no transport metadata")
	st := tc.Security()
	if plain {
		require(tc.Transport() == diam.SCTP && st.Kind == diam.SecurityNone, "unexpected plain transport")
	} else {
		require(st.Kind == diam.SecurityDTLS && st.HandshakeComplete && st.MutualAuth && st.PeerVerified &&
			st.SCTPAuthActive && st.ActiveAuthKeyID == 1 && st.Summary().Protocol == "dtls1.2", "invalid protection %+v", st.Summary())
	}
	require(tc.Streams().Inbound == 4 && tc.Streams().Outbound == 4, "streams %+v", tc.Streams())
	slog.Info("connected", "peer", c.RemoteAddr().String(), "security", st.Summary(), "key", st.ActiveAuthKeyID)
}

func (p probe) serve(plain bool) {
	h := p.machine(plain)
	h.HandleIdx(diam.CommandIndex{AppID: 4, Code: 272, Request: true}, diam.HandlerFunc(creditAnswer))
	srv := diam.Server{Handler: h, Dict: p.parser, WriteTimeout: 10 * time.Second,
		OnNewConnection: func(c diam.Conn) { checkTransport(c, plain) },
		Observer: diam.ObserverFunc(func(e diam.Event) {
			switch e.Kind {
			case diam.EventSecurityGenerationRetired, diam.EventAssociationRestarted, diam.EventHandshakeFailed:
				slog.Info(e.Kind.String(), "id", e.ConnectionID, "generation", e.Generation, "reason", e.Reason.String())
			}
		})}
	must(srv.ListenAndServeEndpoint(context.Background(), p.endpoint(plain)))
}

func (p probe) credit(size int) *diam.Message {
	m := diam.NewRequest(272, 4, p.parser)
	session := fmt.Sprintf("%s;%d;%d", clientName, m.Header.EndToEndID, m.Header.HopByHopID)
	m.AddAVP(value(avp.SessionID, datatype.UTF8String(session)))
	origin(m, clientName)
	m.AddAVP(value(avp.DestinationRealm, datatype.DiameterIdentity(realm)))
	m.AddAVP(value(avp.AuthApplicationID, datatype.Unsigned32(4)))
	m.AddAVP(value(avp.ServiceContextID, datatype.UTF8String("wire@example.net")))
	m.AddAVP(value(avp.CCRequestType, datatype.Enumerated(4)))
	m.AddAVP(value(avp.CCRequestNumber, datatype.Unsigned32(0)))
	m.AddAVP(value(avp.UserName, datatype.UTF8String(strings.Repeat("u", size-m.Len()-8))))
	require(m.Len() == size, "wrong CCR size %d", m.Len())
	return m
}

type session struct {
	conn    diam.Conn
	replies chan *diam.Message
	ppid    uint32
}

func (s session) exchange(ctx context.Context, m *diam.Message, stream uint16, unordered bool) {
	n, err := m.WriteWithOptions(ctx, s.conn, diam.SendOptions{Stream: stream, Explicit: true, Unordered: unordered})
	if m.Len() > maximum {
		var we *diam.WriteError
		require(n == 0 && errors.As(err, &we) && we.Delivery == diam.NotSent && errors.Is(err, diam.ErrMessageTooLarge),
			"expected NotSent for %d, got %d %v", m.Len(), n, err)
		slog.Info("not_sent", "bytes", m.Len())
		return
	}
	must(err)
	require(n == m.Len(), "short write %d", n)
	select {
	case <-ctx.Done():
		log.Fatal(ctx.Err())
	case a := <-s.replies:
		h, r := a.Header, m.Header
		require(h.Version == 1 && h.CommandFlags == r.CommandFlags&diam.ProxiableFlag && h.CommandCode == r.CommandCode &&
			h.ApplicationID == r.ApplicationID && h.HopByHopID == r.HopByHopID && h.EndToEndID == r.EndToEndID, "uncorrelated answer %+v", h)
		require(field(a, avp.ResultCode).Data == datatype.Unsigned32(diam.Success), "unsuccessful answer")
		i := a.TransportInfo()
		require(i.Stream == stream && i.Unordered == unordered && i.PPID == s.ppid, "bad answer metadata %+v", i)
		if h.CommandCode == 272 {
			require(a.Len() == n && int(h.MessageLength) == n && field(a, avp.UserName).Data == field(m, avp.UserName).Data &&
				field(a, avp.SessionID).Data == field(m, avp.SessionID).Data, "bad CCA echo or length %d", a.Len())
		}
		slog.Info("answer", "code", h.CommandCode, "bytes", a.Len(), "stream", stream, "unordered", unordered, "ppid", i.PPID)
	}
}

// The public DTLS transport deliberately hides the socket. Locate only our
// connected SCTP descriptor by its fixed local port inside the isolated peer.
// Linger zero makes process death abort instead of initiating SHUTDOWN.
func armRestart(local uint16) {
	entries, err := os.ReadDir("/proc/self/fd")
	must(err)
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		must(err)
		sa, err := syscall.Getsockname(fd)
		ip, ok := sa.(*syscall.SockaddrInet4)
		if err != nil || !ok || ip.Port != int(local) {
			continue
		}
		proto, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_PROTOCOL)
		must(err)
		if proto != syscall.IPPROTO_SCTP {
			continue
		}
		must(syscall.SetsockoptLinger(fd, syscall.SOL_SOCKET, syscall.SO_LINGER, &syscall.Linger{Onoff: 1}))
		must(os.WriteFile("/tmp/restart-ready", []byte("ready"), 0600))
		select {}
	}
	log.Fatal("no SCTP descriptor for restart")
}

func (p probe) dial(plain bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	h := p.machine(plain)
	s := session{replies: make(chan *diam.Message, 1), ppid: 47}
	for _, cmd := range []string{"DWA", "CCA"} {
		h.HandleFunc(cmd, func(_ diam.Conn, m *diam.Message) {
			select {
			case s.replies <- m:
			case <-ctx.Done():
				log.Fatal("unexpected reply after cancellation")
			}
		})
	}
	cli := sm.Client{Handler: h, Dict: p.parser, InbandSecurityID: 1, RetransmitInterval: 5 * time.Second}
	if plain {
		cli.InbandSecurityID = 0
		s.ppid = 46
	}
	c, err := cli.DialEndpoint(ctx, p.endpoint(plain))
	if p.scenario == "auth-fail" || p.scenario == "restart-trigger" {
		// A COMM_LOST notification or Linux accepted-socket AUTH loss on restart
		// (lksctp-tools #81) may precede the socket reset errno. The capture
		// independently verifies immediate ABORT after COOKIE ECHO and zero data.
		reset := errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) ||
			errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ENOTCONN) ||
			errors.Is(err, dtlssctp.ErrTruncated) ||
			(p.scenario == "restart-trigger" && errors.Is(err, dtlssctp.ErrAuthRequired))
		require(c == nil && (reset || p.scenario == "auth-fail" && errors.Is(err, dtlssctp.ErrHandshakeFailed)) &&
			!errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, os.ErrDeadlineExceeded), "unexpected dial result %v", err)
		slog.Info("rejected", "scenario", p.scenario, "error", err.Error())
		return
	}
	must(err)
	defer func() {
		c.Close()
		if !plain {
			// Conn.Close has no result. Re-read the engine's terminal status
			// to distinguish a complete close_notify exchange from truncation.
			transport, ok := c.Connection().(interface{ CloseContext(context.Context) error })
			require(ok, "DTLS close status unavailable")
			must(transport.CloseContext(ctx))
			slog.Info("close_notify")
		}
	}()
	checkTransport(c, plain)
	meta, ok := smpeer.FromContext(c.Context())
	require(ok && meta.CEA != nil && meta.CEA.ResultCode == diam.Success && meta.OriginHost == serverName && slices.Contains(meta.Applications, 4), "invalid capabilities")
	s.conn = c
	if plain || strings.HasPrefix(p.scenario, "restart-") {
		s.exchange(ctx, p.credit(512), 1, false)
		if p.scenario == "restart-initial" {
			armRestart(p.address.LocalPort)
		}
		return
	}
	dwr := diam.NewRequest(diam.DeviceWatchdog, 0, p.parser)
	origin(dwr, clientName)
	s.exchange(ctx, dwr, 0, false)
	if p.scenario == "full" {
		s.exchange(ctx, p.credit(maximum-4), 1, false)
	}
	s.exchange(ctx, p.credit(maximum), 1, false)
	if p.scenario == "full" {
		s.exchange(ctx, p.credit(maximum+4), 1, false)
		s.exchange(ctx, p.credit(512), 1, false)
	}
	s.exchange(ctx, p.credit(1024), 2, true)
}

func main() {
	mode := flag.String("mode", "", "gen-certs, go-client or go-server")
	scenario := flag.String("scenario", "full", "full, auth-fail, restart-initial, restart-trigger, restart-fresh or openssl-client")
	dir := flag.String("out", ".", "certificate directory")
	serverIPs := flag.String("server-ips", "", "server IP SANs")
	clientIPs := flag.String("client-ips", "", "client IP SANs")
	addr := flag.String("addr", "127.0.0.1", "server IPv4 address, optionally with port")
	remote := flag.String("remote-addrs", "", "server IPs")
	local := flag.String("local-addrs", "", "local IPs")
	dst := flag.Int("port", 5868, "DTLS port")
	src := flag.Int("local-port", 0, "client port")
	plain := flag.Int("plain-port", 0, "optional plaintext port")
	flag.Parse()
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	if *mode == "gen-certs" {
		generate(*dir, ips(*serverIPs), ips(*clientIPs))
		return
	}
	require(*mode == "go-server" || *mode == "go-client", "invalid mode")
	if host, n, err := net.SplitHostPort(*addr); err == nil {
		*addr = host
		*dst, err = strconv.Atoi(n)
		must(err)
	}
	parser, err := dict.New(creditcontrol.Dictionary())
	must(err)
	p := probe{parser: parser, dir: *dir, scenario: *scenario, server: *mode == "go-server"}
	p.address = diam.Address{RemoteAddrs: ips(*remote), LocalAddrs: ips(*local), Port: port(*dst), LocalPort: port(*src), Family: diam.IPv4Only}
	if p.server {
		p.address.RemoteAddrs = p.address.LocalAddrs
		p.address.LocalAddrs = nil
	}
	if len(p.address.RemoteAddrs) == 0 {
		p.address.RemoteAddrs = ips(*addr)
	}
	other := p
	other.address.Port = port(*plain)
	other.address.LocalPort = 0
	if p.server {
		if *plain != 0 {
			go other.serve(true)
		}
		p.serve(false)
		return
	}
	switch p.scenario {
	case "restart-initial", "restart-trigger":
		require(*src != 0, "restart needs fixed local port")
	case "restart-fresh":
		require(*src == 0, "fresh association needs ephemeral port")
	case "full", "auth-fail", "openssl-client":
	default:
		log.Fatal("invalid scenario")
	}
	p.dial(false)
	if *plain != 0 && p.scenario == "full" {
		other.dial(true)
	}
}
