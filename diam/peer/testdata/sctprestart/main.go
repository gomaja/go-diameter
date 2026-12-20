//go:build linux && !386 && sctprestart

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"reflect"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/dict/s6a"
	"github.com/gomaja/go-diameter/diam/peer"
	"github.com/gomaja/go-diameter/diam/sm"
	"github.com/gomaja/go-sctp"
)

type contextKey struct{}
type tracked struct {
	*peer.Manager
	checkpoints chan recoveryCheckpoint
}

type recoveryCheckpoint struct {
	Command, Hop, End uint32
	Generation        uint64
	Peer              peer.PeerSnapshot
}

func (t *tracked) ServeDIAM(c diam.Conn, msg *diam.Message) {
	// ServeDIAM returns after the actor commits and publishes its snapshot.
	t.Manager.ServeDIAM(c, msg)
	isRequest := msg.Header.CommandFlags&diam.RequestFlag != 0
	isCER := msg.Header.CommandCode == diam.CapabilitiesExchange && isRequest
	isDWA := msg.Header.CommandCode == diam.DeviceWatchdog && !isRequest
	if t.checkpoints == nil || generation(c) <= 1 || !isCER && !isDWA {
		return
	}
	var origin struct {
		Host datatype.DiameterIdentity `avp:"Origin-Host"`
	}
	must(msg.Unmarshal(&origin))
	for _, snapshot := range t.Peers() {
		if snapshot.Host == origin.Host {
			checkpoint := recoveryCheckpoint{Command: msg.Header.CommandCode, Hop: msg.Header.HopByHopID,
				End: msg.Header.EndToEndID, Generation: generation(c), Peer: snapshot}
			log.Printf("RECOVERY_CHECKPOINT command=%d hop=%08x end=%08x connection_generation=%d peer=%+v",
				checkpoint.Command, checkpoint.Hop, checkpoint.End, checkpoint.Generation, checkpoint.Peer)
			t.checkpoints <- checkpoint
			return
		}
	}
	log.Fatalf("checkpoint peer missing: %s", origin.Host)
}

func checkpointAddress(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	must(err)
	return net.JoinHostPort(host, "3869")
}

func serveCheckpoints(addr string, checkpoints <-chan recoveryCheckpoint) {
	listener, err := net.Listen("tcp", checkpointAddress(addr))
	must(err)
	go func() {
		defer func() { must(listener.Close()) }()
		conn, err := listener.Accept()
		must(err)
		defer func() { must(conn.Close()) }()
		encoder := json.NewEncoder(conn)
		for range 4 { // Replacement CER, then exactly three recovery DWA.
			checkpoint := <-checkpoints
			must(conn.SetWriteDeadline(time.Now().Add(10 * time.Second)))
			must(encoder.Encode(checkpoint))
		}
	}()
}

func waitCheckpoint(conn net.Conn, decoder *json.Decoder, command, hop, end uint32) {
	must(conn.SetReadDeadline(time.Now().Add(10 * time.Second)))
	var checkpoint recoveryCheckpoint
	must(decoder.Decode(&checkpoint))
	if checkpoint.Command != command || checkpoint.Hop != hop || checkpoint.End != end || checkpoint.Generation != 2 {
		log.Fatalf("checkpoint does not match processed answer: %+v", checkpoint)
	}
	log.Printf("CHECKPOINT_ACK command=%d hop=%08x end=%08x generation=%d",
		command, hop, end, checkpoint.Generation)
}

func (t *tracked) Unwrap() diam.Handler { return t.Manager }
func (t *tracked) HandleAccept(c diam.Conn) func() {
	log.Printf("ACCEPT_HOOK conn=%p generation=%d", c, generation(c))
	var cleanup func()
	if a, ok := any(t.Manager).(diam.AcceptHandler); ok {
		cleanup = a.HandleAccept(c)
	}
	return func() {
		if cleanup != nil {
			cleanup()
		}
		log.Printf("ACCEPT_CLEANUP conn=%p generation=%d", c, generation(c))
	}
}
func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
func app(id uint32) *diam.AVP {
	return diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(id))
}
func generation(c diam.Conn) uint64 {
	if x, ok := c.(interface{ Generation() uint64 }); ok {
		return x.Generation()
	}
	return 0
}

// observedListener records the ordered adapter boundary on the Docker kernel.
// RFC 6458 §6.1.1 identifies association-change notifications; RFC 9260 §5.2.4
// describes restart. There is exactly one physical receive consumer.
type observedListener struct{ net.Listener }

func (l observedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	log.Printf("SOCKET_ACCEPT conn=%p local=%s remote=%s", c, c.LocalAddr(), c.RemoteAddr())
	msc, ok := c.(diam.MultistreamConn)
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("accepted transport %T is not multistream", c)
	}
	return &observedConn{MultistreamConn: msc}, nil
}

type observedConn struct {
	diam.MultistreamConn
	index atomic.Uint64
}

func restartMarker(err error) bool {
	for err != nil {
		typ := reflect.TypeOf(err)
		if typ.Kind() == reflect.Pointer && typ.Elem().Name() == "TransportRestartError" {
			return true
		}
		err = errors.Unwrap(err)
	}
	return false
}
func (c *observedConn) record(b []byte, n int, stream uint, err error) {
	if n == 0 && err == nil {
		return
	}
	head := n
	if head > 20 {
		head = 20
	}
	log.Printf("TRANSPORT_READ index=%d bytes=%d stream=%d restart=%t error=%v head=%x", c.index.Add(1), n, stream, restartMarker(err), err, b[:head])
}
func (c *observedConn) ReadMessage(b []byte) (int, diam.MessageInfo, error) {
	n, info, err := c.MultistreamConn.(*diam.SCTPConn).ReadMessage(b)
	c.record(b, n, uint(info.Stream), err)
	return n, info, err
}
func (c *observedConn) WriteMessage(ctx context.Context, b []byte, info diam.MessageInfo) (int, error) {
	return c.MultistreamConn.(*diam.SCTPConn).WriteMessage(ctx, b, info)
}
func (c *observedConn) ResetForRestart() {
	if r, ok := c.MultistreamConn.(interface{ ResetForRestart() }); ok {
		r.ResetForRestart()
	} else {
		log.Fatal("transport lacks restart reset")
	}
}

func main() {
	parser, err := dict.New(s6a.Dictionary())
	must(err)
	log.SetFlags(log.Lmicroseconds)
	mode := flag.String("mode", "server", "")
	addr := flag.String("addr", ":3868", "")
	local := flag.String("local", ":43868", "")
	phase := flag.Int("phase", 1, "")
	stream := flag.Uint("stream", 0, "")
	appid := flag.Uint("app", 4, "")
	host := flag.String("host", "client1.example", "")
	alternate := flag.String("alternate", "", "")
	requestTimeout := flag.Duration("request-timeout", 12*time.Second, "")
	answerDelay := flag.Duration("answer-delay", 0, "")
	fragment := flag.Bool("fragment", false, "")
	watchdog := flag.Bool("watchdog", false, "")
	flag.Parse()
	if *mode == "alternate" {
		settings := sm.Settings{Dict: parser, OriginHost: "alternate.example", OriginRealm: "example", VendorID: 0, ProductName: "i93-wire", AuthApplicationID: []*diam.AVP{app(4)}, AcctApplicationID: []*diam.AVP{}, VendorSpecificApplicationID: []*diam.AVP{}}
		mux, err := sm.New(&settings)
		must(err)
		mux.HandleIdx(diam.CommandIndex{AppID: 4, Code: 272, Request: true}, diam.HandlerFunc(func(c diam.Conn, request *diam.Message) {
			log.Printf("ALTERNATE_REQUEST hop=%x end=%x flags=%x delay=%s", request.Header.HopByHopID, request.Header.EndToEndID, request.Header.CommandFlags, *answerDelay)
			time.Sleep(*answerDelay)
			answer := request.Answer(diam.Success)
			answer.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("alternate.example")))
			answer.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
			_, err := answer.WriteTo(c)
			must(err)
		}))
		srv := &diam.Server{Network: "sctp4", Addr: *addr, Handler: mux, Dict: parser}
		log.Printf("ALTERNATE_LISTENING addr=%s", *addr)
		listener, err := diam.MultistreamListen("sctp4", *addr)
		must(err)
		must(srv.Serve(listener))
		return
	}
	if *mode == "server" {
		settings := sm.Settings{Dict: parser, OriginHost: "server.example", OriginRealm: "example", VendorID: 0, ProductName: "i93-wire", AuthApplicationID: []*diam.AVP{app(4), app(16777251)}, AcctApplicationID: []*diam.AVP{}, VendorSpecificApplicationID: []*diam.AVP{}}
		tw := 30 * time.Second
		if *watchdog {
			tw = 6 * time.Second
		}
		manager, err := peer.New(peer.Config{Settings: settings, Timers: peer.Timers{TwInit: tw, Request: *requestTimeout}, OnPeerEvent: func(e peer.PeerEvent) { log.Printf("PEER_EVENT peer=%+v reason=%v", e.Peer, e.Reason) }})
		must(err)
		for _, name := range []string{"client1.example", "client2.example"} {
			must(manager.AddPeer(peer.PeerConfig{Host: datatype.DiameterIdentity(name), NoAutoReconnect: true}))
		}
		must(manager.AddPeer(peer.PeerConfig{Host: "alternate.example", Endpoints: []peer.Endpoint{{Network: "sctp4", Address: *alternate}}, NoAutoReconnect: true}))
		must(manager.SetRoutes([]peer.Route{{Realm: "example", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"client1.example", "alternate.example"}}}))
		must(manager.Start(context.Background()))
		srv := &diam.Server{Network: "sctp4", Addr: *addr, RenewAcceptedCER: true, Dict: parser, OnNewConnection: func(c diam.Conn) {
			log.Printf("PHYSICAL_ACCEPT conn=%p generation=%d", c, generation(c))
			c.SetContext(context.WithValue(c.Context(), contextKey{}, "old-value"))
			go func() {
				<-c.(diam.CloseNotifier).CloseNotify()
				log.Printf("OLD_CLOSE_NOTIFY conn=%p closed=%t generation=%d", c, c.Closed(), generation(c))
			}()
		}}
		must(manager.BindServer(srv))
		observer := &tracked{Manager: manager}
		if *watchdog {
			observer.checkpoints = make(chan recoveryCheckpoint, 4)
			serveCheckpoints(*addr, observer.checkpoints)
		}
		srv.Handler = observer
		go sendPending(manager, parser, *requestTimeout)
		field := reflect.ValueOf(srv).Elem().FieldByName("OnConnectionRestart")
		if field.IsValid() {
			field.Set(reflect.MakeFunc(field.Type(), func(args []reflect.Value) []reflect.Value {
				old := args[0].Interface().(diam.Conn)
				next := args[1].Interface().(diam.Conn)
				log.Printf("RESTART_HOOK old=%p new=%p old_generation=%d new_generation=%d old_closed=%t reason=%v", old, next, generation(old), generation(next), old.Closed(), args[2].Interface())
				if old == next || !old.Closed() || old.Context().Value(contextKey{}) != "old-value" || next.Context().Value(contextKey{}) != nil {
					log.Fatal("generation isolation failed")
				}
				n, err := old.Write([]byte{0})
				log.Printf("OLD_WRITE_FENCE bytes=%d error=%v closed_match=%t", n, err, errors.Is(err, net.ErrClosed))
				if n != 0 || !errors.Is(err, net.ErrClosed) {
					log.Fatal("old write fence failed")
				}
				go func() {
					time.Sleep(100 * time.Millisecond)
					old.Close()
					log.Printf("OLD_CLOSE_FENCE old=%p new_closed=%t", old, next.Closed())
				}()
				return nil
			}))
		}
		log.Printf("LISTENING addr=%s", *addr)
		listener, err := diam.MultistreamListen("sctp4", *addr)
		must(err)
		defer func() { must(listener.Close()) }()
		must(srv.Serve(observedListener{listener}))
		return
	}
	la, err := sctp.ResolveAddr("sctp4", *local)
	must(err)
	ra, err := sctp.ResolveAddr("sctp4", *addr)
	must(err)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cfg := &sctp.Config{PartialReliability: new(true), InitMsg: sctp.InitMsg{OutStreams: 16, MaxInStreams: 16}, NoDelay: new(true), DefaultSndInfo: &sctp.SndInfo{PPID: 46}}
	start := time.Now()
	c, err := cfg.Dial(ctx, "sctp4", la, ra)
	must(err)
	raw, err := c.SyscallConn()
	must(err)
	var sockerr error
	must(raw.Control(func(fd uintptr) {
		sockerr = syscall.SetsockoptLinger(int(fd), syscall.SOL_SOCKET, syscall.SO_LINGER, &syscall.Linger{Onoff: 1, Linger: 0})
	}))
	must(sockerr)
	log.Printf("SO_LINGER enabled=1 seconds=0 phase=%d", *phase)
	m := diam.NewRequest(diam.CapabilitiesExchange, 0, parser)
	m.Header.HopByHopID = 0x81000000 + uint32(*phase)
	m.Header.EndToEndID = 0x82000000 + uint32(*phase)
	for _, a := range []*diam.AVP{diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(*host)), diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")), diam.NewAVP(avp.HostIPAddress, avp.Mbit, 0, datatype.AddressFromIP(la.IPs[0])), diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(0)), diam.NewAVP(avp.ProductName, 0, 0, datatype.UTF8String("i93-wire")), diam.NewAVP(avp.OriginStateID, avp.Mbit, 0, datatype.Unsigned32(*phase)), app(uint32(*appid))} {
		m.AddAVP(a)
	}
	b, err := m.Serialize()
	must(err)
	_, err = c.SendMsg(b, sctp.SendOptions{Info: &sctp.SndInfo{Stream: uint16(*stream), PPID: 46}})
	must(err)
	must(c.SetReadDeadline(start.Add(4 * time.Second)))
	answer, err := diam.ReadMessage(c, parser)
	if err != nil {
		log.Fatalf("FAIL phase=%d CEA wait=%s error=%v", *phase, time.Since(start), err)
	}
	var cea struct {
		ResultCode datatype.Unsigned32       `avp:"Result-Code"`
		OriginHost datatype.DiameterIdentity `avp:"Origin-Host"`
	}
	must(answer.Unmarshal(&cea))
	if answer.Header.CommandCode != 257 || answer.Header.CommandFlags&diam.RequestFlag != 0 || cea.ResultCode != 2001 || answer.Header.HopByHopID != m.Header.HopByHopID || answer.Header.EndToEndID != m.Header.EndToEndID {
		log.Fatalf("FAIL mismatched CEA %+v result=%d", answer.Header, cea.ResultCode)
	}
	log.Printf("PASS phase=%d CEA elapsed=%s result=%d hop=%x end=%x stream=%d", *phase, time.Since(start), cea.ResultCode, answer.Header.HopByHopID, answer.Header.EndToEndID, *stream)
	if *phase == 1 {
		if *fragment {
			// Exercise SCTP fragmentation with one complete user message.
			probe := diam.NewRequest(diam.DeviceWatchdog, 0, parser)
			probe.Header.HopByHopID = 0x81000101
			probe.Header.EndToEndID = 0x82000101
			probe.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("client1.example")))
			probe.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
			probe.AddAVP(diam.NewAVP(0x00fffffe, 0, 0, datatype.OctetString(make([]byte, 8192))))
			frame, err := probe.Serialize()
			must(err)
			_, err = c.SendMsg(frame, sctp.SendOptions{Info: &sctp.SndInfo{Stream: 3, PPID: diam.DiameterSCTPPPID}})
			must(err)
			log.Printf("OLD_FRAGMENT stream=3 bytes=%d", len(frame))
		}
		// Leave this application request unanswered so retirement must transfer it.
		must(c.SetReadDeadline(time.Now().Add(6 * time.Second)))
		for {
			request, err := diam.ReadMessage(c, parser)
			must(err)
			if request.Header.CommandCode == diam.DeviceWatchdog {
				if *fragment && request.Header.CommandFlags&diam.RequestFlag == 0 && request.Header.HopByHopID == 0x81000101 {
					continue
				}
				answerWatchdog(c, request, datatype.DiameterIdentity(*host))
				continue
			}
			if request.Header.CommandCode != 272 {
				log.Fatalf("unexpected initial request %+v", request.Header)
			}
			log.Printf("PRIMARY_PENDING hop=%x end=%x flags=%x", request.Header.HopByHopID, request.Header.EndToEndID, request.Header.CommandFlags)
			must(os.WriteFile("/tmp/initial-ready", []byte("ready"), 0600))
			break
		}
		if *watchdog {
			must(c.SetReadDeadline(time.Now().Add(12 * time.Second)))
			request, err := diam.ReadMessage(c, parser)
			must(err)
			if request.Header.CommandCode != diam.DeviceWatchdog || request.Header.CommandFlags&diam.RequestFlag == 0 {
				log.Fatalf("expected pending old DWR: %+v", request.Header)
			}
			log.Printf("OLD_PENDING_DWR hop=%x end=%x", request.Header.HopByHopID, request.Header.EndToEndID)
			must(os.WriteFile("/tmp/watchdog-ready", []byte("ready"), 0600))
		}
		for {
			time.Sleep(time.Hour)
		}
	}
	// Keep the renewed peer alive until the old Close hook has fired, then prove
	// the renewed generation still handles traffic (RFC 6733 §5.5.1).
	var control net.Conn
	var checkpoints *json.Decoder
	if *watchdog {
		control, err = net.DialTimeout("tcp", checkpointAddress(*addr), 4*time.Second)
		must(err)
		defer func() { must(control.Close()) }()
		checkpoints = json.NewDecoder(control)
		waitCheckpoint(control, checkpoints, diam.CapabilitiesExchange, m.Header.HopByHopID, m.Header.EndToEndID)
	}
	time.Sleep(200 * time.Millisecond)
	dwr := diam.NewRequest(diam.DeviceWatchdog, 0, parser)
	dwr.Header.HopByHopID = 0x81000102
	dwr.Header.EndToEndID = 0x82000102
	dwr.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(*host)))
	dwr.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	dwrBytes, err := dwr.Serialize()
	must(err)
	_, err = c.SendMsg(dwrBytes, sctp.SendOptions{Info: &sctp.SndInfo{Stream: uint16(*stream), PPID: 46}})
	must(err)
	recoveryCount := 0
	ownDWA := false
	must(c.SetReadDeadline(time.Now().Add(32 * time.Second)))
	for !ownDWA || (*watchdog && recoveryCount < 3) {
		message, err := diam.ReadMessage(c, parser)
		must(err)
		if message.Header.CommandCode == diam.DeviceWatchdog && message.Header.CommandFlags&diam.RequestFlag != 0 {
			answerWatchdog(c, message, datatype.DiameterIdentity(*host))
			recoveryCount++
			log.Printf("RECOVERY_DWA index=%d hop=%x end=%x", recoveryCount, message.Header.HopByHopID, message.Header.EndToEndID)
			if *watchdog {
				// RFC 3539 §3.4.1/Appendix A: observe each answered probe's
				// committed state before allowing the next answer onto the wire.
				waitCheckpoint(control, checkpoints, diam.DeviceWatchdog, message.Header.HopByHopID, message.Header.EndToEndID)
			}
			continue
		}
		var result struct {
			ResultCode datatype.Unsigned32 `avp:"Result-Code"`
		}
		must(message.Unmarshal(&result))
		if ownDWA || message.Header.CommandCode != diam.DeviceWatchdog || message.Header.CommandFlags&diam.RequestFlag != 0 || message.Header.HopByHopID != dwr.Header.HopByHopID || message.Header.EndToEndID != dwr.Header.EndToEndID || result.ResultCode != 2001 {
			log.Fatal("post-restart DWA mismatch")
		}
		ownDWA = true
		log.Printf("POST_RESTART_DWA PASS hop=%x end=%x", message.Header.HopByHopID, message.Header.EndToEndID)
	}
	time.Sleep(500 * time.Millisecond)
	must(c.Close())
}

func answerWatchdog(c *sctp.Conn, request *diam.Message, host datatype.DiameterIdentity) {
	answer := request.Answer(diam.Success)
	answer.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, host))
	answer.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	_, err := answer.WriteTo(c)
	must(err)
}

func sendPending(manager *peer.Manager, parser *dict.Parser, timeout time.Duration) {
	deadline := time.Now().Add(8 * time.Second)
	for {
		ready := 0
		for _, p := range manager.Peers() {
			if p.Eligible && (p.Host == "client1.example" || p.Host == "alternate.example") {
				ready++
			}
		}
		if ready == 2 {
			break
		}
		if time.Now().After(deadline) {
			log.Fatalf("eligible peers not ready: %+v", manager.Peers())
		}
		time.Sleep(10 * time.Millisecond)
	}
	request := diam.NewRequest(272, 4, parser)
	request.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
	request.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("i93-wire;synthetic;1")))
	request.AddAVP(diam.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String("synthetic-wire-payload")))
	started := time.Now()
	log.Printf("SEND_START timeout=%s", timeout)
	answer, err := manager.Send(context.Background(), request)
	if err != nil {
		log.Printf("SEND_DONE elapsed=%s error=%v timeout=%t", time.Since(started), err, errors.Is(err, peer.ErrRequestTimeout))
		return
	}
	var result struct {
		ResultCode datatype.Unsigned32 `avp:"Result-Code"`
	}
	must(answer.Unmarshal(&result))
	if result.ResultCode != 2001 {
		log.Fatalf("failover result=%d", result.ResultCode)
	}
	log.Printf("SEND_DONE elapsed=%s result=%d hop=%x end=%x", time.Since(started), result.ResultCode, answer.Header.HopByHopID, answer.Header.EndToEndID)
}
