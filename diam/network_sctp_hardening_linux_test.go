//go:build linux && !386

package diam

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-sctp"
)

func TestSCTPConfigAsymmetricStreamsAndAnswerFallback(t *testing.T) {
	requireSCTP(t)

	// Server negotiates MaxInStreams=8, OutStreams=2; client negotiates OutStreams=8, MaxInStreams=2.
	// Client sends on stream 5 (valid for client outbound & server inbound);
	// Server's Answer inherits stream 5, which exceeds server's OutStreams=2,
	// so Answer.WriteTo automatically remaps it onto stream 5%2=1 (RFC 6733 §2.1.1),
	// while an explicit WriteStream(..., 5) returns ErrInvalidStream without closing!
	serverSawInvalid := make(chan error, 1)
	mux := NewServeMux()
	mux.HandleFunc("DWR", func(c Conn, m *Message) {
		_, invErr := c.WriteStream([]byte("invalid-stream"), 5)
		serverSawInvalid <- invErr
		if _, err := m.Answer(Success).WriteTo(c); err != nil {
			t.Errorf("answer WriteTo after asymmetric inbound stream failed: %v", err)
		}
	})

	srv := &Server{
		Network: "sctp4",
		Addr:    "127.0.0.1:0",
		Handler: mux,
		Dict:    dict.Default,
		SCTPConfig: &SCTPConfig{
			InboundStreams:  8,
			OutboundStreams: 2,
		},
	}
	ln, err := multistreamListen("sctp4", "127.0.0.1:0", false, srv.SCTPConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close(); _ = ln.Close() }()
	go func() { _ = srv.Serve(ln) }()

	ansCh := make(chan *Message, 1)
	cliMux := NewServeMux()
	cliMux.HandleFunc("DWA", func(_ Conn, m *Message) { ansCh <- m })
	cliSrv := &Server{
		Network: "sctp4",
		Addr:    ln.Addr().String(),
		Handler: cliMux,
		Dict:    dict.Default,
		SCTPConfig: &SCTPConfig{
			InboundStreams:  2,
			OutboundStreams: 8,
		},
	}
	cli, err := cliSrv.Dial(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	req := NewRequest(DeviceWatchdog, 0, dict.Default)
	if _, err := req.WriteToStream(cli, 5); err != nil {
		t.Fatalf("client WriteToStream(5) failed: %v", err)
	}

	select {
	case invErr := <-serverSawInvalid:
		if !errors.Is(invErr, ErrInvalidStream) {
			t.Fatalf("explicit WriteStream(5) on OutStreams=2 = %v, want ErrInvalidStream", invErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not receive DWR on stream 5")
	}

	select {
	case ans := <-ansCh:
		if ans.MessageStream() != 1 {
			t.Fatalf("remapped answer arrived on stream %d, want 1 (5 %% 2)", ans.MessageStream())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client did not receive remapped DWA")
	}
}

func TestSCTPDecodeLimitsStreamBufferingLinux(t *testing.T) {
	requireSCTP(t)

	ln, err := MultistreamListen("sctp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	accepted := make(chan *SCTPConn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c.(*SCTPConn)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rawDialed, err := (sctpDialer{}).DialContext(ctx, "sctp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	sender := rawDialed.(*SCTPConn)
	defer func() { _ = sender.Close() }()

	var receiver *SCTPConn
	select {
	case receiver = <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("accept timed out")
	}
	defer func() { _ = receiver.Close() }()
	receiver.SetStreamBufferLimits(32, 1)

	// Trigger buffering by asking receiver for stream 0 while sender sends 64 bytes on stream 1.
	errCh := make(chan error, 1)
	go func() {
		_, err := receiver.ReadStream(make([]byte, 128), 0)
		errCh <- err
	}()
	time.Sleep(25 * time.Millisecond)
	if _, err := sender.WriteStream(bytes.Repeat([]byte{'A'}, 64), 1); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errCh:
		if !errors.Is(err, ErrDecodeLimit) {
			t.Fatalf("ReadStream exceeding MaxBufferedStreamBytes = %v, want ErrDecodeLimit", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadStream did not report ErrDecodeLimit")
	}
}

func TestSCTPSendMsgContextCancelAndStalledWriteTimeoutLinux(t *testing.T) {
	requireSCTP(t)

	smallBuf := 4096
	cfg := &SCTPConfig{
		WriteBuffer: &smallBuf,
		ReadBuffer:  &smallBuf,
	}
	ln, err := multistreamListen("sctp4", "127.0.0.1:0", false, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	// Dial with small send buffer; peer never reads, so send buffer fills up.
	cliSrv := &Server{
		Network:      "sctp4",
		Addr:         ln.Addr().String(),
		Handler:      NewServeMux(),
		Dict:         dict.Default,
		SCTPConfig:   cfg,
		WriteTimeout: 120 * time.Millisecond,
	}
	// First verify caller ctx cancellation with SCTPWriteTimeoutKeep keeps association alive.
	cliSrv.SCTPWriteTimeoutPolicy = SCTPWriteTimeoutKeep
	dialer, err := getMultistreamDialer("sctp4", 5*time.Second, nil, false, cfg)
	if err != nil {
		t.Fatal(err)
	}
	rawCli, err := dialer.Dial("sctp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var peer net.Conn
	select {
	case peer = <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("accept timed out")
	}
	defer func() { _ = peer.Close() }()

	dconn := cliSrv.newConn(rawCli)
	defer dconn.writer.Close()
	reqs := dconn.writer.PendingRequests()

	// Fill kernel send buffer until a write blocks and times out on short caller ctx.
	var canceledReq *Message
	for range 256 {
		m := NewRequest(DeviceWatchdog, 0, dict.Default)
		_, _ = m.NewAVP(avp.ProductName, 0, 0, datatype.UTF8String(string(bytes.Repeat([]byte{'X'}, 2048))))
		wctx, wcancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		_, werr := m.WriteToContext(wctx, dconn.writer)
		wcancel()
		if werr != nil {
			var we *WriteError
			if !errors.As(werr, &we) || we.Delivery != NotSent || !errors.Is(werr, context.DeadlineExceeded) {
				t.Fatalf("short caller ctx SCTP write err = %v, want Delivery=NotSent context.DeadlineExceeded", werr)
			}
			canceledReq = m
			break
		}
	}
	if canceledReq == nil {
		t.Skip("kernel SCTP send buffer did not saturate in 256 writes")
	}
	if reqs.MatchAnswer(canceledReq.Answer(Success), false) {
		t.Fatal("confirmed zero-byte SendMsgContext timeout left request in PendingRequests")
	}
	if dconn.writer.Closed() {
		t.Fatal("caller context expiry closed SCTP association")
	}
	// Now test default SCTPWriteTimeoutClose under 4 concurrent writers on the saturated socket!
	cliSrv.SCTPWriteTimeoutPolicy = SCTPWriteTimeoutClose
	start := time.Now()
	const writers = 4
	errs := make([]error, writers)
	reqsSent := make([]*Message, writers)
	var wg sync.WaitGroup
	wg.Add(writers)
	for i := range writers {
		go func(idx int) {
			defer wg.Done()
			m := NewRequest(DeviceWatchdog, 0, dict.Default)
			_, _ = m.NewAVP(avp.ProductName, 0, 0, datatype.UTF8String(string(bytes.Repeat([]byte{'Y'}, 2048))))
			reqsSent[idx] = m
			_, errs[idx] = m.WriteTo(dconn.writer)
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start)
	if elapsed > 450*time.Millisecond {
		t.Fatalf("4 concurrent SCTP writes on stalled socket took %v (WriteTimeout=120ms)", elapsed)
	}
	if !dconn.writer.Closed() {
		t.Fatal("stalled SCTP association was not closed under default SCTPWriteTimeoutClose")
	}
	for i, werr := range errs {
		var we *WriteError
		if !errors.As(werr, &we) || we.Delivery != NotSent {
			t.Fatalf("stalled writer %d err = %v, want *WriteError with Delivery=NotSent", i, werr)
		}
	}
	for i, m := range reqsSent {
		if reqs.MatchAnswer(m.Answer(Success), false) {
			t.Fatalf("stalled writer %d left unsent request in PendingRequests", i)
		}
	}
	_ = sctp.EventAssocChange
}

func TestSCTPNativeWriteDoesNotInheritExpiredDeadlineLinux(t *testing.T) {
	requireSCTP(t)

	ln, err := MultistreamListen("sctp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	dialer, err := getMultistreamDialer("sctp4", 5*time.Second, nil, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	rawCli, err := dialer.Dial("sctp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var peer net.Conn
	select {
	case peer = <-accepted:
	case <-time.After(5 * time.Second):
		_ = rawCli.Close()
		t.Fatal("accept timed out")
	}
	defer func() { _ = peer.Close() }()

	srv := &Server{WriteTimeout: 40 * time.Millisecond}
	dconn := srv.newConn(rawCli)
	defer dconn.writer.Close()

	m1 := NewRequest(DeviceWatchdog, 0, dict.Default)
	if _, err := m1.WriteTo(dconn.writer); err != nil {
		t.Fatalf("first SCTP write failed: %v", err)
	}
	// Sleep longer than WriteTimeout; cleared socket deadline must NOT fail the next write.
	time.Sleep(70 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	m2 := NewRequest(DeviceWatchdog, 0, dict.Default)
	if _, err := m2.WriteToContext(ctx, dconn.writer); err != nil {
		t.Fatalf("second SCTP WriteToContext inherited stale socket deadline: %v", err)
	}
	if dconn.writer.Closed() {
		t.Fatal("healthy SCTP association closed after second write")
	}
}

// TestDialTLSOverSCTPAppliesDecodeLimitsDuringHandshakeLinux verifies that
// DialTLSContext applies Server.DecodeLimits stream-buffer limits to the SCTP
// association BEFORE starting TLS negotiation, preventing unbounded
// cross-stream buffering during the handshake.
func TestDialTLSOverSCTPAppliesDecodeLimitsDuringHandshakeLinux(t *testing.T) {
	requireSCTP(t)

	ln, err := MultistreamListen("sctp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		msc := c.(*SCTPConn)
		// Read the client's TLS ClientHello on stream 0.
		buf := make([]byte, 4096)
		_, _, _ = msc.ReadAny(buf)
		// Send 1 byte on stream 0 so client SCTPConn.Read locks currStream=0
		// inside tls.Client's record header read, then flood stream 1 beyond
		// the client's configured MaxBufferedStreamBytes cap.
		_, _ = msc.WriteStream([]byte{0x16}, 0)
		payload := bytes.Repeat([]byte{'Z'}, 128)
		for range 16 {
			if _, err := msc.WriteStream(payload, 1); err != nil {
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cliSrv := &Server{
		Network:   "sctp4",
		Addr:      ln.Addr().String(),
		TLSConfig: &tls.Config{ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13},
		DecodeLimits: DecodeLimits{
			MaxBufferedStreamBytes: 256,
		},
	}
	_, err = cliSrv.DialTLSContext(ctx, "", "")
	if !errors.Is(err, ErrDecodeLimit) {
		t.Fatalf("DialTLSContext err = %v, want ErrDecodeLimit during handshake", err)
	}
	<-srvDone
}
