package oteldiam

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam/dict/nasreq"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/sm"
)

func tracerStateMachineConn(t *testing.T, timeout time.Duration) (net.Conn, *sm.Settings, *lockedBuffer) {
	testDict := newTestDictionary(nasreq.Dictionary())

	t.Helper()
	settings := &sm.Settings{Dict: testDict, OriginHost: "traced.server.example", OriginRealm: "server.example", ProductName: "traced-server", AcctApplicationID: []*diam.AVP{diam.NewAVP(avp.AcctApplicationID, avp.Mbit, 0, datatype.Unsigned32(1))}, HandshakeTimeout: timeout}
	state, err := sm.New(settings)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	logs := &lockedBuffer{}
	srv := &diam.Server{Handler: NewTracer(state), Dict: testDict, Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	t.Cleanup(func() {
		if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, diam.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	})
	c, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return c, settings, logs
}

func malformedTracedDWR(t *testing.T, testDict *dict.Parser) (*diam.Message, []byte) {
	t.Helper()
	m := diam.NewRequest(diam.DeviceWatchdog, 0, testDict)
	m.Header.CommandFlags |= diam.RetransmittedFlag
	wire, err := m.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	wire[1], wire[2], wire[3] = 0, 0, diam.HeaderLength+8
	return m, append(wire, 0, 0, 1, 2, avp.Mbit, 0xff, 0xff, 0xff)
}

func TestTracerStateMachineAnswersMalformedRequest(t *testing.T) {
	c, settings, _ := tracerStateMachineConn(t, time.Second)
	testDict := settings.Dict
	if _, err := sendCER(c, settings.Dict); err != nil {
		t.Fatal(err)
	}
	cea, err := diam.ReadMessage(c, testDict)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := cea.FindAVP(avp.ResultCode, 0); err != nil || a.Data != datatype.Unsigned32(diam.Success) {
		t.Fatalf("handshake result=%v, %v", a, err)
	}
	request, wire := malformedTracedDWR(t, settings.Dict)
	if _, err := c.Write(wire); err != nil {
		t.Fatal(err)
	}
	answer, err := diam.ReadMessage(c, testDict)
	if err != nil {
		t.Fatalf("traced state machine did not answer malformed request: %v", err)
	}
	// RFC 6733 §§7.1.5, 7.2: 5014 is a permanent failure, not an E-bit
	// protocol error. §7.5 and Verified Erratum 4615 require one Failed-AVP.
	if h := answer.Header; h.ApplicationID != request.Header.ApplicationID || h.CommandCode != request.Header.CommandCode || h.HopByHopID != request.Header.HopByHopID || h.EndToEndID != request.Header.EndToEndID || h.CommandFlags&(diam.RequestFlag|diam.ErrorFlag|diam.RetransmittedFlag) != 0 {
		t.Fatalf("answer header=%+v, request=%+v", h, request.Header)
	}
	if a, err := answer.FindAVP(avp.ResultCode, 0); err != nil || a.Data != datatype.Unsigned32(diam.InvalidAVPLength) {
		t.Fatalf("error result=%v, %v", a, err)
	}
	for code, want := range map[uint32]datatype.DiameterIdentity{avp.OriginHost: settings.OriginHost, avp.OriginRealm: settings.OriginRealm} {
		// RFC 6733 §7.2 and Verified Erratum 4887: locally created answers
		// contain the responder's identity, including Origin-Realm.
		a, err := answer.FindAVP(code, 0)
		if err != nil || a.Data != want {
			t.Fatalf("identity %d=%v, want %v (%v)", code, a, want, err)
		}
	}
	failed := 0
	for _, a := range answer.AVP {
		if a.Code == avp.FailedAVP && a.VendorID == 0 {
			failed++
			group, ok := a.Data.(*diam.GroupedAVP)
			if !ok || len(group.AVP) != 1 || group.AVP[0].Code != avp.AuthApplicationID {
				t.Fatalf("Failed-AVP=%v", a)
			}
		}
	}
	if failed != 1 {
		t.Fatalf("Failed-AVP count=%d, want 1", failed)
	}
	dwr := diam.NewRequest(diam.DeviceWatchdog, 0, testDict)
	dwr.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("cli")))
	dwr.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("localhost")))
	if _, err := dwr.WriteTo(c); err != nil {
		t.Fatal(err)
	}
	dwa, err := diam.ReadMessage(c, testDict)
	if err != nil {
		t.Fatalf("connection did not continue after 5014: %v", err)
	}
	if dwa.Header.CommandCode != diam.DeviceWatchdog || dwa.Header.HopByHopID != dwr.Header.HopByHopID || dwa.Header.EndToEndID != dwr.Header.EndToEndID {
		t.Fatalf("DWA header=%+v", dwa.Header)
	}
	if a, err := dwa.FindAVP(avp.ResultCode, 0); err != nil || a.Data != datatype.Unsigned32(diam.Success) {
		t.Fatalf("DWA result=%v, %v", a, err)
	}
}

func TestTracerStateMachineRejectsMalformedBeforeCER(t *testing.T) {
	c, settings, logs := tracerStateMachineConn(t, time.Second)
	_, wire := malformedTracedDWR(t, settings.Dict)
	if _, err := c.Write(wire); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	// RFC 6733 §5.6.1: no non-CER request is admitted before capability
	// exchange, even when optional interfaces are reached through middleware.
	if n, err := c.Read(b[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("pre-CER response=(%d,%v), want no answer and EOF", n, err)
	}
	// No wait: the component deciding to close must record before the close.
	if got := logs.String(); !strings.Contains(got, "level=WARN") || !strings.Contains(got, "sm:") || !strings.Contains(got, "closing connection") {
		t.Fatalf("close decision absent at EOF:\n%s", got)
	}
}

func TestTracerStateMachineHandshakeTimeout(t *testing.T) {
	c, _, logs := tracerStateMachineConn(t, 20*time.Millisecond)
	var b [1]byte
	if _, err := c.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("handshake timeout did not close traced connection: %v", err)
	}
	if got := logs.String(); !strings.Contains(got, "sm:") || !strings.Contains(got, "closing connection") {
		t.Fatalf("timeout decision absent at EOF:\n%s", got)
	}
}

func TestTracerWithRecordAnswerWritePreservesStateMachineIdentityAndObservesAppHandler(t *testing.T) {
	testDict := newTestDictionary(nasreq.Dictionary())
	sr, tp := newRecorder(t)
	reader, mp := newMetricRecorder(t)

	settings := &sm.Settings{
		Dict:              testDict,
		OriginHost:        "traced.server.example",
		OriginRealm:       "server.example",
		ProductName:       "traced-server",
		AcctApplicationID: []*diam.AVP{diam.NewAVP(avp.AcctApplicationID, avp.Mbit, 0, datatype.Unsigned32(1))},
		HandshakeTimeout:  2 * time.Second,
	}
	state, err := sm.New(settings)
	if err != nil {
		t.Fatal(err)
	}

	tr := NewTracer(state,
		WithTracerProvider(tp),
		WithMeterProvider(mp),
		WithRecordAnswerWrite(true),
	)
	// Also wrap the registered application handler so written answers are observed
	// cleanly at the application boundary while StateMachine retains original Conn identity.
	state.HandleFunc("ACR", tr.WrapHandlerFunc(func(c diam.Conn, m *diam.Message) {
		ans := m.Answer(diam.Success)
		ans.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, settings.OriginHost))
		ans.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, settings.OriginRealm))
		_, _ = ans.WriteTo(c)
	}))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &diam.Server{Handler: tr, Dict: testDict}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = ln.Close()
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, diam.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	})

	c, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	if _, err := sendCER(c, testDict); err != nil {
		t.Fatal(err)
	}
	cea, err := diam.ReadMessage(c, testDict)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := cea.FindAVP(avp.ResultCode, 0); err != nil || a.Data != datatype.Unsigned32(diam.Success) {
		t.Fatalf("CEA = %v, %v", a, err)
	}

	// Send multiple requests on the same connection: StateMachine must keep one
	// stable core (never break connection identity or close the connection).
	for i := range 3 {
		acr := diam.NewRequest(diam.Accounting, 1, testDict)
		acr.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("sm-obs-sess")))
		acr.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("cli")))
		acr.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("localhost")))
		acr.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("server.example")))
		acr.AddAVP(diam.NewAVP(avp.AcctApplicationID, avp.Mbit, 0, datatype.Unsigned32(1)))
		acr.AddAVP(diam.NewAVP(avp.AccountingRecordType, avp.Mbit, 0, datatype.Enumerated(1)))
		acr.AddAVP(diam.NewAVP(avp.AccountingRecordNumber, avp.Mbit, 0, datatype.Unsigned32(uint32(i+1))))
		if _, err := acr.WriteTo(c); err != nil {
			t.Fatalf("ACR %d write: %v", i, err)
		}
		aca, err := diam.ReadMessage(c, testDict)
		if err != nil {
			t.Fatalf("ACA %d read: %v", i, err)
		}
		if a, err := aca.FindAVP(avp.ResultCode, 0); err != nil || a.Data != datatype.Unsigned32(diam.Success) {
			t.Fatalf("ACA %d Result-Code = %v, %v", i, a, err)
		}
	}

	// Expect 1 CER + 3 outer ACR + 3 inner app-handler ACR spans (all 3 inner
	// app-handler spans observed Result-Code 2001).
	spans := endedSpans(t, sr, 7)
	observed := 0
	for _, s := range spans {
		a := attrs(s)
		if v, ok := a[ResultCodeKey]; ok && v.AsInt64() == diam.Success {
			observed++
		}
	}
	if observed != 3 {
		t.Fatalf("observed ACR answer Result-Code spans = %d, want 3", observed)
	}
	if metrics := collectMetrics(t, reader); metrics[ServerRequestsMetric].Name == "" {
		t.Fatal("missing server request metrics")
	}
}
