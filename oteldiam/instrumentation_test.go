package oteldiam

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict/nasreq"
	"github.com/gomaja/go-diameter/diam/peer"
	"github.com/gomaja/go-diameter/diam/sm"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type failingProvider struct{ noop.MeterProvider }

func (failingProvider) Meter(string, ...metric.MeterOption) metric.Meter { return failingMeter{} }

type failingMeter struct{ noop.Meter }

var errCounter = errors.New("counter creation")
var errGauge = errors.New("gauge creation")

func (failingMeter) Int64Counter(name string, opts ...metric.Int64CounterOption) (metric.Int64Counter, error) {
	if name == ServerRequestsMetric {
		return nil, errCounter
	}
	return noop.Meter{}.Int64Counter(name, opts...)
}
func (failingMeter) Int64ObservableGauge(name string, opts ...metric.Int64ObservableGaugeOption) (metric.Int64ObservableGauge, error) {
	if name == "diameter.peer.count" {
		return nil, errGauge
	}
	return noop.Meter{}.Int64ObservableGauge(name, opts...)
}

func TestInstrumentationErrors(t *testing.T) {
	_, err := newMetricsInstruments(failingProvider{})
	if !errors.Is(err, errCounter) {
		t.Fatalf("request metrics: %v", err)
	}
	i, err := NewInstrumentation(WithMeterProvider(failingProvider{}))
	if i != nil || !errors.Is(err, errCounter) || !errors.Is(err, errGauge) {
		t.Fatalf("initialization: %v, %v", i, err)
	}
}

func TestInstrumentationRegistration(t *testing.T) {
	reader, mp := newMetricRecorder(t)
	i, err := NewInstrumentation(WithMeterProvider(mp))
	if err != nil {
		t.Fatal(err)
	}
	r, err := diam.NewRuntime(diam.ServerLimits{}, diam.Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	s, m := &diam.Server{}, &peer.Manager{}
	_, serverErr := i.RegisterServer(nil)
	_, runtimeErr := i.RegisterRuntime(nil)
	_, managerErr := i.RegisterManager(nil)
	if serverErr == nil || runtimeErr == nil || managerErr == nil {
		t.Fatal("nil source accepted")
	}
	for _, register := range []func() (func(), error){
		func() (func(), error) { return i.RegisterServer(s) },
		func() (func(), error) { return i.RegisterRuntime(r) },
		func() (func(), error) { return i.RegisterManager(m) },
	} {
		stop, err := register()
		mustOK(t, err)
		defer stop()
		if _, err := register(); err == nil {
			t.Fatal("duplicate accepted")
		}
	}
	if collectMetrics(t, reader)["diameter.peer.pending.requests"].Name == "" {
		t.Fatal("missing callback")
	}
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if err := i.Close(); err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() {
			var rm metricdata.ResourceMetrics
			if err := reader.Collect(t.Context(), &rm); err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() {
			_, _ = i.RegisterServer(&diam.Server{})
			i.Observer().Observe(diam.Event{Kind: diam.EventAccepted})
		})
	}
	wg.Wait()
	_, serverErr = i.RegisterServer(&diam.Server{})
	_, runtimeErr = i.RegisterRuntime(r)
	_, managerErr = i.RegisterManager(&peer.Manager{})
	if serverErr == nil || runtimeErr == nil || managerErr == nil {
		t.Fatal("accepted after Close")
	}
	if got := collectMetrics(t, reader); got["diameter.peer.pending.requests"].Name != "" || got["diameter.transport.connections.active"].Name != "" {
		t.Fatalf("callbacks still active: %v", got)
	}
}

func TestWriteDelivery(t *testing.T) {
	sr, tp := newRecorder(t)
	tr := NewTracer(nil, WithTracerProvider(tp), WithRecordAnswerWrite(true))
	for _, delivery := range []diam.DeliveryState{diam.NotSent, diam.DeliveryUnknown, diam.Sent} {
		req := diam.NewRequest(diam.DeviceWatchdog, 0, nil)
		b, err := req.Answer(diam.Success).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		c := &scriptWriteConn{writeFn: func([]byte) (int, error) {
			return 0, fmt.Errorf("wrapped: %w", &diam.WriteError{Delivery: delivery, Err: context.Canceled})
		}}
		tr.WrapHandlerFunc(func(c diam.Conn, _ *diam.Message) { _, _ = c.WriteStreamContext(t.Context(), b, 0) })(c, req)
	}
	for j, span := range endedSpans(t, sr, 3) {
		wantAttrs(t, span, WriteDeliveryKey.String([]string{"not_sent", "delivery_unknown", "sent"}[j]))
	}
}

func mustOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newScope(t *testing.T) (*Instrumentation, *sdkmetric.ManualReader, *tracetest.SpanRecorder) {
	t.Helper()
	reader, mp := newMetricRecorder(t)
	sr, tp := newRecorder(t)
	i, err := NewInstrumentation(WithMeterProvider(mp), WithTracerProvider(tp), WithRecordAnswerWrite(true))
	mustOK(t, err)
	t.Cleanup(func() { mustOK(t, i.Close()) })
	return i, reader, sr
}

func checkPoint(t *testing.T, ms map[string]metricdata.Metrics, name string, want int64, labels ...attribute.KeyValue) {
	t.Helper()
	set := attribute.NewSet(labels...)
	var points []metricdata.DataPoint[int64]
	switch d := ms[name].Data.(type) {
	case metricdata.Sum[int64]:
		if !d.IsMonotonic {
			t.Errorf("%s is not monotonic", name)
		}
		points = d.DataPoints
	case metricdata.Gauge[int64]:
		points = d.DataPoints
	default:
		t.Fatalf("missing or unexpected instrument %s: %T", name, d)
	}
	for _, p := range points {
		if p.Attributes.Equals(&set) {
			if p.Value != want {
				t.Errorf("%s %v = %d, want %d", name, set.ToSlice(), p.Value, want)
			}
			return
		}
	}
	t.Errorf("%s missing %v in %v", name, set.ToSlice(), points)
}

func verifyPrivacy(t *testing.T, ms map[string]metricdata.Metrics) {
	t.Helper()
	check := func(s attribute.Set) {
		assertNoHighCardinalityMetricLabels(t, s)
		for _, kv := range s.ToSlice() {
			switch kv.Key {
			case SCTPStreamIDKey, SCTPPPIDKey, ConnectionGenerationKey, MessageSizeKey, "diameter.connection.id", "diameter.association.id":
				t.Errorf("unexpected label %s", kv.Key)
			}
			for _, secret := range []string{"127.0.0.1", "example.net", "sensitive", "987654", "65001", "secret-session"} {
				if strings.Contains(kv.Value.String(), secret) {
					t.Errorf("leaked %q in %v", secret, kv)
				}
			}
		}
	}
	for _, m := range ms {
		switch d := m.Data.(type) {
		case metricdata.Sum[int64]:
			for _, p := range d.DataPoints {
				check(p.Attributes)
			}
		case metricdata.Gauge[int64]:
			for _, p := range d.DataPoints {
				check(p.Attributes)
			}
		case metricdata.Histogram[int64]:
			for _, p := range d.DataPoints {
				check(p.Attributes)
			}
		case metricdata.Histogram[float64]:
			for _, p := range d.DataPoints {
				check(p.Attributes)
			}
		default:
			t.Fatalf("unchecked data type %T", d)
		}
	}
}

func TestInstrumentationEvents(t *testing.T) {
	i, reader, sr := newScope(t)
	obs := i.Observer()
	e := diam.Event{
		Transport: diam.DTLSOverSCTP, Direction: diam.DirectionInbound, Layer: diam.LayerDTLS,
		Security: diam.SecuritySummary{
			Kind: diam.SecurityDTLS, Protocol: "dtls1.2", CipherSuite: tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			MutualAuth: true, SCTPAuthActive: true,
		},
		Duration: 250 * time.Millisecond, Current: 8, Bytes: 512, Stream: 65001,
		ConnectionID: 987654, Generation: 987654, Reason: diam.ReasonTimeout, Resource: diam.ResourceHandlers,
	}
	for _, k := range []diam.EventKind{
		diam.EventDialStarted, diam.EventDialFailed, diam.EventHandshakeStarted, diam.EventHandshakeCompleted, diam.EventCapabilitiesStarted, diam.EventCapabilitiesFailed,
		diam.EventRejected, diam.EventClosed, diam.EventAssociationRestarted, diam.EventAssociationAborted, diam.EventStreamCountChanged, diam.EventSecurityGenerationRetired,
		diam.EventAuthNegotiationFailed, diam.EventRecordLimitReached, diam.EventMessageRejected, diam.EventAdmissionRejected,
		diam.EventPeerReconnectScheduled, diam.EventPeerFailover, diam.EventWatchdogSuspect, diam.EventDuplicateWaiterRejected, diam.EventDuplicateAdmissionRejected,
		diam.EventObserverDropped, diam.EventObserverFailed,
	} {
		e.Kind = k
		if k == diam.EventHandshakeCompleted {
			e.Reason = diam.ReasonNone
		}
		obs.Observe(e)
		e.Reason = diam.ReasonTimeout
	}
	ms := collectMetrics(t, reader)
	verifyPrivacy(t, ms)
	tr, sec, dir, reason := TransportKey.String("dtls_sctp"), SecurityKindKey.String("dtls"), DirectionKey.String("inbound"), ReasonKey.String("timeout")
	checkPoint(t, ms, "diameter.transport.connections.rejected", 1, tr, reason)
	checkPoint(t, ms, "diameter.transport.connections.closed", 1, tr, reason)
	checkPoint(t, ms, "diameter.transport.handshakes", 1, sec, OutcomeKey.String("success"), ReasonKey.String("none"))
	checkPoint(t, ms, "diameter.security.negotiated",
		1, sec, SecurityVersionKey.String("dtls1.2"),
		SecurityCipherKey.String("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"), SecurityMutualAuthKey.Bool(true), SCTPAuthKey.String("verified"))
	checkPoint(t, ms, "diameter.security.authentication.failures", 1, sec, reason)
	checkPoint(t, ms, "diameter.security.generations.retired", 1, sec, reason)
	checkPoint(t, ms, "diameter.sctp.association.restarts", 1, dir, sec)
	checkPoint(t, ms, "diameter.sctp.association.aborts", 1, reason)
	checkPoint(t, ms, "diameter.dtls.auth.failures", 1, reason)
	checkPoint(t, ms, DTLSRecordLimitReachedMetric, 1, PhaseKey.String("record"))
	checkPoint(t, ms, DuplicateOperationsMetric, 1, OutcomeKey.String("admission_rejected"))
	checkPoint(t, ms, "diameter.transport.messages.rejected", 1, tr, dir, reason)
	checkPoint(t, ms, "diameter.runtime.limit.rejections", 1, ResourceKey.String("handlers"), reason)
	checkPoint(t, ms, "diameter.peer.reconnects", 1, OutcomeKey.String("unknown"), reason)
	checkPoint(t, ms, "diameter.peer.failovers", 1, OutcomeKey.String("unknown"), reason)
	checkPoint(t, ms, "diameter.peer.watchdog.transitions", 1, StateKey.String("suspect"))
	checkPoint(t, ms, "diameter.peer.duplicate.operations", 1, OutcomeKey.String("waiter_rejected"))
	checkPoint(t, ms, "diameter.observer.dropped", 8, LayerKey.String("dtls"))
	checkPoint(t, ms, "diameter.observer.failures", 8, LayerKey.String("dtls"))
	for name, want := range map[string]int64{DTLSRecordsBufferedMetric: 8, DTLSBufferedBytesMetric: 512, "diameter.sctp.streams.negotiated": 8, "diameter.transport.message.size": 512} {
		d, ok := ms[name].Data.(metricdata.Histogram[int64])
		if !ok || len(d.DataPoints) != 1 || d.DataPoints[0].Sum != want || d.DataPoints[0].Count != 1 {
			t.Errorf("%s: %v", name, d)
		}
	}
	for _, name := range []string{"diameter.transport.dial.duration", "diameter.transport.handshake.duration"} {
		d, ok := ms[name].Data.(metricdata.Histogram[float64])
		if !ok || len(d.DataPoints) != 1 || d.DataPoints[0].Sum != 0.25 || ms[name].Unit != "s" {
			t.Errorf("%s: %v", name, d)
		}
	}
	for j, span := range endedSpans(t, sr, 3) {
		want := []string{"diameter.transport.dial", "diameter.transport.handshake", "diameter.capabilities.exchange"}[j]
		if span.Name() != want || span.EndTime().Sub(span.StartTime()) != e.Duration || (span.Status().Code == codes.Error) != (j != 1) {
			t.Errorf("unexpected %s lifecycle span: %v", want, span)
		}
		wantAttrs(t, span, tr, sec, NetworkTransportKey.String("sctp"))
	}
}

func TestInstrumentationBoundedLabels(t *testing.T) {
	i, reader, sr := newScope(t)
	for n := range 500 {
		e := diam.Event{
			Kind: diam.EventHandshakeCompleted, Transport: diam.TLSOverTCP,
			Security: diam.SecuritySummary{
				Kind: diam.SecurityTLS, Protocol: fmt.Sprintf("sensitive-%d.example.net", n), CipherSuite: uint16(0xf000 + n),
			},
			Stream: uint16(n), Generation: uint64(n), ConnectionID: uint64(n),
		}
		i.Observer().Observe(e)
	}
	_, err := i.Send(t.Context(), senderFunc(func(context.Context, *diam.Message) (*diam.Message, error) {
		return nil, &diam.WriteError{Delivery: diam.NotSent, Err: errors.New("sensitive 127.0.0.1:65001")}
	}), diam.NewRequest(diam.DeviceWatchdog, 0, nil))
	if err == nil {
		t.Fatal("missing send error")
	}
	wantAttrs(t, endedSpans(t, sr, 501)[500], WriteDeliveryKey.String("not_sent"))
	ms := collectMetrics(t, reader)
	verifyPrivacy(t, ms)
	checkPoint(t, ms, SecurityNegotiatedMetric,
		500, SecurityKindKey.String("tls"), SecurityVersionKey.String("other"),
		SecurityCipherKey.String("other"), SecurityMutualAuthKey.Bool(false), SCTPAuthKey.String("not_applicable"))
}

type recordReader struct{ *bytes.Reader }

func (r recordReader) ReadMessage(b []byte) (int, diam.MessageInfo, error) {
	n, err := r.Read(b)
	return n, diam.MessageInfo{Stream: 65001, PPID: diam.DiameterDTLSSCTPPPID, Unordered: true}, err
}
func (recordReader) WriteMessage(context.Context, []byte, diam.MessageInfo) (int, error) {
	panic("unexpected write")
}

type secureConn struct{ *scriptWriteConn }

func (secureConn) Transport() diam.Transport { return diam.DTLSOverSCTP }
func (secureConn) Security() diam.SecurityState {
	return diam.SecurityState{
		Kind: diam.SecurityDTLS, Version: 0xfefd, CipherSuite: tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		MutualAuth: true, Resumed: true, SCTPAuth: diam.AuthVerified,
	}
}
func (secureConn) Streams() diam.StreamInfo                { return diam.StreamInfo{} }
func (secureConn) Generation() uint64                      { return 987654 }
func (secureConn) RetirementReason() diam.RetirementReason { return diam.SCTPAssociationRestart }

func TestInstrumentationInbound(t *testing.T) {
	i, reader, sr := newScope(t)
	wire, err := diam.NewRequest(diam.DeviceWatchdog, 0, nil).Serialize()
	mustOK(t, err)
	req, err := diam.ReadMessageWithLimits(recordReader{bytes.NewReader(wire)}, nil, diam.DecodeLimits{MaxMessageBytes: 1024})
	mustOK(t, err)
	c := secureConn{&scriptWriteConn{writeFn: func(b []byte) (int, error) { return len(b), nil }}}
	i.WrapHandlerFunc(func(c diam.Conn, m *diam.Message) {
		b, err := m.Answer(diam.Success).Serialize()
		mustOK(t, err)
		_, err = c.WriteContext(t.Context(), b)
		mustOK(t, err)
	})(c, req)
	wantAttrs(t, endedSpans(t, sr,
		1)[0], TransportKey.String("dtls_sctp"), NetworkTransportKey.String("sctp"),
		SecurityKindKey.String("dtls"), SecurityVersionKey.String("dtls1.2"), SecurityCipherKey.String("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
		SecurityResumedKey.Bool(true), SecurityMutualAuthKey.Bool(true), SCTPAuthKey.String("verified"),
		SCTPStreamIDKey.Int(65001), SCTPPPIDKey.Int(47), SCTPUnorderedKey.Bool(true),
		MessageSizeKey.Int(len(wire)), ConnectionGenerationKey.Int(987654), RetirementReasonKey.String("association_restart"),
		WriteDeliveryKey.String("sent"))
	ms := collectMetrics(t, reader)
	verifyPrivacy(t, ms)
	sizes := ms[MessageSizeMetric].Data.(metricdata.Histogram[int64])
	if len(sizes.DataPoints) != 2 {
		t.Fatalf("expected inbound and outbound sizes: %v", sizes)
	}
	for _, p := range sizes.DataPoints {
		dir, _ := p.Attributes.Value(DirectionKey)
		if p.Count != 1 || p.Sum < diam.HeaderLength || (dir.AsString() != "inbound" && dir.AsString() != "outbound") {
			t.Fatalf("unexpected size: %v", p)
		}
	}
}

func mutualTLS(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	mustOK(t, err)
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"server.example.net", "client.example.net"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	mustOK(t, err)
	leaf, err := x509.ParseCertificate(der)
	mustOK(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	certificates := []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: certificates, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool},
		&tls.Config{MinVersion: tls.VersionTLS13, Certificates: certificates, ServerName: "server.example.net", RootCAs: pool}
}

func waitFor(t *testing.T, what string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestInstrumentationOwners(t *testing.T) {
	i, reader, sr := newScope(t)
	rt, err := diam.NewRuntime(diam.ServerLimits{MaxConnections: 1, SaturationPolicy: diam.RejectImmediately}, diam.Timeouts{})
	mustOK(t, err)
	defer rt.Close()
	d := newTestDictionary(nasreq.Dictionary())
	addr := datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))
	m, err := peer.New(peer.Config{Runtime: rt, Observer: i.Observer(), Settings: sm.Settings{
		Dict: d, OriginHost: "server.example.net", OriginRealm: "example.net", VendorID: 1, ProductName: "test", HostIPAddresses: []datatype.Address{addr},
		AcctApplicationID: []*diam.AVP{diam.NewAVP(avp.AcctApplicationID, avp.Mbit, 0, datatype.Unsigned32(1))},
	}, DuplicateSuppression: &peer.DuplicateSuppressionConfig{}, Timers: peer.Timers{Closing: 100 * time.Millisecond}})
	mustOK(t, err)
	defer func() { _ = m.Close(t.Context(), sm.DisconnectRebooting) }()
	mustOK(t, m.AddPeer(peer.PeerConfig{Host: "client.example.net", NoAutoReconnect: true}))
	var calls atomic.Int32
	m.HandleIdx(diam.CommandIndex{AppID: 1, Code: diam.ReAuth, Request: true}, i.WrapHandler(diam.HandlerFunc(func(c diam.Conn, r *diam.Message) {
		calls.Add(1)
		a := r.Answer(diam.Success)
		a.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("server.example.net")))
		a.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		if _, err := a.WriteTo(c); err != nil {
			t.Error(err)
		}
	})))
	server := &diam.Server{Dict: d, DecodeLimits: diam.DecodeLimits{MaxMessageBytes: 512}}
	mustOK(t, m.BindServer(server))
	stopServer, err := i.RegisterServer(server)
	mustOK(t, err)
	defer stopServer()
	stopRuntime, err := i.RegisterRuntime(rt)
	mustOK(t, err)
	defer stopRuntime()
	stopManager, err := i.RegisterManager(m)
	mustOK(t, err)
	defer stopManager()
	serverTLS, clientTLS := mutualTLS(t)
	listener := &pipeListener{pending: make(chan net.Conn, 2), done: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	defer func() {
		_ = server.Close()
		if err := <-done; !errors.Is(err, diam.ErrServerClosed) {
			t.Error(err)
		}
	}()
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	listener.pending <- tls.Server(a, serverTLS)
	answers := make(chan *diam.Message, 4)
	client := &diam.Server{Dict: d, Observer: i.Observer(), Handler: diam.HandlerFunc(func(_ diam.Conn, r *diam.Message) { answers <- r })}
	defer func() { _ = client.Close() }()
	stopClient, err := i.RegisterServer(client)
	mustOK(t, err)
	defer stopClient()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, err := client.DialWithContext(ctx, func(context.Context) (net.Conn, error) { return tls.Client(b, clientTLS), nil })
	mustOK(t, err)
	if cs := c.TLS(); cs == nil || len(cs.VerifiedChains) == 0 {
		t.Fatal("unverified TLS")
	}
	exchange := func(req *diam.Message) {
		t.Helper()
		_, err := req.WriteTo(c)
		mustOK(t, err)
		select {
		case ans := <-answers:
			if _, code, ok := result(ans); !ok || code != diam.Success || ans.Header.HopByHopID != req.Header.HopByHopID {
				t.Fatalf("unexpected answer: %v", ans)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	cer, err := sendCER(io.Discard, d)
	mustOK(t, err)
	host, err := cer.FindAVP(avp.OriginHost, 0)
	mustOK(t, err)
	host.Data = datatype.DiameterIdentity("client.example.net")
	realm, err := cer.FindAVP(avp.OriginRealm, 0)
	mustOK(t, err)
	realm.Data = datatype.DiameterIdentity("example.net")
	exchange(cer)
	reAuth := func(hop uint32) {
		t.Helper()
		req := diam.NewMessage(diam.ReAuth, diam.RequestFlag|diam.ProxiableFlag, 1, hop, 987654, d)
		req.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("client.example.net")))
		req.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		req.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("secret-session")))
		exchange(req)
	}
	reAuth(1)
	reAuth(2)
	waitFor(t, "duplicate replay", func() bool { return m.Stats().Duplicates.Replays == 1 })
	if calls.Load() != 1 {
		t.Fatalf("handler called %d times", calls.Load())
	}
	extra, remote := net.Pipe()
	defer func() { _ = remote.Close() }()
	listener.pending <- extra
	waitFor(t, "admission rejection", func() bool { return server.Stats().RejectedTotal == 1 })
	waitFor(t, "handshake and capabilities spans", func() bool { return len(sr.Ended()) >= 5 })
	ms := collectMetrics(t, reader)
	verifyPrivacy(t, ms)
	cs := c.TLS()
	tc, ok := diam.ConnAs[diam.TransportConn](c)
	if !ok {
		t.Fatal("missing transport view")
	}
	checkPoint(t, ms, SecurityNegotiatedMetric, 2, SecurityKindKey.String("tls"),
		SecurityVersionKey.String("tls1.3"), SecurityCipherKey.String(tls.CipherSuiteName(cs.CipherSuite)),
		SecurityMutualAuthKey.Bool(tc.Security().MutualAuth), SCTPAuthKey.String("not_applicable"))
	checkPoint(t, ms, "diameter.transport.connections.opened", 1, TransportKey.String("tls_tcp"), DirectionKey.String("inbound"), SecurityKindKey.String("tls"))
	checkPoint(t, ms, "diameter.transport.connections.opened", 1, TransportKey.String("tls_tcp"), DirectionKey.String("outbound"), SecurityKindKey.String("tls"))
	for _, direction := range []string{"inbound", "outbound"} {
		checkPoint(t, ms, ConnectionsActiveMetric, 1, TransportKey.String("tls_tcp"), DirectionKey.String(direction), SecurityKindKey.String("tls"))
	}
	checkPoint(t, ms, "diameter.runtime.limit.rejections", 1, ResourceKey.String("connections"), ReasonKey.String("capacity"))
	checkPoint(t, ms, "diameter.peer.count", 1, StateKey.String("open"), TransportKey.String("tls_tcp"), SecurityKindKey.String("tls"), DynamicKey.Bool(false))
	checkPoint(t, ms, "diameter.peer.sessions.active", 1)
	checkPoint(t, ms, "diameter.peer.pending.requests", 0)
	checkPoint(t, ms, "diameter.peer.duplicate.entries", 1, StateKey.String("replayable"))
	checkPoint(t, ms, "diameter.peer.duplicate.bytes", int64(m.Stats().Duplicates.RetainedBytes))
	checkPoint(t, ms, "diameter.peer.duplicate.waiters", 0)
	for _, op := range []string{"hit", "miss", "replay"} {
		checkPoint(t, ms, "diameter.peer.duplicate.operations", 1, OutcomeKey.String(op))
	}
	for _, name := range []string{
		"diameter.transport.connections.active", "diameter.transport.handshakes.active",
		"diameter.runtime.handlers.active", "diameter.runtime.queue.depth",
		"diameter.runtime.queue.bytes", "diameter.runtime.buffered.bytes",
	} {
		if _, ok := ms[name].Data.(metricdata.Gauge[int64]); !ok {
			t.Errorf("missing gauge %s", name)
		}
	}
	spanCounts := make(map[string]int)
	for _, span := range sr.Ended() {
		spanCounts[span.Name()]++
		if span.Name() == "diameter.capabilities.exchange" && !span.EndTime().After(span.StartTime()) {
			t.Fatalf("capabilities exchange duration = %v", span.EndTime().Sub(span.StartTime()))
		}
		if span.Name() == "diameter.transport.handshake" {
			wantAttrs(t, span, SecurityKindKey.String("tls"), SecurityVersionKey.String("tls1.3"), NetworkTransportKey.String("tcp"))
		}
	}
	if spanCounts["diameter.transport.handshake"] != 2 || spanCounts["diameter.transport.dial"] != 1 || spanCounts["diameter.capabilities.exchange"] != 1 {
		t.Fatalf("lifecycle spans: %v", spanCounts)
	}
	// A replay between collection and detach must reach the final baseline.
	reAuth(3)
	waitFor(t, "second replay", func() bool { return m.MetricsSnapshot().Stats.Duplicates.Replays == 2 })
	stopManager()
	stopManager()
	ms = collectMetrics(t, reader)
	if ms[PeerSessionsMetric].Name != "" || ms[PeerCountMetric].Name != "" {
		t.Fatal("detached manager still contributes live gauges")
	}
	for op, want := range map[string]int64{"hit": 2, "miss": 1, "replay": 2} {
		checkPoint(t, ms, DuplicateOperationsMetric, want, OutcomeKey.String(op))
	}
	// The declared size alone exceeds the receiver's limit (RFC 6733 §3, verified erratum 3805).
	header, err := diam.NewRequest(diam.DeviceWatchdog, 0, d).Serialize()
	mustOK(t, err)
	header[2], header[3] = 3, 0
	_, err = c.Write(header)
	mustOK(t, err)
	waitFor(t, "oversize rejection", func() bool { return server.Stats().OversizeRejections == 1 })
	ms = collectMetrics(t, reader)
	sum := ms[MessagesRejectedMetric].Data.(metricdata.Sum[int64])
	var total int64
	for _, p := range sum.DataPoints {
		total += p.Value
	}
	if total != 1 {
		t.Fatalf("oversize counted %d times", total)
	}
}

func TestInstrumentationObserverSaturation(t *testing.T) {
	i, reader, _ := newScope(t)
	rt, err := diam.NewRuntime(diam.ServerLimits{MaxConnections: 1, SaturationPolicy: diam.RejectImmediately}, diam.Timeouts{})
	mustOK(t, err)
	defer rt.Close()
	blocked, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var drops atomic.Int64
	var first sync.Once
	obs := i.Observer()
	rt.Observer = diam.ObserverFunc(func(e diam.Event) {
		first.Do(func() { close(blocked); <-release; panic("test observer failed") })
		if e.Kind == diam.EventObserverDropped {
			obs.Observe(e)
			drops.Add(e.Current)
		}
	})
	s := &diam.Server{Runtime: rt, Logger: slog.New(slog.DiscardHandler)}
	defer func() { _ = s.Close() }()
	stopRuntime, err := i.RegisterRuntime(rt)
	mustOK(t, err)
	defer stopRuntime()
	stopServer, err := i.RegisterServer(s)
	mustOK(t, err)
	defer stopServer()
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	c, err := s.DialWithContext(t.Context(), func(context.Context) (net.Conn, error) { return a, nil })
	mustOK(t, err)
	defer c.Close()
	select {
	case <-blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("observer did not run")
	}
	const n = 1800
	for range n {
		_, err = s.DialWithContext(t.Context(), func(context.Context) (net.Conn, error) { return nil, errors.New("unexpected dial") })
		if !errors.Is(err, diam.ErrLimitReached) {
			t.Fatalf("dial: %v", err)
		}
	}
	lost := int64(rt.Stats().ObserverDrops)
	if lost <= 0 {
		t.Fatal("queue did not overflow")
	}
	for _, released := range []bool{false, true} {
		if released {
			unblock()
			waitFor(t, "observer drain", func() bool { return drops.Load() == lost })
		}
		ms := collectMetrics(t, reader)
		checkPoint(t, ms, ConnectionsActiveMetric, 1, TransportKey.String("unknown"), DirectionKey.String("unknown"), SecurityKindKey.String("unknown"))
		checkPoint(t, ms, LimitRejectionsMetric, n, ResourceKey.String("connections"), ReasonKey.String("capacity"))
		checkPoint(t, ms, ObserverDroppedMetric, lost, LayerKey.String("runtime"))
		if released {
			for _, p := range ms[ObserverDroppedMetric].Data.(metricdata.Sum[int64]).DataPoints {
				if layer, _ := p.Attributes.Value(LayerKey); layer.AsString() != "runtime" && p.Value != 0 {
					t.Errorf("duplicate drop point: %v", p)
				}
			}
			checkPoint(t, ms, ObserverFailuresMetric, 1, LayerKey.String("runtime"))
		}
	}
}

func TestInstrumentationActive(t *testing.T) {
	i, reader, _ := newScope(t)
	o := i.Observer()
	e := diam.Event{Transport: diam.TLSOverTCP, Direction: diam.DirectionInbound, Kind: diam.EventHandshakeStarted}
	o.Observe(e)
	a := []attribute.KeyValue{TransportKey.String("tls_tcp"), SecurityKindKey.String("tls")}
	checkPoint(t, collectMetrics(t, reader), HandshakesActiveMetric, 1, a...)
	e.Kind = diam.EventHandshakeCompleted
	o.Observe(e)
	e.Kind = diam.EventAccepted
	o.Observe(e)
	ms := collectMetrics(t, reader)
	checkPoint(t, ms, HandshakesActiveMetric, 0, a...)
	a = append(a, DirectionKey.String("inbound"))
	checkPoint(t, ms, ConnectionsActiveMetric, 1, a...)
	e.Kind = diam.EventClosed
	o.Observe(e)
	checkPoint(t, collectMetrics(t, reader), ConnectionsActiveMetric, 0, a...)
}

type callbackProvider struct {
	noop.MeterProvider
	meter *callbackMeter
}

func (p callbackProvider) Meter(string, ...metric.MeterOption) metric.Meter { return p.meter }

type callbackMeter struct {
	noop.Meter
	reg *testRegistration
	err error
}

func (m *callbackMeter) RegisterCallback(metric.Callback, ...metric.Observable) (metric.Registration, error) {
	return m.reg, m.err
}

type testRegistration struct {
	noop.Registration
	calls atomic.Int32
	err   error
}

func (r *testRegistration) Unregister() error { r.calls.Add(1); return r.err }

func TestInstrumentationCallbackErrors(t *testing.T) {
	registerErr, closeErr := errors.New("register"), errors.New("unregister")
	for _, err := range []error{registerErr, nil} {
		reg := &testRegistration{err: closeErr}
		provider := callbackProvider{meter: &callbackMeter{reg: reg, err: err}}
		i, got := NewInstrumentation(WithMeterProvider(provider))
		if err != nil {
			if i != nil || !errors.Is(got, registerErr) || !errors.Is(got, closeErr) {
				t.Fatalf("callback errors: %v", got)
			}
		} else {
			mustOK(t, got)
			for range 2 {
				if !errors.Is(i.Close(), closeErr) {
					t.Fatal("missing unregister error")
				}
			}
		}
		if reg.calls.Load() != 1 {
			t.Fatalf("unregistered %d times", reg.calls.Load())
		}
	}
}

func TestInstrumentationTraceOnly(t *testing.T) {
	sr, tp := newRecorder(t)
	i, err := NewInstrumentation(WithTracerProvider(tp))
	mustOK(t, err)
	defer func() { mustOK(t, i.Close()) }()
	i.Observer().Observe(diam.Event{Kind: diam.EventHandshakeFailed, Transport: diam.TLSOverTCP, Outcome: diam.OutcomeRejected, Reason: diam.ReasonIdentityMismatch, Duration: time.Millisecond})
	span := endedSpans(t, sr, 1)[0]
	if span.Status().Code != codes.Error || span.EndTime().Sub(span.StartTime()) != time.Millisecond {
		t.Fatal(span)
	}
	wantAttrs(t, span, SecurityKindKey.String("tls"), OutcomeKey.String("rejected"), attribute.String("error.type", "identity_mismatch"))
}

func TestInstrumentationTaintedActiveBreakdownFallsBackAfterDrop(t *testing.T) {
	i, reader, _ := newScope(t)
	srv := &diam.Server{}
	stopServer, err := i.RegisterServer(srv)
	mustOK(t, err)
	defer stopServer()

	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	ep, err := diam.NewTCP(diam.Address{Host: "localhost"}, diam.AllowUnprotectedDevelopment)
	mustOK(t, err)
	c, err := srv.AdoptConn(t.Context(), a, ep, diam.RoleServer)
	mustOK(t, err)
	// Simulate an accepted TCP connection followed by an observer drop while
	// authoritative Connections == 1.
	i.Observer().Observe(diam.Event{Kind: diam.EventAccepted, Transport: diam.TCP, Direction: diam.DirectionInbound})
	i.Observer().Observe(diam.Event{Kind: diam.EventObserverDropped, Layer: diam.LayerObservation, Current: 2})

	ms := collectMetrics(t, reader)
	g, ok := ms[ConnectionsActiveMetric].Data.(metricdata.Gauge[int64])
	if !ok || len(g.DataPoints) != 1 {
		t.Fatalf("expected single aggregate active series while tainted, got %+v", ms[ConnectionsActiveMetric])
	}
	checkPoint(t, ms, ConnectionsActiveMetric, 1, TransportKey.String("unknown"), DirectionKey.String("unknown"), SecurityKindKey.String("unknown"))

	c.Close()
	_ = b.Close()
	waitFor(t, "connections zero", func() bool { return srv.Stats().Connections == 0 })
	// Once authoritative total reaches 0, taint clears and subsequent clean events export breakdowns again.
	ms = collectMetrics(t, reader)
	checkPoint(t, ms, ConnectionsActiveMetric, 0, TransportKey.String("unknown"), DirectionKey.String("unknown"), SecurityKindKey.String("unknown"))
	a2, b2 := net.Pipe()
	defer func() { _ = a2.Close(); _ = b2.Close() }()
	c2, err := srv.AdoptConn(t.Context(), a2, ep, diam.RoleClient)
	mustOK(t, err)
	defer c2.Close()
	i.Observer().Observe(diam.Event{Kind: diam.EventDialCompleted, Transport: diam.TLSOverTCP, Direction: diam.DirectionOutbound, Outcome: diam.OutcomeSuccess, Security: diam.SecuritySummary{Kind: diam.SecurityTLS}})
	ms = collectMetrics(t, reader)
	checkPoint(t, ms, ConnectionsActiveMetric, 1, TransportKey.String("tls_tcp"), DirectionKey.String("outbound"), SecurityKindKey.String("tls"))
}

func TestInstrumentationDropIsolation(t *testing.T) {
	i, _, _ := newScope(t)
	obs := i.Observer()
	scrape := func(accepted, hits uint64) snapshot {
		s := newSnapshot()
		s.observer("runtime", 1, 0)
		s.total(ConnectionsOpenedMetric, "accept", accepted, TransportKey.String("unknown"))
		s.total(DuplicateOperationsMetric, "hit", hits, OutcomeKey.String("hit"))
		i.metrics.merge(&s)
		for name, want := range map[string]int64{ConnectionsOpenedMetric: int64(accepted), DuplicateOperationsMetric: int64(hits), ObserverDroppedMetric: 1} {
			var sum int64
			for k, p := range s.points {
				if k.name == name {
					sum += p.value
				}
			}
			if sum != want {
				t.Fatalf("%s = %d, want %d", name, sum, want)
			}
		}
		return s
	}
	// A runtime drop identifies neither a server accept nor a duplicate hit.
	obs.Observe(diam.Event{Kind: diam.EventObserverDropped, Layer: diam.LayerObservation, Current: 1})
	scrape(1, 1)
	obs.Observe(diam.Event{Kind: diam.EventAccepted, Transport: diam.TCP})
	obs.Observe(diam.Event{Kind: diam.EventDuplicateHit})
	scrape(1, 1)
	obs.Observe(diam.Event{Kind: diam.EventAccepted, Transport: diam.TLSOverTCP})
	s := scrape(2, 2)
	attrs := attribute.NewSet(TransportKey.String("tls_tcp"), DirectionKey.String("inbound"), SecurityKindKey.String("tls"))
	if s.points[series{ConnectionsOpenedMetric, attrs.Equivalent()}].value != 1 {
		t.Fatal("clean interval lost its event breakdown")
	}
	scrape(2, 2)
}

func TestInstrumentationPeerMetrics(t *testing.T) {
	i, _, _ := newScope(t)
	s := newSnapshot()
	s.peerMetrics(peer.MetricsSnapshot{
		Stats: peer.ManagerStats{
			PolicyExcludedPeers: 2, RecoveringPeers: 3, PendingAttempts: 4,
			RetryQueueDepth: 5, RetryQueueRejections: 6, CallbackDrops: 7,
			Duplicates: peer.DuplicateStats{
				Entries: 6, InFlight: 1, Replayable: 2, Tombstones: 3,
				Hits: 1, Misses: 2, AdmissionRejections: 3, WaiterRejections: 4,
				Expirations: 5, AnswerEvictions: 6, Evictions: 11,
				Replays: 7, ReplayFailures: 8,
			},
		},
		PeerCounts: map[peer.PeerMetricBucket]int{{State: peer.IOpen, Transport: diam.TLSOverTCP, SecurityKind: diam.SecurityTLS, Dynamic: true}: 9},
	})
	i.Observer().Observe(diam.Event{Kind: diam.EventDuplicateEvicted})
	i.metrics.merge(&s)
	check := func(name string, want int64, labels ...attribute.KeyValue) {
		t.Helper()
		attrs := attribute.NewSet(labels...)
		got, ok := s.points[series{name, attrs.Equivalent()}]
		if !ok || got.value != want || i.metrics.observable[name] == nil {
			t.Errorf("%s %v = %d, want %d", name, labels, got.value, want)
		}
	}
	check(PeerPolicyExcludedMetric, 2)
	check(PeerRecoveringMetric, 3)
	check(PeerPendingAttemptsMetric, 4)
	check(QueueDepthMetric, 5, LayerKey.String("peer"), QueueKey.String("retry"))
	check(PeerRetryRejectionsMetric, 6)
	check(PeerCallbackDropsMetric, 7)
	check(PeerCountMetric, 9, StateKey.String("open"), TransportKey.String("tls_tcp"), SecurityKindKey.String("tls"), DynamicKey.Bool(true))
	for j, state := range []string{"in_flight", "replayable", "tombstone"} {
		check(DuplicateEntriesMetric, int64(j+1), StateKey.String(state))
	}
	for j, op := range []string{"hit", "miss", "admission_rejected", "waiter_rejected", "expired", "answer_evicted", "replay", "replay_failed"} {
		check(DuplicateOperationsMetric, int64(j+1), OutcomeKey.String(op))
	}
	for k, v := range s.points {
		if k.name == DuplicateOperationsMetric {
			if op, _ := v.attrs.Value(OutcomeKey); op.AsString() == "evicted" {
				t.Fatal("conflated eviction counted again")
			}
		}
	}
}

func TestInstrumentationSharedObserver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i, reader, sr := newScope(t)
		rt, err := diam.NewRuntime(diam.ServerLimits{}, diam.Timeouts{})
		mustOK(t, err)
		defer rt.Close()
		rt.Observer = i.Observer()
		s := &diam.Server{Runtime: rt, Observer: i.Observer()}
		defer func() { _ = s.Close() }()
		a, b := net.Pipe()
		defer func() { _ = b.Close() }()
		c, err := s.DialWithContext(t.Context(), func(context.Context) (net.Conn, error) { return a, nil })
		mustOK(t, err)
		defer c.Close()
		synctest.Wait()
		if spans := sr.Ended(); len(spans) != 1 || spans[0].Name() != "diameter.transport.dial" {
			t.Fatalf("dial spans = %d", len(spans))
		}
		checkPoint(t, collectMetrics(t, reader), ConnectionsOpenedMetric, 1, TransportKey.String("tcp"), DirectionKey.String("outbound"), SecurityKindKey.String("none"))
	})
}

func TestInstrumentationUnregister(t *testing.T) {
	i, reader, _ := newScope(t)
	rt, err := diam.NewRuntime(diam.ServerLimits{MaxConnections: 1, SaturationPolicy: diam.RejectImmediately}, diam.Timeouts{})
	mustOK(t, err)
	defer rt.Close()
	s := &diam.Server{Runtime: rt}
	defer func() { _ = s.Close() }()
	stopServer, err := i.RegisterServer(s)
	mustOK(t, err)
	stopRuntime, err := i.RegisterRuntime(rt)
	mustOK(t, err)
	ep, err := diam.NewTCP(diam.Address{Host: "localhost"}, diam.AllowUnprotectedDevelopment)
	mustOK(t, err)
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	c, err := s.AdoptConn(t.Context(), a, ep, diam.RoleServer)
	mustOK(t, err)
	defer c.Close()
	active := []attribute.KeyValue{TransportKey.String("unknown"), DirectionKey.String("unknown"), SecurityKindKey.String("unknown")}
	checkPoint(t, collectMetrics(t, reader), ConnectionsActiveMetric, 1, active...)
	// Detach before the next collection to exercise the final snapshot.
	x, y := net.Pipe()
	defer func() { _ = y.Close() }()
	if _, err = s.AdoptConn(t.Context(), x, ep, diam.RoleServer); !errors.Is(err, diam.ErrLimitReached) {
		t.Fatalf("second adoption: %v", err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(stopRuntime)
		wg.Go(stopServer)
	}
	wg.Wait()
	i.Observer().Observe(diam.Event{Kind: diam.EventAccepted, Transport: diam.TCP})
	check := func(wantActive int64) {
		t.Helper()
		ms := collectMetrics(t, reader)
		checkPoint(t, ms, ConnectionsActiveMetric, wantActive, active...)
		checkPoint(t, ms, LimitRejectionsMetric, 1, ResourceKey.String("connections"), ReasonKey.String("capacity"))
		checkPoint(t, ms, ConnectionsOpenedMetric, 1, TransportKey.String("unknown"), DirectionKey.String("inbound"), SecurityKindKey.String("unknown"))
		if wantActive == 0 && ms[HandlersActiveMetric].Name != "" {
			t.Fatal("detached work gauges still visible")
		}
	}
	check(0)
	again, err := i.RegisterServer(s)
	mustOK(t, err)
	stopServer()
	check(1)
	again()
	check(0)
}

func TestStateMachineCapabilitiesSpanDuration(t *testing.T) {
	i, _, sr := newScope(t)
	d := newTestDictionary(nasreq.Dictionary())
	state, err := sm.New(&sm.Settings{
		Dict: d, OriginHost: "server.example.net", OriginRealm: "example.net", ProductName: "server",
		HostIPAddresses:   []datatype.Address{datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1"))},
		AcctApplicationID: []*diam.AVP{diam.NewAVP(avp.AcctApplicationID, avp.Mbit, 0, datatype.Unsigned32(1))},
	})
	mustOK(t, err)
	srv := &diam.Server{Handler: state, Dict: d, Observer: i.Observer()}
	defer func() { _ = srv.Close() }()
	ep, err := diam.NewTCP(diam.Address{Host: "localhost"}, diam.AllowUnprotectedDevelopment)
	mustOK(t, err)
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	mustOK(t, b.SetDeadline(time.Now().Add(5*time.Second)))
	c, err := srv.AdoptConn(t.Context(), a, ep, diam.RoleServer)
	mustOK(t, err)
	defer c.Close()
	_, err = sendCER(b, d)
	mustOK(t, err)
	cea, err := diam.ReadMessage(b, d)
	mustOK(t, err)
	if _, code, ok := result(cea); !ok || code != diam.Success {
		t.Fatalf("unexpected capabilities result %d", code)
	}
	waitFor(t, "capabilities span", func() bool { return len(sr.Ended()) > 0 })
	span := sr.Ended()[0]
	if span.Name() != "diameter.capabilities.exchange" || !span.EndTime().After(span.StartTime()) {
		t.Fatalf("%s duration = %v", span.Name(), span.EndTime().Sub(span.StartTime()))
	}
}

func TestInstrumentationCloseSkipsMerge(t *testing.T) {
	i, _, _ := newScope(t)
	srv := &diam.Server{}
	_, err := i.RegisterServer(srv)
	mustOK(t, err)
	// Deliver an event that will remain pending when Close runs.
	i.Observer().Observe(diam.Event{Kind: diam.EventAccepted, Transport: diam.TCP, Direction: diam.DirectionInbound})
	mustOK(t, i.Close())
	// A snapshot racing Close must return empty without merging delayed pending events.
	s, err := i.snapshot(t.Context())
	mustOK(t, err)
	if len(s.points) != 0 {
		t.Fatalf("closed snapshot published points: %+v", s.points)
	}
}

func TestNegotiatedStreamCountsWithoutLiveGeneration(t *testing.T) {
	i, reader, _ := newScope(t)
	obs := i.Observer()
	for _, kind := range []diam.EventKind{diam.EventAssociationEstablished, diam.EventStreamCountChanged} {
		obs.Observe(diam.Event{Kind: kind, Transport: diam.SCTP, ConnectionID: 123, Generation: 1, Streams: diam.StreamInfo{Inbound: 8, Outbound: 2}})
	}
	metrics := collectMetrics(t, reader)
	data, ok := metrics["diameter.sctp.streams.negotiated"].Data.(metricdata.Histogram[int64])
	if !ok || len(data.DataPoints) != 2 {
		t.Fatalf("stream histogram: %v", data)
	}
	want := map[string]int64{"inbound": 16, "outbound": 4}
	for _, dp := range data.DataPoints {
		d, _ := dp.Attributes.Value(DirectionKey)
		if dp.Count != 2 || dp.Sum != want[d.AsString()] {
			t.Fatalf("stream counts: %v", dp)
		}
		delete(want, d.AsString())
	}
	if len(want) != 0 {
		t.Fatalf("missing directions %v", want)
	}
}
