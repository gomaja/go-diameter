package oteldiam

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"
	"github.com/gomaja/go-diameter/diam/peer"
	"github.com/gomaja/go-diameter/diam/sm"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
)

func newMetricRecorder(t *testing.T) (*sdkmetric.ManualReader, *sdkmetric.MeterProvider) {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() {
		if err := mp.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return reader, mp
}

func collectMetrics(t *testing.T, reader *sdkmetric.ManualReader) map[string]metricdata.Metrics {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	out := make(map[string]metricdata.Metrics)
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			out[m.Name] = m
		}
	}
	return out
}

func assertNoHighCardinalityMetricLabels(t *testing.T, set attribute.Set) {
	t.Helper()
	forbidden := []attribute.Key{
		HopByHopIDKey,
		EndToEndIDKey,
		semconv.NetworkPeerAddressKey,
		semconv.NetworkPeerPortKey,
		attribute.Key("diameter.session_id"),
	}
	for _, k := range forbidden {
		if set.HasValue(k) {
			t.Fatalf("high-cardinality key %q leaked into metric attributes: %v", k, set.ToSlice())
		}
	}
}

func TestTracerUsesPinnedDictionarySnapshot(t *testing.T) {
	d := newTestDictionary(dict.Base())
	req := diam.NewMessage(7799, diam.RequestFlag|diam.ProxiableFlag, 4, 11, 22, d)
	wire, err := req.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	// Decode BEFORE adding command 7799, so msg.DictionarySnapshot() does not know 7799.
	decoded, err := diam.ReadMessage(strings.NewReader(string(wire)), d)
	if err != nil {
		t.Fatal(err)
	}
	// Mutate live parser AFTER decoding.
	if err := d.Load(strings.NewReader(`<diameter>
		<application id="4" type="auth" name="LateApp">
			<command name="Late-Added" short="LA" code="7799">
				<request proxiable="true"/>
				<answer proxiable="true"/>
			</command>
		</application>
	</diameter>`)); err != nil {
		t.Fatal(err)
	}

	sr, tp := newRecorder(t)
	NewTracer(diam.HandlerFunc(func(diam.Conn, *diam.Message) {}), WithTracerProvider(tp)).ServeDIAM(nil, decoded)
	span := endedSpans(t, sr, 1)[0]
	if span.Name() != "Unknown-Request" {
		t.Fatalf("span name = %q, want Unknown-Request from pinned DictionarySnapshot (not mutated live parser)", span.Name())
	}
	noAttrs(t, span, CommandNameKey)
}

func TestTracerWrapHandlerUnderPeerManagerTracesFullExecutionAndPanics(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	sr, tp := newRecorder(t)
	reader, mp := newMetricRecorder(t)
	logs, lp := newLogRecorder(t)

	tr := NewTracer(nil,
		WithTracerProvider(tp),
		WithMeterProvider(mp),
		WithLoggerProvider(lp),
		WithRecordAnswerWrite(true),
	)

	srvSettings := sm.Settings{
		OriginHost:        "server.example.net",
		OriginRealm:       "example.net",
		VendorID:          1,
		ProductName:       "oteldiam-test",
		Dict:              testDict,
		AuthApplicationID: []*diam.AVP{diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4))},
	}
	srvMgr, err := peer.New(peer.Config{
		Settings: srvSettings,
		Timers:   peer.Timers{Closing: 200 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srvMgr.AddPeer(peer.PeerConfig{Host: "client.example.net", NoAutoReconnect: true}); err != nil {
		t.Fatal(err)
	}

	var mode atomic.Int32 // 0=2001+sleep, 1=5012, 2=panic
	var sawUnwrap atomic.Bool
	srvMgr.HandleIdx(diam.CommandIndex{AppID: 4, Code: diam.ReAuth, Request: true}, tr.WrapHandler(diam.HandlerFunc(func(c diam.Conn, req *diam.Message) {
		if _, ok := diam.ConnAs[diam.CloseNotifier](c); ok {
			sawUnwrap.Store(true)
		}
		switch mode.Load() {
		case 0:
			time.Sleep(25 * time.Millisecond)
			ans := req.Answer(diam.Success)
			ans.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("server.example.net")))
			ans.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
			_, _ = ans.WriteTo(c)
		case 1:
			ans := req.Answer(diam.UnableToComply)
			ans.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("server.example.net")))
			ans.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
			_, _ = ans.WriteTo(c)
		case 2:
			panic("async handler boom")
		}
	})))

	ln := testListener(t)
	srv := &diam.Server{Dict: testDict}
	if err := srvMgr.BindServer(srv); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srvMgr.Close(ctx, sm.DisconnectRebooting)
		_ = srv.Shutdown(ctx)
	})

	cliSettings := sm.Settings{
		OriginHost:        "client.example.net",
		OriginRealm:       "example.net",
		VendorID:          1,
		ProductName:       "oteldiam-test",
		Dict:              testDict,
		AuthApplicationID: []*diam.AVP{diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4))},
	}
	cliMgr, err := peer.New(peer.Config{
		Dial:     peerDial(ln),
		Settings: cliSettings,
		Timers:   peer.Timers{Request: 2 * time.Second, Closing: 200 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cliMgr.AddPeer(peer.PeerConfig{
		Host:            "server.example.net",
		Endpoints:       []peer.Endpoint{{Network: "tcp", Address: ln.Addr().String()}},
		NoAutoReconnect: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := cliMgr.SetRoutes([]peer.Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"server.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	if err := cliMgr.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = cliMgr.Close(ctx, sm.DisconnectRebooting)
	})
	deadline := time.Now().Add(2 * time.Second)
	for !cliMgr.HasRoute("example.net", 4) {
		if time.Now().After(deadline) {
			t.Fatal("client route did not become eligible")
		}
		time.Sleep(time.Millisecond)
	}

	makeRAR := func(sess string) *diam.Message {
		req := diam.NewRequest(diam.ReAuth, 4, testDict)
		req.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sess)))
		req.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("client.example.net")))
		req.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		req.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		req.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
		req.AddAVP(diam.NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(0)))
		return req
	}

	// 1. Async 2001 handler: span MUST last >= 25ms and record Result-Code 2001.
	ans, err := cliMgr.Send(context.Background(), makeRAR("s1"))
	if err != nil || ans == nil {
		t.Fatalf("Send 1: ans=%v err=%v", ans, err)
	}
	if !sawUnwrap.Load() {
		t.Fatal("observingConn hid CloseNotifier through ConnAs/Unwrap")
	}

	// 2. Async 5012 handler: SERVER span MUST record Result-Code 5012 and Error status.
	mode.Store(1)
	if _, err := cliMgr.Send(context.Background(), makeRAR("s2")); err != nil {
		t.Fatalf("Send 2: %v", err)
	}

	// 3. Async panicking handler: Tracer MUST capture panic + emit exception log
	// before peer.Manager recovers it, and Manager stays healthy.
	mode.Store(2)
	panicCtx, panicCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer panicCancel()
	_, _ = cliMgr.Send(panicCtx, makeRAR("s3"))

	// Match async spans by recorded attributes rather than assuming execution order.
	spans := endedSpans(t, sr, 3)
	var found2001, found5012, foundPanic bool
	for _, s := range spans {
		a := attrs(s)
		if rc, ok := a[ResultCodeKey]; ok && rc.AsInt64() == diam.Success {
			found2001 = true
			if dur := s.EndTime().Sub(s.StartTime()); dur < 20*time.Millisecond {
				t.Fatalf("async manager handler span ended too early: %v, want >= 20ms", dur)
			}
			if s.Status().Code != codes.Unset {
				t.Fatalf("2001 span status = %+v", s.Status())
			}
		} else if rc, ok := a[ResultCodeKey]; ok && rc.AsInt64() == diam.UnableToComply {
			found5012 = true
			wantAttrs(t, s, semconv.ErrorTypeKey.String("5012"))
			if s.Status().Code != codes.Error {
				t.Fatalf("5012 span status = %+v, want Error", s.Status())
			}
		} else if et, ok := a[semconv.ErrorTypeKey]; ok && et.AsString() == "string" {
			foundPanic = true
			if s.Status().Code != codes.Error || s.Status().Description != "async handler boom" {
				t.Fatalf("panic span status = %+v", s.Status())
			}
		}
	}
	if !found2001 || !found5012 || !foundPanic {
		t.Fatalf("missing expected async spans: 2001=%v 5012=%v panic=%v", found2001, found5012, foundPanic)
	}
	if n := len(logs.Records()); n != 1 {
		t.Fatalf("exception log records = %d, want 1", n)
	}

	// Verify server metrics (both counter and histogram) exist and contain ZERO high-cardinality labels.
	metrics := collectMetrics(t, reader)
	reqMetric, ok := metrics[ServerRequestsMetric]
	if !ok {
		t.Fatalf("missing %s metric", ServerRequestsMetric)
	}
	sum, ok := reqMetric.Data.(metricdata.Sum[int64])
	if !ok {
		t.Fatalf("unexpected metric data type %T", reqMetric.Data)
	}
	var total int64
	for _, dp := range sum.DataPoints {
		assertNoHighCardinalityMetricLabels(t, dp.Attributes)
		total += dp.Value
	}
	if total != 3 {
		t.Fatalf("server request count = %d, want 3", total)
	}
	durMetric, ok := metrics[ServerRequestDurationMetric]
	if !ok {
		t.Fatalf("missing %s metric", ServerRequestDurationMetric)
	}
	hist, ok := durMetric.Data.(metricdata.Histogram[float64])
	if !ok || len(hist.DataPoints) == 0 {
		t.Fatalf("unexpected server duration metric data: %T (%d points)", durMetric.Data, len(hist.DataPoints))
	}
	for _, dp := range hist.DataPoints {
		assertNoHighCardinalityMetricLabels(t, dp.Attributes)
	}
}

func TestTracerSendMetricsPropagationAndProtocolErrors(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	sr, tp := newRecorder(t)
	reader, mp := newMetricRecorder(t)

	// Carry W3C traceparent via Proxy-State in Proxy-Info for testing extract/inject hooks.
	prop := propagation.TraceContext{}
	inject := func(ctx context.Context, m *diam.Message) error {
		carrier := propagation.MapCarrier{}
		prop.Inject(ctx, carrier)
		if tpVal := carrier.Get("traceparent"); tpVal != "" {
			m.AddAVP(diam.NewAVP(avp.ProxyInfo, avp.Mbit, 0, &diam.GroupedAVP{
				AVP: []*diam.AVP{
					diam.NewAVP(avp.ProxyHost, avp.Mbit, 0, datatype.DiameterIdentity("client.example.net")),
					diam.NewAVP(avp.ProxyState, avp.Mbit, 0, datatype.OctetString(tpVal)),
				},
			}))
		}
		return nil
	}
	extract := func(ctx context.Context, m *diam.Message) context.Context {
		avps := m.FindAVPsWithPath(diam.AVPRef{Code: avp.ProxyInfo}, diam.AVPRef{Code: avp.ProxyState})
		if len(avps) == 0 {
			return ctx
		}
		if raw, ok := avps[0].Data.(datatype.OctetString); ok {
			return prop.Extract(ctx, propagation.MapCarrier{"traceparent": string(raw)})
		}
		return ctx
	}

	tr := NewTracer(nil,
		WithTracerProvider(tp),
		WithMeterProvider(mp),
		WithExtract(extract),
		WithInject(inject),
		WithRecordAnswerWrite(true),
	)

	var protoErrCalled atomic.Int32
	srvSettings := sm.Settings{
		OriginHost:        "server.example.net",
		OriginRealm:       "example.net",
		VendorID:          1,
		ProductName:       "oteldiam-test",
		Dict:              testDict,
		AuthApplicationID: []*diam.AVP{diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4))},
		OnProtocolError: tr.ProtocolErrorObserver(func(diam.ProtocolErrorEvent) {
			protoErrCalled.Add(1)
		}),
	}
	srvMgr, err := peer.New(peer.Config{
		Settings: srvSettings,
		Timers:   peer.Timers{Closing: 200 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srvMgr.AddPeer(peer.PeerConfig{Host: "client.example.net", NoAutoReconnect: true}); err != nil {
		t.Fatal(err)
	}
	var failAns atomic.Bool
	timedOutID := make(chan uint32, 1)
	srvMgr.HandleIdx(diam.CommandIndex{AppID: 4, Code: diam.ReAuth, Request: true}, tr.WrapHandler(diam.HandlerFunc(func(c diam.Conn, req *diam.Message) {
		if sid := req.FindAVPsWithPath(diam.AVPRef{Code: avp.SessionID}); len(sid) == 1 && sid[0].Data == datatype.UTF8String("timeout-4") {
			timedOutID <- req.Header.EndToEndID
			return
		}
		code := uint32(diam.Success)
		if failAns.Load() {
			code = diam.UnableToComply
		}
		ans := req.Answer(code)
		ans.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("server.example.net")))
		ans.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		_, _ = ans.WriteTo(c)
	})))

	ln := testListener(t)
	srv := &diam.Server{Dict: testDict}
	if err := srvMgr.BindServer(srv); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srvMgr.Close(ctx, sm.DisconnectRebooting)
		_ = srv.Shutdown(ctx)
	})

	cliSettings := sm.Settings{
		OriginHost:        "client.example.net",
		OriginRealm:       "example.net",
		VendorID:          1,
		ProductName:       "oteldiam-test",
		Dict:              testDict,
		AuthApplicationID: []*diam.AVP{diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4))},
	}
	cliMgr, err := peer.New(peer.Config{
		Dial:     peerDial(ln),
		Settings: cliSettings,
		Timers:   peer.Timers{Request: 2 * time.Second, Closing: 200 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cliMgr.AddPeer(peer.PeerConfig{
		Host:            "server.example.net",
		Endpoints:       []peer.Endpoint{{Network: "tcp", Address: ln.Addr().String()}},
		NoAutoReconnect: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := cliMgr.SetRoutes([]peer.Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"server.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	if err := cliMgr.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = cliMgr.Close(ctx, sm.DisconnectRebooting)
	})
	deadline := time.Now().Add(2 * time.Second)
	for !cliMgr.HasRoute("example.net", 4) {
		if time.Now().After(deadline) {
			t.Fatal("client route did not become eligible")
		}
		time.Sleep(time.Millisecond)
	}

	makeReq := func(realm, sess string) *diam.Message {
		req := diam.NewRequest(diam.ReAuth, 4, testDict)
		req.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sess)))
		req.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("client.example.net")))
		req.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		req.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(realm)))
		req.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
		req.AddAVP(diam.NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(0)))
		return req
	}

	// 1. Successful Send with end-to-end W3C trace propagation.
	if _, err := tr.Send(context.Background(), cliMgr, makeReq("example.net", "ok-1")); err != nil {
		t.Fatalf("Send ok: %v", err)
	}
	// 2. Diameter 5012 failure answer.
	failAns.Store(true)
	if _, err := tr.Send(context.Background(), cliMgr, makeReq("example.net", "err-2")); err != nil {
		t.Fatalf("Send 5012: %v", err)
	}
	// 3. Transport/routing error (ErrNoRoute).
	if _, err := tr.Send(context.Background(), cliMgr, makeReq("unrouted.example", "noroute-3")); !errors.Is(err, peer.ErrNoRoute) {
		t.Fatalf("Send unrouted err = %v, want ErrNoRoute", err)
	}

	// 4. Trigger ProtocolErrorObserver directly to verify protocol error counter.
	obs := tr.ProtocolErrorObserver(func(diam.ProtocolErrorEvent) { protoErrCalled.Add(1) })
	obs(diam.ProtocolErrorEvent{
		Err:       diam.NewProtocolError(diam.ProtocolUnsupportedCommand, diam.CommandUnsupported),
		ReplyCode: diam.CommandUnsupported,
		Message:   diam.ProtocolMessageMetadata{HasHeader: true, Header: diam.Header{ApplicationID: 4, CommandCode: 999}},
	})
	if protoErrCalled.Load() != 1 {
		t.Fatalf("ProtocolErrorObserver next calls = %d, want 1", protoErrCalled.Load())
	}

	// Expect 5 spans total: 2 server spans + 3 client spans.
	spans := endedSpans(t, sr, 5)
	var clientOK, serverOK, client5012, clientNoRoute trace.SpanContext
	var foundClientOK, foundServerOK, foundClient5012, foundNoRoute bool
	for _, s := range spans {
		a := attrs(s)
		switch s.SpanKind() {
		case trace.SpanKindClient:
			if v, ok := a[ResultCodeKey]; ok && v.AsInt64() == diam.Success {
				clientOK = s.SpanContext()
				foundClientOK = true
			} else if v, ok := a[ResultCodeKey]; ok && v.AsInt64() == diam.UnableToComply {
				client5012 = s.SpanContext()
				foundClient5012 = true
				if s.Status().Code != codes.Error {
					t.Fatalf("client 5012 span status = %+v, want Error", s.Status())
				}
			} else if s.Status().Code == codes.Error {
				clientNoRoute = s.SpanContext()
				foundNoRoute = true
			}
		case trace.SpanKindServer:
			if v, ok := a[ResultCodeKey]; ok && v.AsInt64() == diam.Success {
				serverOK = s.SpanContext()
				foundServerOK = true
				if s.Parent().TraceID() != clientOK.TraceID() && foundClientOK {
					t.Fatalf("propagated server span TraceID=%s != client TraceID=%s", s.Parent().TraceID(), clientOK.TraceID())
				}
			}
		}
	}
	if !foundClientOK || !foundServerOK || !foundClient5012 || !foundNoRoute {
		t.Fatalf("missing expected spans: clientOK=%v serverOK=%v client5012=%v noRoute=%v", foundClientOK, foundServerOK, foundClient5012, foundNoRoute)
	}
	_ = client5012
	_ = clientNoRoute
	// Verify serverOK parent actually matched clientOK (independent of span order).
	for _, s := range spans {
		if s.SpanContext().SpanID() == serverOK.SpanID() {
			if s.Parent().TraceID() != clientOK.TraceID() || s.Parent().SpanID() != clientOK.SpanID() {
				t.Fatalf("propagation failed: server parent=%+v, want client=%+v", s.Parent(), clientOK)
			}
		}
	}

	// Verify client and protocol error metrics with zero high-cardinality labels.
	metrics := collectMetrics(t, reader)
	for _, name := range []string{ClientRequestsMetric, ClientRequestDurationMetric, ProtocolErrorsMetric} {
		m, ok := metrics[name]
		if !ok {
			t.Fatalf("missing metric %s", name)
		}
		switch data := m.Data.(type) {
		case metricdata.Sum[int64]:
			for _, dp := range data.DataPoints {
				assertNoHighCardinalityMetricLabels(t, dp.Attributes)
			}
		case metricdata.Histogram[float64]:
			for _, dp := range data.DataPoints {
				assertNoHighCardinalityMetricLabels(t, dp.Attributes)
			}
		}
	}
	t.Run("transmitted request timeout", func(t *testing.T) {
		req := makeReq("example.net", "timeout-4")
		req.Header.EndToEndID = 0
		if _, err := tr.Send(t.Context(), cliMgr, req); !errors.Is(err, peer.ErrRequestTimeout) {
			t.Fatalf("timeout: %v", err)
		}
		var transmitted uint32
		select {
		case transmitted = <-timedOutID:
		default:
			t.Fatal("peer never received the request")
		}
		if req.Header.EndToEndID != 0 || transmitted == 0 {
			t.Fatal("expected a private identifier")
		}
		for _, s := range endedSpans(t, sr, 7)[5:] {
			if s.SpanKind() == trace.SpanKindClient {
				wantAttrs(t, s, EndToEndIDKey.Int64(int64(transmitted)))
				return
			}
		}
		t.Fatal("missing client span")
	})
}

type senderFunc func(context.Context, *diam.Message) (*diam.Message, error)

func (f senderFunc) Send(ctx context.Context, req *diam.Message) (*diam.Message, error) {
	return f(ctx, req)
}

type customErrorType string

func (e customErrorType) Error() string     { return string(e) }
func (e customErrorType) ErrorType() string { return string(e) }

func TestTracerSendDefensiveCloneInjectErrorPanicAndEndToEndID(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	sr, tp := newRecorder(t)
	reader, mp := newMetricRecorder(t)
	logs, lp := newLogRecorder(t)

	var failInject atomic.Bool
	tr := NewTracer(nil,
		WithTracerProvider(tp),
		WithMeterProvider(mp),
		WithLoggerProvider(lp),
		WithInject(func(_ context.Context, m *diam.Message) error {
			if failInject.Load() {
				return errors.New("inject failed")
			}
			m.AddAVP(diam.NewAVP(avp.ProxyInfo, avp.Mbit, 0, &diam.GroupedAVP{
				AVP: []*diam.AVP{
					diam.NewAVP(avp.ProxyHost, avp.Mbit, 0, datatype.DiameterIdentity("client.example.net")),
					diam.NewAVP(avp.ProxyState, avp.Mbit, 0, datatype.OctetString("injected")),
				},
			}))
			return nil
		}),
	)

	// Nil sender must fail cleanly without panicking.
	if _, err := tr.Send(context.Background(), nil, diam.NewRequest(diam.ReAuth, 4, testDict)); err == nil {
		t.Fatal("Send with nil sender succeeded")
	}

	orig := diam.NewRequest(diam.ReAuth, 4, testDict)
	orig.Header.EndToEndID = 111
	orig.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("immutable-req")))
	orig.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("client.example.net")))
	orig.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	origAVPCount := len(orig.AVP)
	origLen := orig.Header.MessageLength

	// 1. Concurrent sends sharing orig must NEVER race or mutate orig, AND returned
	// answer's allocated EndToEndID (99999) must appear on the CLIENT span!
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ans, err := tr.Send(context.Background(), senderFunc(func(_ context.Context, r *diam.Message) (*diam.Message, error) {
				if len(r.AVP) != origAVPCount+1 {
					return nil, fmt.Errorf("injected AVP missing on cloned req: got %d", len(r.AVP))
				}
				a := r.Answer(diam.Success)
				a.Header.EndToEndID = 99999
				return a, nil
			}), orig)
			if err != nil || ans == nil {
				errs <- fmt.Errorf("concurrent Send: ans=%v err=%v", ans, err)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if len(orig.AVP) != origAVPCount || orig.Header.MessageLength != origLen {
		t.Fatalf("caller request mutated by Send: AVPs=%d (want %d) len=%d (want %d)", len(orig.AVP), origAVPCount, orig.Header.MessageLength, origLen)
	}

	// 2. Injection error aborts send without invoking sender.
	failInject.Store(true)
	var called atomic.Bool
	if _, err := tr.Send(context.Background(), senderFunc(func(context.Context, *diam.Message) (*diam.Message, error) {
		called.Store(true)
		return nil, nil
	}), orig); err == nil || called.Load() {
		t.Fatalf("inject error did not abort send: err=%v called=%v", err, called.Load())
	}
	failInject.Store(false)

	// 3. Custom sender returning (nil, nil) records empty_response error on span & metrics.
	if ans, err := tr.Send(context.Background(), senderFunc(func(context.Context, *diam.Message) (*diam.Message, error) {
		return nil, nil
	}), orig); ans != nil || err != nil {
		t.Fatalf("(nil, nil) sender returned (%v, %v)", ans, err)
	}

	// 4. Sender panic ends span with Error, emits exception log, and re-panics unchanged.
	var panicked any
	func() {
		defer func() { panicked = recover() }()
		_, _ = tr.Send(context.Background(), senderFunc(func(context.Context, *diam.Message) (*diam.Message, error) {
			panic("sender boom")
		}), orig)
	}()
	if panicked != "sender boom" {
		t.Fatalf("recovered panic = %v, want sender boom", panicked)
	}

	spans := endedSpans(t, sr, 11) // 8 concurrent + 1 inject err + 1 empty + 1 panic
	var sawAllocatedE2E, sawEmptyResp, sawPanic bool
	for _, s := range spans {
		a := attrs(s)
		if v, ok := a[EndToEndIDKey]; ok && v.AsInt64() == 99999 {
			sawAllocatedE2E = true
		}
		if v, ok := a[semconv.ErrorTypeKey]; ok && v.AsString() == "empty_response" && s.Status().Code == codes.Error {
			sawEmptyResp = true
		}
		if s.Status().Description == "sender boom" && s.Status().Code == codes.Error {
			sawPanic = true
		}
	}
	if !sawAllocatedE2E || !sawEmptyResp || !sawPanic {
		t.Fatalf("missing Send span checks: allocatedE2E=%v emptyResp=%v panic=%v", sawAllocatedE2E, sawEmptyResp, sawPanic)
	}
	if len(logs.Records()) != 1 {
		t.Fatalf("Send panic exception log count = %d, want 1", len(logs.Records()))
	}
	if metrics := collectMetrics(t, reader); metrics[ClientRequestsMetric].Name == "" {
		t.Fatal("missing client request metrics")
	}
}

func TestTracerBoundedMetricCardinalityAndProtocolErrorKinds(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	_, tp := newRecorder(t)
	reader, mp := newMetricRecorder(t)

	tr := NewTracer(diam.HandlerFunc(func(diam.Conn, *diam.Message) {}),
		WithTracerProvider(tp),
		WithMeterProvider(mp),
	)

	// Feed 500 distinct unknown commands, app IDs, non-standard result codes,
	// experimental result codes, and unique ErrorType() errors across all 5 instruments.
	obs := tr.ProtocolErrorObserver(nil)
	for i := uint32(0); i < 500; i++ {
		// Inbound unknown answer with arbitrary non-standard Result-Code.
		ans := diam.NewMessage(10000+i, 0, 50000+i, i+1, i+1000, testDict)
		ans.AddAVP(diam.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(5500+i)))
		tr.ServeDIAM(nil, ans)

		// Outbound unknown request failing with unique custom ErrorType().
		req := diam.NewMessage(20000+i, diam.RequestFlag, 60000+i, i+1, i+2000, testDict)
		_, _ = tr.Send(context.Background(), senderFunc(func(context.Context, *diam.Message) (*diam.Message, error) {
			return nil, customErrorType(fmt.Sprintf("err-uuid-%d", i))
		}), req)

		// Protocol error with unknown header and unique reply code.
		obs(diam.ProtocolErrorEvent{
			Err:       diam.NewProtocolError(diam.ProtocolUnsupportedCommand, 3900+i),
			ReplyCode: 3900 + i,
			Message:   diam.ProtocolMessageMetadata{HasHeader: true, Header: diam.Header{ApplicationID: 70000 + i, CommandCode: 30000 + i}},
		})

		// Known base command (CapabilitiesExchange=257) paired with 500 varying
		// unknown application IDs: FindCommand falls back to app 0 for span naming,
		// but metrics MUST NOT emit arbitrary unknown ApplicationIDs!
		baseFallbackReq := diam.NewMessage(diam.CapabilitiesExchange, diam.RequestFlag, 100000+i, i+1, i+3000, testDict)
		tr.ServeDIAM(nil, baseFallbackReq)
		_, _ = tr.Send(context.Background(), senderFunc(func(_ context.Context, r *diam.Message) (*diam.Message, error) {
			return r.Answer(diam.Success), nil
		}), baseFallbackReq)
	}

	// Also emit distinct known ProtocolError kinds + unknown kind + nil Err.
	var nextCalls atomic.Int32
	obs2 := tr.ProtocolErrorObserver(func(diam.ProtocolErrorEvent) { nextCalls.Add(1) })
	obs2(diam.ProtocolErrorEvent{Err: diam.NewProtocolError(diam.ProtocolMalformedMessage, diam.InvalidAVPLength), ReplyCode: diam.InvalidAVPLength})
	obs2(diam.ProtocolErrorEvent{Err: diam.NewProtocolError(diam.ProtocolWatchdogTimeout, 0)})
	obs2(diam.ProtocolErrorEvent{Err: diam.NewProtocolError(diam.ProtocolErrorKind("custom_vendor_kind"), 0)})
	obs2(diam.ProtocolErrorEvent{Err: nil})
	if nextCalls.Load() != 4 {
		t.Fatalf("ProtocolErrorObserver next calls = %d, want 4", nextCalls.Load())
	}

	metrics := collectMetrics(t, reader)
	for _, name := range []string{
		ServerRequestsMetric,
		ServerRequestDurationMetric,
		ClientRequestsMetric,
		ClientRequestDurationMetric,
		ProtocolErrorsMetric,
	} {
		m, ok := metrics[name]
		if !ok {
			t.Fatalf("missing metric %s", name)
		}
		var series int
		switch data := m.Data.(type) {
		case metricdata.Sum[int64]:
			series = len(data.DataPoints)
			for _, dp := range data.DataPoints {
				assertNoHighCardinalityMetricLabels(t, dp.Attributes)
			}
		case metricdata.Histogram[float64]:
			series = len(data.DataPoints)
			for _, dp := range data.DataPoints {
				assertNoHighCardinalityMetricLabels(t, dp.Attributes)
			}
		}
		if series > 10 {
			t.Fatalf("metric %s cardinality exploded to %d distinct series across 500 varying inputs (want <= 10)", name, series)
		}
	}

	// Verify ProtocolErrorObserver distinguished malformed_message, watchdog_timeout,
	// unsupported_command, and normalized custom_vendor_kind -> "other".
	peData := metrics[ProtocolErrorsMetric].Data.(metricdata.Sum[int64])
	seenKinds := make(map[string]bool)
	for _, dp := range peData.DataPoints {
		if v, ok := dp.Attributes.Value(semconv.ErrorTypeKey); ok {
			seenKinds[v.AsString()] = true
		}
	}
	for _, wantKind := range []string{"malformed_message", "watchdog_timeout", "unsupported_command", "other"} {
		if !seenKinds[wantKind] {
			t.Fatalf("ProtocolErrorsMetric missing error.type=%q; got %v", wantKind, seenKinds)
		}
	}
}

type scriptWriteConn struct {
	diam.Conn
	writeFn func(b []byte) (int, error)
}

func (c *scriptWriteConn) RemoteAddr() net.Addr { return nil }
func (c *scriptWriteConn) Write(b []byte) (int, error) {
	return c.writeFn(b)
}
func (c *scriptWriteConn) WriteStream(b []byte, _ uint) (int, error) {
	return c.writeFn(b)
}
func (c *scriptWriteConn) WriteContext(_ context.Context, b []byte) (int, error) {
	return c.writeFn(b)
}
func (c *scriptWriteConn) WriteStreamContext(_ context.Context, b []byte, _ uint) (int, error) {
	return c.writeFn(b)
}

func TestObservingConnAllWriteMethodsShortWritesTruncatedAndMultiFrame(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())

	makeReqAndAns := func(code uint32) (*diam.Message, []byte) {
		req := diam.NewRequest(diam.ReAuth, 4, testDict)
		ans := req.Answer(code)
		ans.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("srv.example")))
		ans.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
		wire, err := ans.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return req, wire
	}

	// 1. All 4 write methods record Result-Code properly.
	for _, method := range []string{"Write", "WriteStream", "WriteContext", "WriteStreamContext"} {
		t.Run(method, func(t *testing.T) {
			sr, tp := newRecorder(t)
			req, wire := makeReqAndAns(diam.UnableToComply)
			sc := &scriptWriteConn{writeFn: func(b []byte) (int, error) { return len(b), nil }}
			tr := NewTracer(diam.HandlerFunc(func(c diam.Conn, _ *diam.Message) {
				switch method {
				case "Write":
					_, _ = c.Write(wire)
				case "WriteStream":
					_, _ = c.WriteStream(wire, 1)
				case "WriteContext":
					_, _ = c.WriteContext(context.Background(), wire)
				case "WriteStreamContext":
					_, _ = c.WriteStreamContext(context.Background(), wire, 1)
				}
			}), WithTracerProvider(tp), WithRecordAnswerWrite(true))
			tr.ServeDIAM(sc, req)
			span := endedSpans(t, sr, 1)[0]
			wantAttrs(t, span, ResultCodeKey.Int64(diam.UnableToComply), semconv.ErrorTypeKey.String("5012"))
			if span.Status().Code != codes.Error {
				t.Fatalf("%s span status = %+v, want Error", method, span.Status())
			}
		})
	}

	// 2. Truncated matching frame must NOT consume recording slot; subsequent complete
	// answer must still be observed.
	t.Run("truncated-then-valid", func(t *testing.T) {
		sr, tp := newRecorder(t)
		req, wire := makeReqAndAns(diam.Success)
		sc := &scriptWriteConn{writeFn: func(b []byte) (int, error) { return len(b), nil }}
		tr := NewTracer(diam.HandlerFunc(func(c diam.Conn, _ *diam.Message) {
			_, _ = c.Write(wire[:diam.HeaderLength+4]) // truncated frame
			_, _ = c.Write(wire)                       // complete valid answer
		}), WithTracerProvider(tp), WithRecordAnswerWrite(true))
		tr.ServeDIAM(sc, req)
		span := endedSpans(t, sr, 1)[0]
		wantAttrs(t, span, ResultCodeKey.Int64(diam.Success))
		if span.Status().Code != codes.Unset {
			t.Fatalf("span status = %+v, want Unset", span.Status())
		}
	})

	// 3. Short write (n < len(b) with nil error) on a matching answer records
	// io.ErrShortWrite error ONLY and does NOT record Result-Code from unwritten bytes.
	t.Run("short-write-omits-unwritten-result-code", func(t *testing.T) {
		sr, tp := newRecorder(t)
		req, wire := makeReqAndAns(diam.Success)
		sc := &scriptWriteConn{writeFn: func(b []byte) (int, error) { return len(b) - 4, nil }}
		tr := NewTracer(diam.HandlerFunc(func(c diam.Conn, _ *diam.Message) {
			_, _ = c.Write(wire)
		}), WithTracerProvider(tp), WithRecordAnswerWrite(true))
		tr.ServeDIAM(sc, req)
		span := endedSpans(t, sr, 1)[0]
		if span.Status().Code != codes.Error || !strings.Contains(span.Status().Description, io.ErrShortWrite.Error()) {
			t.Fatalf("short write span status = %+v, want Error(short write)", span.Status())
		}
		noAttrs(t, span, ResultCodeKey)
	})

	// 4. Combined write [unrelatedFrame][matchingAnswer] where n covers ONLY
	// unrelatedFrame: must record io.ErrShortWrite and MUST NOT record Result-Code
	// from the unwritten second frame.
	t.Run("combined-write-short-before-matching-answer", func(t *testing.T) {
		sr, tp := newRecorder(t)
		req, wire := makeReqAndAns(diam.Success)
		otherReq := diam.NewRequest(diam.DeviceWatchdog, 0, testDict)
		otherWire, err := otherReq.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		var combined bytes.Buffer
		combined.Write(otherWire)
		combined.Write(wire)
		sc := &scriptWriteConn{writeFn: func([]byte) (int, error) { return len(otherWire), nil }}
		tr := NewTracer(diam.HandlerFunc(func(c diam.Conn, _ *diam.Message) {
			_, _ = c.Write(combined.Bytes())
		}), WithTracerProvider(tp), WithRecordAnswerWrite(true))
		tr.ServeDIAM(sc, req)
		span := endedSpans(t, sr, 1)[0]
		if span.Status().Code != codes.Error || !strings.Contains(span.Status().Description, io.ErrShortWrite.Error()) {
			t.Fatalf("combined short write span status = %+v, want Error(short write)", span.Status())
		}
		noAttrs(t, span, ResultCodeKey)
	})

	// 5. Multi-frame write (unrelated frame followed by matching answer fully written).
	t.Run("multi-frame-write", func(t *testing.T) {
		sr, tp := newRecorder(t)
		req, wire := makeReqAndAns(diam.UnableToComply)
		otherReq := diam.NewRequest(diam.DeviceWatchdog, 0, testDict)
		otherWire, err := otherReq.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		var combined bytes.Buffer
		combined.Write(otherWire)
		combined.Write(wire)
		sc := &scriptWriteConn{writeFn: func(b []byte) (int, error) { return len(b), nil }}
		tr := NewTracer(diam.HandlerFunc(func(c diam.Conn, _ *diam.Message) {
			_, _ = c.Write(combined.Bytes())
		}), WithTracerProvider(tp), WithRecordAnswerWrite(true))
		tr.ServeDIAM(sc, req)
		span := endedSpans(t, sr, 1)[0]
		wantAttrs(t, span, ResultCodeKey.Int64(diam.UnableToComply))
		if span.Status().Code != codes.Error {
			t.Fatalf("multi-frame span status = %+v, want Error", span.Status())
		}
	})
}

func TestTracerWithRecordAnswerWritePreservesPeerManagerIdentity(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())
	_, tp := newRecorder(t)
	srvMgr, err := peer.New(peer.Config{
		Settings: sm.Settings{
			OriginHost:        "srv-id.example.net",
			OriginRealm:       "example.net",
			VendorID:          1,
			ProductName:       "oteldiam-id-test",
			Dict:              testDict,
			AuthApplicationID: []*diam.AVP{diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4))},
		},
		Timers: peer.Timers{Closing: 200 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srvMgr.AddPeer(peer.PeerConfig{Host: "cli-id.example.net", NoAutoReconnect: true}); err != nil {
		t.Fatal(err)
	}
	srvMgr.HandleIdx(diam.CommandIndex{AppID: 4, Code: diam.ReAuth, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		ans := m.Answer(diam.Success)
		ans.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("srv-id.example.net")))
		ans.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		_, _ = ans.WriteTo(c)
	}))

	ln := testListener(t)
	srv := &diam.Server{Dict: testDict}
	if err := srvMgr.BindServer(srv); err != nil {
		t.Fatal(err)
	}
	// Wrap *peer.Manager directly with WithRecordAnswerWrite(true): Tracer must
	// detect connection ownership and pass the original diam.Conn through.
	srv.Handler = NewTracer(srv.Handler, WithTracerProvider(tp), WithRecordAnswerWrite(true))
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srvMgr.Close(ctx, sm.DisconnectRebooting)
		_ = srv.Shutdown(ctx)
	})

	cliMgr, err := peer.New(peer.Config{
		Dial: peerDial(ln),
		Settings: sm.Settings{
			OriginHost:        "cli-id.example.net",
			OriginRealm:       "example.net",
			VendorID:          1,
			ProductName:       "oteldiam-id-test",
			Dict:              testDict,
			AuthApplicationID: []*diam.AVP{diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4))},
		},
		Timers: peer.Timers{Request: 2 * time.Second, Closing: 200 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cliMgr.AddPeer(peer.PeerConfig{Host: "srv-id.example.net", Endpoints: []peer.Endpoint{{Network: "tcp", Address: ln.Addr().String()}}, NoAutoReconnect: true}); err != nil {
		t.Fatal(err)
	}
	if err := cliMgr.SetRoutes([]peer.Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"srv-id.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	if err := cliMgr.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = cliMgr.Close(ctx, sm.DisconnectRebooting)
	})
	deadline := time.Now().Add(2 * time.Second)
	for !cliMgr.HasRoute("example.net", 4) {
		if time.Now().After(deadline) {
			t.Fatal("route did not become eligible when wrapping peer.Manager with WithRecordAnswerWrite(true)")
		}
		time.Sleep(time.Millisecond)
	}
	req := diam.NewRequest(diam.ReAuth, 4, testDict)
	req.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("mgr-id-1")))
	req.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("cli-id.example.net")))
	req.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	req.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	req.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
	req.AddAVP(diam.NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(0)))
	if ans, err := cliMgr.Send(context.Background(), req); err != nil || ans == nil {
		t.Fatalf("Send through traced peer.Manager failed: ans=%v err=%v", ans, err)
	}
}
