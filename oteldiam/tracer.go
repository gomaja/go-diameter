// Package oteldiam instruments Diameter handlers, outbound sends, and protocol
// errors with OpenTelemetry traces, metrics, and panic exception log records.
package oteldiam

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/peer"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/metric"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
)

// ScopeName is the instrumentation scope of the tracer, meter, and logger.
const ScopeName = "github.com/gomaja/go-diameter/oteldiam"

// Attribute keys of the Diameter header fields and result. OpenTelemetry's
// semantic conventions define no Diameter attributes (none up to release
// v1.44.0, and its rpc.system.name has no Diameter member), so these keys
// use a diameter namespace. The peer's address uses the semantic
// conventions' network.peer.address and network.peer.port, and a failed
// answer sets error.type to its result code.
//
// HopByHopIDKey and EndToEndIDKey are recorded on spans only. Metrics use
// strictly bounded attribute sets (known dictionary commands or "unknown",
// standard RFC 6733 result codes, bounded ResultClassKey buckets, and
// normalized error.type values) while spans retain full raw values.
const (
	ApplicationIDKey          = attribute.Key("diameter.application.id")
	CommandCodeKey            = attribute.Key("diameter.command.code")
	CommandNameKey            = attribute.Key("diameter.command.name")
	CommandRequestKey         = attribute.Key("diameter.command.request")
	HopByHopIDKey             = attribute.Key("diameter.hop_by_hop_id")
	EndToEndIDKey             = attribute.Key("diameter.end_to_end_id")
	ResultCodeKey             = attribute.Key("diameter.result_code")
	ExperimentalResultCodeKey = attribute.Key("diameter.experimental_result_code")
	ResultClassKey            = attribute.Key("diameter.result_class")
)

// Metric instrument names recorded when a MeterProvider is configured.
const (
	ServerRequestDurationMetric = "diameter.server.request.duration"
	ServerRequestsMetric        = "diameter.server.requests"
	ClientRequestDurationMetric = "diameter.client.request.duration"
	ClientRequestsMetric        = "diameter.client.requests"
	ProtocolErrorsMetric        = "diameter.protocol.errors"
)

// Sender is satisfied by *peer.Manager (and custom wrappers) for outbound
// request/answer instrumentation via Tracer.Send.
type Sender interface {
	Send(ctx context.Context, req *diam.Message) (*diam.Message, error)
}

// Option configures a Tracer.
type Option func(*config)

type config struct {
	provider          trace.TracerProvider
	loggerProvider    otellog.LoggerProvider
	meterProvider     metric.MeterProvider
	extract           func(context.Context, *diam.Message) context.Context
	inject            func(context.Context, *diam.Message) error
	recordAnswerWrite bool
}

// WithTracerProvider sets the provider of the tracer that starts the spans.
// The default is the global provider, otel.GetTracerProvider.
func WithTracerProvider(tp trace.TracerProvider) Option {
	return func(c *config) { c.provider = tp }
}

// WithLoggerProvider sets the provider of the logger that records a panic in
// the wrapped handler. The default is the global provider,
// otel.GetLoggerProvider.
func WithLoggerProvider(lp otellog.LoggerProvider) Option {
	return func(c *config) { c.loggerProvider = lp }
}

// WithMeterProvider enables OpenTelemetry metrics (request counts, durations,
// and protocol errors) using mp. All metric instruments use strictly bounded
// attribute sets: known dictionary commands (with unknown commands grouped into
// diameter.command.name="unknown"), standard RFC 6733 Result-Code values,
// ResultClassKey buckets ("1xxx".."5xxx"/"other"), and normalized error.type
// classifications. High-cardinality fields (Hop-by-Hop, End-to-End, Session-Id,
// peer addresses, raw unknown codes, arbitrary error types) are never emitted
// as metric labels. When nil, no metrics are recorded.
func WithMeterProvider(mp metric.MeterProvider) Option {
	return func(c *config) { c.meterProvider = mp }
}

// WithExtract configures an optional trace-context extraction hook called on
// inbound messages in ServeDIAM before starting the message span, allowing
// deployments that carry trace propagation metadata in Diameter AVPs to link
// remote parent contexts. A nil result preserves the message context.
func WithExtract(fn func(context.Context, *diam.Message) context.Context) Option {
	return func(c *config) { c.extract = fn }
}

// WithInject configures an optional trace-context injection hook called on a
// defensive deep copy of outbound requests in Tracer.Send with the newly
// started client span context before delegating to Sender.Send. The caller's
// original *diam.Message is never mutated. Returning a non-nil error aborts the
// send and records the error on the client span and metrics.
func WithInject(fn func(context.Context, *diam.Message) error) Option {
	return func(c *config) { c.inject = fn }
}

// WithRecordAnswerWrite enables transparent, Unwrap()-preserving observation of
// the first complete matching answer written to c while serving an inbound
// request in ServeDIAM at an application-handler boundary. When enabled, the
// written answer's Result-Code (or Experimental-Result-Code) and any write or
// short-write error are recorded on the SERVER span and server metrics.
//
// Connection-owning handlers (such as *sm.StateMachine and *peer.Manager, which
// implement diam.AcceptHandler or diam.RetireHandler and key internal state
// by diam.Conn identity) always receive the original c unchanged so session and
// state-machine lookups remain intact. To observe written answers under
// *sm.StateMachine or *peer.Manager, wrap registered application handlers using
// (*Tracer).WrapHandler or (*Tracer).WrapHandlerFunc. Default is false.
func WithRecordAnswerWrite(enabled bool) Option {
	return func(c *config) { c.recordAnswerWrite = enabled }
}

type metricsInstruments struct {
	messageSize    metric.Int64Histogram
	serverDuration metric.Float64Histogram
	serverRequests metric.Int64Counter
	clientDuration metric.Float64Histogram
	clientRequests metric.Int64Counter
	protocolErrors metric.Int64Counter
}

func scopeMeter(mp metric.MeterProvider) metric.Meter {
	return mp.Meter(ScopeName, metric.WithSchemaURL(semconv.SchemaURL))
}

func newMetricsInstruments(mp metric.MeterProvider) (*metricsInstruments, error) {
	if mp == nil {
		return nil, nil
	}
	meter := scopeMeter(mp)

	sDur, serverDurationErr := meter.Float64Histogram(ServerRequestDurationMetric, metric.WithUnit("s"), metric.WithDescription("Duration of handled inbound Diameter messages."))
	sReq, serverRequestsErr := meter.Int64Counter(ServerRequestsMetric, metric.WithUnit("{message}"), metric.WithDescription("Number of handled inbound Diameter messages."))
	cDur, clientDurationErr := meter.Float64Histogram(ClientRequestDurationMetric, metric.WithUnit("s"), metric.WithDescription("Duration of outbound Diameter requests."))
	cReq, clientRequestsErr := meter.Int64Counter(ClientRequestsMetric, metric.WithUnit("{request}"), metric.WithDescription("Number of outbound Diameter requests."))
	pErr, protocolErrorsErr := meter.Int64Counter(ProtocolErrorsMetric, metric.WithUnit("{error}"), metric.WithDescription("Number of observed Diameter protocol errors."))
	if err := errors.Join(serverDurationErr, serverRequestsErr, clientDurationErr, clientRequestsErr, protocolErrorsErr); err != nil {
		return nil, err
	}
	return &metricsInstruments{
		serverDuration: sDur,
		serverRequests: sReq,
		clientDuration: cDur,
		clientRequests: cReq,
		protocolErrors: pErr,
	}, nil
}

// Tracer is a diam.Handler that starts a span for every message it serves,
// as a child of the span in the message's Context, and serves the message
// with the wrapped handler while the message's Context holds the new span.
//
// A request is traced by a SERVER span. An answer is traced by an INTERNAL
// span, since the outgoing request it answers belongs to whoever sent it;
// its Result-Code, or Experimental-Result-Code, is recorded, and a code
// outside the informational (1xxx) and success (2xxx) classes sets the
// span's status to Error (RFC 6733 §§7.1, 7.7). A panic in the wrapped
// handler marks the span failed and is recorded as an exception log record
// (see ServeDIAM).
//
// Note on *peer.Manager: Manager executes registered application handlers
// asynchronously on a per-connection worker pool and recovers handler panics
// inside that worker. Wrapping a *peer.Manager directly with NewTracer traces
// synchronous transport admission rather than application execution. To trace
// full application handler duration, written answer results, and panics under
// peer.Manager, register wrapped handlers via manager.HandleIdx(idx,
// tracer.WrapHandler(appHandler)) or tracer.WrapHandlerFunc(fn).
type Tracer struct {
	h                 diam.Handler
	tracer            trace.Tracer
	logger            otellog.Logger
	metrics           *metricsInstruments
	extract           func(context.Context, *diam.Message) context.Context
	inject            func(context.Context, *diam.Message) error
	recordAnswerWrite bool
	ownsConns         bool
}

// ownsConnections reports whether h implements a connection-lifecycle interface
// indicating it keys per-connection state by diam.Conn identity (such as
// *sm.StateMachine and *peer.Manager).
func ownsConnections(h diam.Handler) bool {
	if h == nil {
		return false
	}
	if _, ok := diam.HandlerAs[diam.AcceptHandler](h); ok {
		return true
	}
	if _, ok := diam.HandlerAs[diam.RetireHandler](h); ok {
		return true
	}
	if _, ok := diam.HandlerAs[diam.RetireContextHandler](h); ok {
		return true
	}
	return false
}

// NewTracer returns a Tracer that serves messages with h. Command names are
// resolved through each message's pinned DictionarySnapshot (falling back to
// Dictionary when no snapshot is attached). Tracing does not add application
// definitions to the shared, initially base-only dict.Default.
// Metric setup failures are reported through otel.Handle and leave tracing
// enabled. Use NewInstrumentation to receive those errors directly.
func NewTracer(h diam.Handler, opts ...Option) *Tracer {
	t, _, err := newTracer(h, opts...)
	if err != nil {
		otel.Handle(err)
	}
	return t
}

func newTracer(h diam.Handler, opts ...Option) (*Tracer, metric.MeterProvider, error) {
	var cfg config
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.provider == nil {
		cfg.provider = otel.GetTracerProvider()
	}
	if cfg.loggerProvider == nil {
		cfg.loggerProvider = otel.GetLoggerProvider()
	}
	metrics, err := newMetricsInstruments(cfg.meterProvider)
	return &Tracer{
		h:                 h,
		tracer:            cfg.provider.Tracer(ScopeName, trace.WithSchemaURL(semconv.SchemaURL)),
		logger:            cfg.loggerProvider.Logger(ScopeName, otellog.WithSchemaURL(semconv.SchemaURL)),
		metrics:           metrics,
		extract:           cfg.extract,
		inject:            cfg.inject,
		recordAnswerWrite: cfg.recordAnswerWrite,
		ownsConns:         ownsConnections(h),
	}, cfg.meterProvider, err
}

// TracerFunc traces f as NewTracer traces a handler.
func TracerFunc(f diam.HandlerFunc, opts ...Option) diam.HandlerFunc {
	return NewTracer(f, opts...).ServeDIAM
}

// WrapHandler returns a new Tracer sharing t's tracer, meter, logger, and
// propagation configuration that wraps h. Use this to instrument application
// handlers registered on a *peer.Manager (via Manager.HandleIdx) or
// *sm.StateMachine (via StateMachine.Handle / HandleIdx) so spans cover
// asynchronous handler execution, written answers, and panics rather than
// transport admission alone.
func (t *Tracer) WrapHandler(h diam.Handler) *Tracer {
	return &Tracer{
		h:                 h,
		tracer:            t.tracer,
		logger:            t.logger,
		metrics:           t.metrics,
		extract:           t.extract,
		inject:            t.inject,
		recordAnswerWrite: t.recordAnswerWrite,
		ownsConns:         ownsConnections(h),
	}
}

// WrapHandlerFunc traces f using t's configuration, returning a diam.HandlerFunc
// suitable for sm.StateMachine.HandleFunc or peer.Manager.HandleIdx, e.g.:
//
//	manager.HandleIdx(diam.CommandIndex{AppID: 4, Code: diam.CreditControl, Request: true},
//		tracer.WrapHandlerFunc(handleCCR))
func (t *Tracer) WrapHandlerFunc(f diam.HandlerFunc) diam.HandlerFunc {
	return t.WrapHandler(f).ServeDIAM
}

// ServeDIAM implements diam.Handler.
//
// When the wrapped handler panics, ServeDIAM follows the OpenTelemetry
// semantic conventions for recording errors
// (https://opentelemetry.io/docs/specs/semconv/general/recording-errors/):
// the span gets status Error, with the panic message as description, and
// error.type classifying the panic value. The exception itself is recorded
// as one log record (see logException), not as a span event: exceptions on
// spans are deprecated in favour of exceptions in logs. The span then ends,
// and the panic continues with its value unchanged, for diam.Server or
// peer.Manager to recover and log.
//
// The span is ended here rather than by a deferred span.End, whose recover
// would record the panic as a span event in the Go SDK. While a panic is
// handled, nothing done here can replace its value or leave the span open:
// the application code it runs, the panic value's Error or String method and
// its classification, is contained (fmt recovers a panicking Error or String
// method itself), and so are the logging pipeline and the span pipeline that
// span.End runs, such as a synchronous exporter.
func (t *Tracer) ServeDIAM(c diam.Conn, m *diam.Message) {
	if t.h == nil {
		return
	}
	if m == nil || m.Header == nil {
		t.h.ServeDIAM(c, m)
		return
	}
	started := time.Now()
	ctx, span, info := t.start(c, m)
	var obs *observingConn
	serveConn := c
	if t.recordAnswerWrite && !t.ownsConns && c != nil && info.request {
		obs = &observingConn{
			Conn:    c,
			req:     *m.Header,
			dict:    m.Dictionary(),
			snap:    m.DictionarySnapshot(),
			span:    span,
			metrics: t.metrics,
		}
		serveConn = obs
	}
	defer func() {
		v := recover()
		panicked := v != nil
		if panicked {
			message := fmt.Sprint(v)
			span.SetAttributes(semconv.ErrorTypeKey.String(classify(v)))
			span.SetStatus(codes.Error, message)
			t.logException(ctx, v, message)
		}
		var (
			ansKey     attribute.Key
			ansCode    uint32
			hasAnsCode bool
			writeErr   error
		)
		if obs != nil {
			ansKey, ansCode, hasAnsCode, writeErr = obs.finish()
		}
		if t.metrics != nil {
			resKey, resCode, hasRes := info.resKey, info.resCode, info.hasResCode
			if hasAnsCode {
				resKey, resCode, hasRes = ansKey, ansCode, true
			}
			mAttrs := buildMetricAttrs(info.appID, info.cmdCode, info.cmdName, info.metricKnownCmd, true, info.request, resKey, resCode, hasRes, writeErr, panicked, "")
			t.recordServerMetrics(ctx, time.Since(started), mAttrs)
		}
		if panicked {
			endSpan(span)
			panic(v)
		}
		span.End()
	}()
	m.SetContext(ctx)
	t.h.ServeDIAM(serveConn, m)
}

// Send instruments an outbound logical request/answer exchange (such as
// (*peer.Manager).Send) with a CLIENT span, defensive request cloning before
// optional context injection, response result/error recording, panic-safe span
// completion, and strictly bounded client metrics.
func (t *Tracer) Send(ctx context.Context, sender Sender, req *diam.Message) (ans *diam.Message, err error) {
	if sender == nil {
		return nil, errors.New("oteldiam: nil sender")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if req == nil || req.Header == nil {
		return sender.Send(ctx, req)
	}
	started := time.Now()
	h := *req.Header
	cmdName, hasCmdName, metricKnownCmd := t.command(req)
	spanName := "Unknown-Request"
	if hasCmdName {
		spanName = cmdName + "-Request"
	}
	spanAttrs := make([]attribute.KeyValue, 0, 4)
	spanAttrs = append(spanAttrs,
		ApplicationIDKey.Int64(int64(h.ApplicationID)),
		CommandCodeKey.Int64(int64(h.CommandCode)),
		CommandRequestKey.Bool(true),
	)
	if hasCmdName {
		spanAttrs = append(spanAttrs, CommandNameKey.String(cmdName))
	}
	ctx, span := t.tracer.Start(ctx, spanName, trace.WithSpanKind(trace.SpanKindClient), trace.WithAttributes(spanAttrs...))

	var (
		resKey     attribute.Key
		resCode    uint32
		hasResCode bool
		emptyResp  bool
	)
	defer func() {
		v := recover()
		panicked := v != nil
		if panicked {
			message := fmt.Sprint(v)
			span.SetAttributes(semconv.ErrorTypeKey.String(classify(v)))
			span.SetStatus(codes.Error, message)
			t.logException(ctx, v, message)
		}
		if t.metrics != nil {
			extraErr := ""
			if emptyResp {
				extraErr = "empty_response"
			}
			mAttrs := buildMetricAttrs(h.ApplicationID, h.CommandCode, cmdName, metricKnownCmd, false, false, resKey, resCode, hasResCode, err, panicked, extraErr)
			t.recordClientMetrics(ctx, time.Since(started), mAttrs)
		}
		if panicked {
			endSpan(span)
			panic(v)
		}
		span.End()
	}()

	sendReq := req
	if t.inject != nil {
		sendReq, err = cloneMessage(req)
		if err != nil {
			span.SetAttributes(semconv.ErrorTypeKey.String(classify(err)))
			span.SetStatus(codes.Error, err.Error())
			return nil, err
		}
		if err = t.inject(ctx, sendReq); err != nil {
			span.SetAttributes(semconv.ErrorTypeKey.String(classify(err)))
			span.SetStatus(codes.Error, err.Error())
			return nil, err
		}
	}

	// RFC 6733 §3. A manager assigns the identifier on its private
	// request, including when a transmitted request never gets an answer.
	if span.IsRecording() {
		ctx = peer.WithRequestAdmission(ctx, func(id uint32) {
			span.SetAttributes(EndToEndIDKey.Int64(int64(id)))
		})
	}
	ans, err = sender.Send(ctx, sendReq)
	if err != nil {
		if d, ok := writeDelivery(err); ok {
			span.SetAttributes(d)
		}
		span.SetAttributes(semconv.ErrorTypeKey.String(classify(err)))
		span.SetStatus(codes.Error, err.Error())
		return ans, err
	}
	if ans == nil {
		emptyResp = true
		span.SetAttributes(semconv.ErrorTypeKey.String("empty_response"))
		span.SetStatus(codes.Error, "empty response")
		return nil, nil
	}
	if !span.IsRecording() && t.metrics == nil {
		return ans, nil
	}
	if ans.Header != nil && span.IsRecording() {
		span.SetAttributes(EndToEndIDKey.Int64(int64(ans.Header.EndToEndID)))
	}
	if k, code, ok := result(ans); ok {
		resKey, resCode, hasResCode = k, code, true
		if !span.IsRecording() {
			return ans, nil
		}
		span.SetAttributes(k.Int64(int64(code)))
		if code >= 3000 {
			errType := resultErrorType(code)
			span.SetAttributes(semconv.ErrorTypeKey.String(errType))
			span.SetStatus(codes.Error, "Diameter result "+errType)
		}
	}
	return ans, nil
}

// cloneMessage performs a defensive wire-level deep copy of m while preserving
// its Dictionary, pinned DictionarySnapshot, and Context.
func cloneMessage(m *diam.Message) (*diam.Message, error) {
	var buf bytes.Buffer
	if _, err := m.WriteTo(&buf); err != nil {
		return nil, err
	}
	d := m.Dictionary()
	snap := m.DictionarySnapshot()
	var (
		cloned *diam.Message
		err    error
	)
	if snap != nil {
		cloned, err = diam.ReadMessageWithSnapshot(&buf, d, snap, diam.DecodeLimits{})
	} else {
		cloned, err = diam.ReadMessage(&buf, d)
	}
	if err != nil {
		return nil, err
	}
	cloned.SetContext(m.Context())
	return cloned, nil
}

// ProtocolErrorObserver returns an OnProtocolError callback that records
// strictly bounded protocol error counts (diameter.protocol.errors) using
// ProtocolError.Kind() classification and delegates to next when non-nil.
// Metric instrumentation errors or panics never prevent delegation to next.
func (t *Tracer) ProtocolErrorObserver(next func(diam.ProtocolErrorEvent)) func(diam.ProtocolErrorEvent) {
	return func(ev diam.ProtocolErrorEvent) {
		if t.metrics != nil {
			t.recordProtocolError(ev)
		}
		if next != nil {
			next(ev)
		}
	}
}

func (t *Tracer) recordProtocolError(ev diam.ProtocolErrorEvent) {
	defer func() { _ = recover() }()
	mAttrs := make([]attribute.KeyValue, 0, 6)
	if ev.Err != nil {
		mAttrs = append(mAttrs, semconv.ErrorTypeKey.String(protocolErrorKindLabel(ev.Err.Kind())))
	}
	if ev.Message.HasHeader {
		if name, ok := baseCommandName(ev.Message.Header.ApplicationID, ev.Message.Header.CommandCode); ok {
			mAttrs = append(mAttrs,
				ApplicationIDKey.Int64(int64(ev.Message.Header.ApplicationID)),
				CommandCodeKey.Int64(int64(ev.Message.Header.CommandCode)),
				CommandNameKey.String(name),
			)
		} else {
			mAttrs = append(mAttrs, CommandNameKey.String("unknown"))
		}
	}
	if ev.ReplyCode != 0 {
		mAttrs = appendResultMetricAttrs(mAttrs, ResultCodeKey, ev.ReplyCode)
	}
	t.metrics.protocolErrors.Add(context.Background(), 1, metric.WithAttributeSet(attribute.NewSet(mAttrs...)))
}

func (t *Tracer) recordServerMetrics(ctx context.Context, elapsed time.Duration, mAttrs []attribute.KeyValue) {
	defer func() { _ = recover() }()
	opt := metric.WithAttributeSet(attribute.NewSet(mAttrs...))
	t.metrics.serverRequests.Add(ctx, 1, opt)
	t.metrics.serverDuration.Record(ctx, elapsed.Seconds(), opt)
}

func (t *Tracer) recordClientMetrics(ctx context.Context, elapsed time.Duration, mAttrs []attribute.KeyValue) {
	defer func() { _ = recover() }()
	opt := metric.WithAttributeSet(attribute.NewSet(mAttrs...))
	t.metrics.clientRequests.Add(ctx, 1, opt)
	t.metrics.clientDuration.Record(ctx, elapsed.Seconds(), opt)
}

// buildMetricAttrs constructs a strictly bounded attribute set for server and
// client metrics. Known dictionary commands emit application/command metadata;
// unknown commands collapse into diameter.command.name="unknown". Result codes
// emit ResultCodeKey only for standard RFC 6733 codes plus a bounded
// ResultClassKey bucket, and error.type uses normalized bounded categories.
func buildMetricAttrs(appID, cmdCode uint32, cmdName string, hasCmdName, includeRequest, isRequest bool, resKey attribute.Key, resCode uint32, hasResCode bool, err error, panicked bool, extraErrType string) []attribute.KeyValue {
	mAttrs := make([]attribute.KeyValue, 0, 7)
	if hasCmdName {
		mAttrs = append(mAttrs,
			ApplicationIDKey.Int64(int64(appID)),
			CommandCodeKey.Int64(int64(cmdCode)),
			CommandNameKey.String(cmdName),
		)
	} else {
		mAttrs = append(mAttrs, CommandNameKey.String("unknown"))
	}
	if includeRequest {
		mAttrs = append(mAttrs, CommandRequestKey.Bool(isRequest))
	}
	if hasResCode {
		mAttrs = appendResultMetricAttrs(mAttrs, resKey, resCode)
	}
	if et := boundedErrorType(panicked, err, extraErrType, resKey, resCode, hasResCode); et != "" {
		mAttrs = append(mAttrs, semconv.ErrorTypeKey.String(et))
	}
	return mAttrs
}

func appendResultMetricAttrs(attrs []attribute.KeyValue, key attribute.Key, code uint32) []attribute.KeyValue {
	if key == ResultCodeKey && isStandardResultCode(code) {
		attrs = append(attrs, ResultCodeKey.Int64(int64(code)))
	}
	return append(attrs, ResultClassKey.String(resultClass(code)))
}

// Keep exact wire values on the result attribute, but bound error.type
// even for nonstandard and experimental results (RFC 6733 §§7.1, 7.7).
func resultErrorType(code uint32) string {
	if isStandardResultCode(code) {
		return strconv.FormatUint(uint64(code), 10)
	}
	return resultClass(code)
}

func resultClass(code uint32) string {
	switch {
	case code >= 1000 && code < 2000:
		return "1xxx"
	case code >= 2000 && code < 3000:
		return "2xxx"
	case code >= 3000 && code < 4000:
		return "3xxx"
	case code >= 4000 && code < 5000:
		return "4xxx"
	case code >= 5000 && code < 6000:
		return "5xxx"
	default:
		return "other"
	}
}

// isStandardResultCode matches the fixed IANA RFC 6733 §7.1 Result-Code set.
func isStandardResultCode(code uint32) bool {
	switch code {
	case 1001, 2001, 2002,
		3001, 3002, 3003, 3004, 3005, 3006, 3007, 3008, 3009, 3010,
		4001, 4002, 4003,
		5001, 5002, 5003, 5004, 5005, 5006, 5007, 5008, 5009, 5010,
		5011, 5012, 5013, 5014, 5015, 5016, 5017:
		return true
	default:
		return false
	}
}

func baseCommandName(appID, code uint32) (string, bool) {
	if appID != 0 {
		return "", false
	}
	switch code {
	case diam.CapabilitiesExchange:
		return "Capabilities-Exchange", true
	case diam.ReAuth:
		return "Re-Auth", true
	case diam.Accounting:
		return "Accounting", true
	case diam.AbortSession:
		return "Abort-Session", true
	case diam.SessionTermination:
		return "Session-Termination", true
	case diam.DeviceWatchdog:
		return "Device-Watchdog", true
	case diam.DisconnectPeer:
		return "Disconnect-Peer", true
	default:
		return "", false
	}
}

func protocolErrorKindLabel(kind diam.ProtocolErrorKind) string {
	switch kind {
	case diam.ProtocolReplyFailure,
		diam.ProtocolMalformedMessage,
		diam.ProtocolInvalidHeader,
		diam.ProtocolUnsupportedAVP,
		diam.ProtocolInvalidRequest,
		diam.ProtocolUnsupportedCommand,
		diam.ProtocolUnsupportedApplication,
		diam.ProtocolInvalidDWR,
		diam.ProtocolInvalidDWA,
		diam.ProtocolRejectedDWA,
		diam.ProtocolInvalidDPR,
		diam.ProtocolInvalidDPA,
		diam.ProtocolUnexpectedMessage,
		diam.ProtocolHandshakeState,
		diam.ProtocolCERRejected,
		diam.ProtocolHandshakeTimeout,
		diam.ProtocolCEARejected,
		diam.ProtocolPeerRejected,
		diam.ProtocolDisconnectTimeout,
		diam.ProtocolWatchdogTimeout:
		return string(kind)
	default:
		return "other"
	}
}

func boundedErrorType(panicked bool, err error, extraErrType string, resKey attribute.Key, resCode uint32, hasResCode bool) string {
	switch {
	case panicked:
		return "panic"
	case err != nil:
		return normalizeMetricError(err)
	case extraErrType != "":
		return extraErrType
	case hasResCode && resCode >= 3000:
		if resKey == ResultCodeKey && isStandardResultCode(resCode) {
			return strconv.FormatUint(uint64(resCode), 10)
		}
		return resultClass(resCode)
	default:
		return ""
	}
}

func normalizeMetricError(err error) string {
	var pe *diam.ProtocolError
	if errors.As(err, &pe) && pe != nil {
		return protocolErrorKindLabel(pe.Kind())
	}
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, io.ErrShortWrite):
		return "short_write"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "eof"
	case errors.Is(err, net.ErrClosed):
		return "closed"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	return "other"
}

// observingConn wraps diam.Conn transparently (preserving Unwrap/ConnAs) to
// record the first complete matching Diameter answer result or write error onto
// the active request span. Truncated or non-matching writes do not consume the
// recording slot, and short writes (n < len(b) with nil error) are normalized
// to io.ErrShortWrite.
type observingConn struct {
	diam.Conn
	req     diam.Header
	dict    *dict.Parser
	snap    *dict.Snapshot
	span    trace.Span
	metrics *metricsInstruments

	mu         sync.Mutex
	ended      bool
	recorded   bool
	ansKey     attribute.Key
	ansCode    uint32
	hasAnsCode bool
	writeErr   error
}

func (c *observingConn) Unwrap() diam.Conn { return c.Conn }

func (c *observingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.observe(b, n, err)
	return n, err
}

func (c *observingConn) WriteStream(b []byte, stream uint) (int, error) {
	n, err := c.Conn.WriteStream(b, stream)
	c.observe(b, n, err)
	return n, err
}

func (c *observingConn) WriteContext(ctx context.Context, b []byte) (int, error) {
	n, err := c.Conn.WriteContext(ctx, b)
	c.observe(b, n, err)
	return n, err
}

func (c *observingConn) WriteStreamContext(ctx context.Context, b []byte, stream uint) (int, error) {
	n, err := c.Conn.WriteStreamContext(ctx, b, stream)
	c.observe(b, n, err)
	return n, err
}

func (c *observingConn) observe(b []byte, n int, writeErr error) {
	effErr := writeErr
	if effErr == nil && n < len(b) {
		effErr = io.ErrShortWrite
	}
	written := max(min(n, len(b)), 0)

	// 1. Scan only the actually written prefix b[:written] for a complete
	// matching answer frame. Bytes beyond written were never transmitted and
	// must not contribute a completed Result-Code.
	rem := b[:written]
	for len(rem) >= diam.HeaderLength {
		h, err := diam.DecodeHeader(rem)
		if err != nil || h.MessageLength < diam.HeaderLength || int(h.MessageLength) > len(rem) {
			break
		}
		frame := rem[:h.MessageLength]
		rem = rem[h.MessageLength:]
		if !c.matchesAnswerHeader(h) {
			continue
		}
		msg, decErr := diam.ReadMessageWithSnapshot(bytes.NewReader(frame), c.dict, c.snap, diam.DecodeLimits{})
		if decErr != nil {
			// Unparseable frame: do not consume the recording slot unless the
			// write itself failed.
			if effErr == nil {
				continue
			}
			c.recordObservation("", 0, false, effErr)
			return
		}
		if c.metrics != nil && c.metrics.messageSize != nil {
			c.metrics.recordSize(c.Conn, diam.DirectionOutbound, int64(h.MessageLength))
		}
		resKey, resCode, hasResCode := result(msg)
		// The complete matching answer frame was written within b[:written];
		// record its result (if any trailing bytes after this frame failed to
		// write, the error applies to the call as a whole).
		c.recordObservation(resKey, resCode, hasResCode, effErr)
		return
	}

	// 2. No complete matching answer finished within b[:written]. If the write
	// failed or short-wrote, check whether b contained an attempted matching
	// answer (either truncated or starting past written) and record the write
	// error alone without claiming a successful Result-Code from unwritten bytes.
	if effErr == nil {
		return
	}
	scan := b
	for len(scan) >= diam.HeaderLength {
		h, err := diam.DecodeHeader(scan)
		if err != nil || h.MessageLength < diam.HeaderLength {
			return
		}
		if c.matchesAnswerHeader(h) {
			c.recordObservation("", 0, false, effErr)
			return
		}
		if int(h.MessageLength) > len(scan) {
			return
		}
		scan = scan[h.MessageLength:]
	}
}

func (c *observingConn) matchesAnswerHeader(h *diam.Header) bool {
	return h.CommandFlags&diam.RequestFlag == 0 &&
		h.CommandCode == c.req.CommandCode &&
		h.ApplicationID == c.req.ApplicationID &&
		h.HopByHopID == c.req.HopByHopID &&
		h.EndToEndID == c.req.EndToEndID
}

func (c *observingConn) recordObservation(resKey attribute.Key, resCode uint32, hasResCode bool, effErr error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended || c.recorded {
		return
	}
	c.recorded = true
	c.writeErr = effErr
	if d, ok := writeDelivery(effErr); ok {
		c.span.SetAttributes(d)
	}
	if hasResCode {
		c.ansKey, c.ansCode, c.hasAnsCode = resKey, resCode, true
		c.span.SetAttributes(resKey.Int64(int64(resCode)))
	}
	if effErr != nil {
		c.span.SetAttributes(semconv.ErrorTypeKey.String(classify(effErr)))
		c.span.SetStatus(codes.Error, effErr.Error())
	} else if hasResCode && resCode >= 3000 {
		failure := resultErrorType(resCode)
		c.span.SetAttributes(semconv.ErrorTypeKey.String(failure))
		c.span.SetStatus(codes.Error, "Diameter result "+failure)
	}
}

func (c *observingConn) finish() (attribute.Key, uint32, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ended = true
	return c.ansKey, c.ansCode, c.hasAnsCode, c.writeErr
}

// endSpan ends span while a handler panic is handled. A panic from the span
// pipeline is dropped, so that it cannot replace the handler's panic value.
func endSpan(span trace.Span) {
	defer func() { _ = recover() }()
	span.End()
}

// exceptionEventName is the event name of the exception log record. The
// semantic conventions for exceptions in logs name a record after the
// instrumented operation, with an ".exception" suffix. No semantic
// convention defines a Diameter operation, and this middleware wraps any
// Diameter handler, so it uses "exception", the name the conventions give
// to instrumentation that is not specific to an operation.
const exceptionEventName = "exception"

// logException emits the exception log record of panic value v, with ctx,
// following the OpenTelemetry semantic conventions for exceptions in logs
// (Stable, https://opentelemetry.io/docs/specs/semconv/exceptions/exceptions-logs/):
//   - severity ERROR (17), for an exception the application code did not
//     handle and that does not shut the application down;
//   - event name exceptionEventName;
//   - exception.type (v's dynamic Go type), exception.message and
//     exception.stacktrace;
//   - ctx holds the span, so the record carries the span's context.
//
// An error panic value is also given to the Logs API as the record's error,
// as the conventions ask. The Go SDK would derive exception.message from it
// and exception.type from the error's ErrorType method or unwrapped type;
// because both are set here, it derives neither, and runs no application
// code while the panic is handled.
//
// A panic in the logging pipeline is dropped, so that it cannot replace v.
func (t *Tracer) logException(ctx context.Context, v any, message string) {
	defer func() { _ = recover() }()
	if !t.logger.Enabled(ctx, otellog.EnabledParameters{Severity: otellog.SeverityError, EventName: exceptionEventName}) {
		return
	}
	stack := make([]byte, 64<<10)
	stack = stack[:runtime.Stack(stack, false)]
	var r otellog.Record
	r.SetTimestamp(time.Now())
	r.SetEventName(exceptionEventName)
	r.SetSeverity(otellog.SeverityError)
	r.SetSeverityText("ERROR")
	r.AddAttributes(
		semconv.ExceptionType(typeName(v)),
		semconv.ExceptionMessage(message),
		semconv.ExceptionStacktrace(string(stack)),
	)
	if err, ok := v.(error); ok {
		r.SetErr(err)
	}
	t.logger.Emit(ctx, r)
}

// typeName returns the dynamic Go type of v, as exception.type names it: the
// package path and name of a named type, or the type's own spelling, such as
// *fs.PathError or string, for a pointer, predeclared or unnamed type.
func typeName(v any) string {
	t := reflect.TypeOf(v)
	if t.PkgPath() != "" && t.Name() != "" {
		return t.PkgPath() + "." + t.Name()
	}
	return t.String()
}

// classify returns the error.type of panic value v. For an error it is
// semconv.ErrorType's, which uses the error's own ErrorType method and looks
// through fmt.Errorf wrappers; otherwise it is v's Go type. ErrorType, and
// the Unwrap and As methods semconv.ErrorType calls, are application code
// running while a panic is handled: if one of them panics, v's Go type is
// used instead.
func classify(v any) (errorType string) {
	err, ok := v.(error)
	if !ok {
		return typeName(v)
	}
	defer func() {
		if recover() != nil {
			errorType = typeName(v)
		}
	}()
	return semconv.ErrorType(err).Value.AsString()
}

// Unwrap returns the traced handler, so Server and ServeMux can discover its
// optional interfaces, including accepted-generation retirement and CER renewal.
// Discover them through diam.HandlerAs.
func (t *Tracer) Unwrap() diam.Handler { return t.h }

type spanInfo struct {
	appID          uint32
	cmdCode        uint32
	cmdName        string
	metricKnownCmd bool
	request        bool
	resKey         attribute.Key
	resCode        uint32
	hasResCode     bool
	failure        string
}

// Use a single pinned snapshot and avoid formatting errors for misses.
// A base command may name a span for an unknown application, but that
// application's numeric ID must never become a metric label.
func (t *Tracer) command(m *diam.Message) (name string, known, metricKnown bool) {
	snap := m.DictionarySnapshot()
	cmd, ok := snap.Command(m.Header.ApplicationID, m.Header.CommandCode)
	if !ok {
		return "", false, false
	}
	if t.metrics != nil {
		_, err := snap.App(m.Header.ApplicationID)
		metricKnown = err == nil
	}
	return cmd.Name, true, metricKnown
}

// start starts the span of m, received on c.
func (t *Tracer) start(c diam.Conn, m *diam.Message) (context.Context, trace.Span, spanInfo) {
	h := m.Header
	request := h.CommandFlags&diam.RequestFlag != 0
	info := spanInfo{
		appID:   h.ApplicationID,
		cmdCode: h.CommandCode,
		request: request,
	}
	attrs := make([]attribute.KeyValue, 0, 9)
	attrs = append(attrs,
		ApplicationIDKey.Int64(int64(h.ApplicationID)),
		CommandCodeKey.Int64(int64(h.CommandCode)),
		CommandRequestKey.Bool(request),
		HopByHopIDKey.Int64(int64(h.HopByHopID)),
		EndToEndIDKey.Int64(int64(h.EndToEndID)),
	)
	name := "Unknown"
	cmdName, known, metricKnown := t.command(m)
	if known {
		name = cmdName
		info.cmdName, info.metricKnownCmd = cmdName, metricKnown
		attrs = append(attrs, CommandNameKey.String(cmdName))
	}
	kind := trace.SpanKindServer
	if request {
		name += "-Request"
	} else {
		name += "-Answer"
		kind = trace.SpanKindInternal
		if key, code, ok := result(m); ok {
			info.resKey, info.resCode, info.hasResCode = key, code, true
			attrs = append(attrs, key.Int64(int64(code)))
			// 1xxx is informational and 2xxx success; 3xxx, 4xxx and 5xxx
			// are protocol errors, transient and permanent failures
			// (RFC 6733 §7.1). §7.7 recommends the same classes for
			// vendor-specific codes.
			if code >= 3000 {
				info.failure = resultErrorType(code)
				attrs = append(attrs, semconv.ErrorTypeKey.String(info.failure))
			}
		}
	}
	if c != nil {
		attrs = append(attrs, peerAttrs(c.RemoteAddr())...)
	}
	attrs = t.appendInboundAttrs(attrs, c, m)
	parentCtx := m.Context()
	if t.extract != nil {
		if extracted := t.extract(parentCtx, m); extracted != nil {
			parentCtx = extracted
		}
	}
	ctx, span := t.tracer.Start(parentCtx, name, trace.WithSpanKind(kind), trace.WithAttributes(attrs...))
	if info.failure != "" {
		span.SetStatus(codes.Error, "Diameter result "+info.failure)
	}
	return ctx, span, info
}

// result returns the result of answer m: its Result-Code (RFC 6733 §7.1)
// or, when it has none, the Experimental-Result-Code inside its
// Experimental-Result (§§7.6, 7.7), with the key that records it.
func result(m *diam.Message) (attribute.Key, uint32, bool) {
	// Only the IETF namespace is eligible (RFC 6733 §4.1). Scan
	// top-level AVPs before inspecting any Experimental-Result group.
	if code, ok := firstUnsigned32(m.AVP, avp.ResultCode); ok {
		return ResultCodeKey, code, true
	}
	for _, a := range m.AVP {
		if a == nil || a.Code != avp.ExperimentalResult || a.VendorID != 0 || a.Flags&avp.Vbit != 0 {
			continue
		}
		if group, ok := a.Data.(*diam.GroupedAVP); ok && group != nil {
			if code, ok := firstUnsigned32(group.AVP, avp.ExperimentalResultCode); ok {
				return ExperimentalResultCodeKey, code, true
			}
		}
	}
	return ExperimentalResultCodeKey, 0, false
}

func firstUnsigned32(avps []*diam.AVP, code uint32) (uint32, bool) {
	for _, a := range avps {
		if a != nil && a.Code == code && a.VendorID == 0 && a.Flags&avp.Vbit == 0 {
			v, ok := a.Data.(datatype.Unsigned32)
			return uint32(v), ok
		}
	}
	return 0, false
}

// peerAttrs records addr when it is a single IP address and port. A
// multihomed SCTP peer has several addresses, which network.peer.address
// cannot hold, so it is left out.
func peerAttrs(addr net.Addr) []attribute.KeyValue {
	if addr == nil {
		return nil
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return nil
	}
	return []attribute.KeyValue{
		semconv.NetworkPeerAddress(ap.Addr().Unmap().String()),
		semconv.NetworkPeerPort(int(ap.Port())),
	}
}
