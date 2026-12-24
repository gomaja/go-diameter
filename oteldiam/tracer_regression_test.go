package oteldiam

import (
	"context"
	"testing"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
)

func TestTracerPassesThroughMissingHeader(t *testing.T) {
	sr, tp := newRecorder(t)
	var calls int
	tr := NewTracer(diam.HandlerFunc(func(_ diam.Conn, _ *diam.Message) { calls++ }), WithTracerProvider(tp))
	tr.ServeDIAM(nil, nil)
	tr.ServeDIAM(nil, &diam.Message{})
	if calls != 2 || len(sr.Ended()) != 0 {
		t.Fatalf("%d handler calls, %d spans", calls, len(sr.Ended()))
	}
}

func TestTracerNilExtractPreservesParent(t *testing.T) {
	type marker struct{}
	req := diam.NewRequest(diam.DeviceWatchdog, 0, nil)
	req.SetContext(context.WithValue(t.Context(), marker{}, true))
	tr := NewTracer(diam.HandlerFunc(func(_ diam.Conn, m *diam.Message) {
		if m.Context().Value(marker{}) != true {
			t.Error("extraction discarded parent")
		}
	}), WithExtract(func(context.Context, *diam.Message) context.Context { return nil }))
	tr.ServeDIAM(nil, req)
}

func TestTracerBoundsResultTypes(t *testing.T) {
	sr, tp := newRecorder(t)
	tr := NewTracer(diam.HandlerFunc(func(diam.Conn, *diam.Message) {}), WithTracerProvider(tp))
	req := diam.NewRequest(diam.DeviceWatchdog, 0, nil)
	for code := uint32(5510); code < 5530; code++ {
		ans := req.Answer(code)
		tr.ServeDIAM(nil, ans)
		if _, err := tr.Send(t.Context(), senderFunc(func(context.Context, *diam.Message) (*diam.Message, error) {
			return ans, nil
		}), req); err != nil {
			t.Fatal(err)
		}
	}
	for i, span := range endedSpans(t, sr, 40) {
		wantAttrs(t, span, semconv.ErrorTypeKey.String("5xxx"), ResultCodeKey.Int64(int64(5510+i/2)))
	}
}

func TestTracerIgnoresVendorResultLookalikes(t *testing.T) {
	m := diam.NewRequest(diam.DeviceWatchdog, 0, nil).Answer(0)
	m.AVP = []*diam.AVP{
		nil,
		{Code: avp.ResultCode, Flags: avp.Vbit, Data: datatype.Unsigned32(diam.UnableToComply)},
		diam.NewAVP(avp.ExperimentalResult, 0, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.ExperimentalResultCode, avp.Vbit, 123, datatype.Unsigned32(5001)),
			diam.NewAVP(avp.ExperimentalResultCode, 0, 0, datatype.Unsigned32(2001)),
		}}),
	}
	if k, code, ok := result(m); !ok || k != ExperimentalResultCodeKey || code != 2001 {
		t.Fatalf("result = %s, %d, %t", k, code, ok)
	}
}
