package oteldiam

import (
	"context"
	"testing"

	"github.com/gomaja/go-diameter/diam"
	"go.opentelemetry.io/otel/sdk/metric"
)

func BenchmarkTracer(b *testing.B) {
	req := diam.NewRequest(diam.DeviceWatchdog, 0, nil)
	ans := req.Answer(diam.Success)
	send := senderFunc(func(context.Context, *diam.Message) (*diam.Message, error) { return ans, nil })
	for _, metrics := range []bool{false, true} {
		var opts []Option
		name := "Trace"
		if metrics {
			name = "TraceMetrics"
			mp := metric.NewMeterProvider(metric.WithReader(metric.NewManualReader()))
			defer func() { _ = mp.Shutdown(context.Background()) }()
			opts = append(opts, WithMeterProvider(mp))
		}
		tr := NewTracer(diam.HandlerFunc(func(diam.Conn, *diam.Message) {}), opts...)
		b.Run(name+"/Send", func(b *testing.B) {
			for b.Loop() {
				if _, err := tr.Send(b.Context(), send, req); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(name+"/Answer", func(b *testing.B) {
			for b.Loop() {
				ans.SetContext(b.Context())
				tr.ServeDIAM(nil, ans)
			}
		})
	}
}
