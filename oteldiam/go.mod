module github.com/gomaja/go-diameter/oteldiam

go 1.26.0

require (
	github.com/gomaja/go-diameter v0.0.0-20261223082214-49df2d822f26
	go.opentelemetry.io/otel v1.48.0
	go.opentelemetry.io/otel/log v1.48.0
	go.opentelemetry.io/otel/metric v1.48.0
	go.opentelemetry.io/otel/sdk v1.48.0
	go.opentelemetry.io/otel/sdk/log v1.48.0
	go.opentelemetry.io/otel/sdk/metric v1.48.0
	go.opentelemetry.io/otel/trace v1.48.0
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/go-logr/logr v1.4.4 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/gomaja/go-ctxsync v0.0.0-20261223062723-79a9e45dd342 // indirect
	github.com/gomaja/go-dtls-sctp v0.0.0-20261224170142-8d40a434fc44 // indirect
	github.com/gomaja/go-sctp v0.0.0-20261224165630-d5b2b921bb5f // indirect
	github.com/google/uuid v1.6.0 // indirect
	go.opentelemetry.io/auto/sdk v1.2.2 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/gomaja/go-diameter => ..
