module github.com/gomaja/go-diameter

go 1.26.0

require (
	github.com/gomaja/go-dtls-sctp v0.0.0-20261223065635-86f17142624d
	github.com/gomaja/go-sctp v0.0.0-20261223064617-7f657bb482d7
	golang.org/x/sys v0.51.0
)

require github.com/gomaja/go-ctxsync v0.0.0-20261223062723-79a9e45dd342 // indirect

// Versions the Go module proxy still serves from before this repository
// was maintained here. The module is followed on its main branch.
retract (
	v3.0.2+incompatible // superseded: go get github.com/gomaja/go-diameter@main
	v2.0.3+incompatible // superseded: go get github.com/gomaja/go-diameter@main
	[v1.0.0, v1.1.1] // superseded: go get github.com/gomaja/go-diameter@main
)
