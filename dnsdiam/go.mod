module github.com/gomaja/go-diameter/dnsdiam

go 1.26.0

require (
	codeberg.org/miekg/dns v0.6.97
	github.com/gomaja/go-diameter v0.0.0-20261223082214-49df2d822f26
)

require (
	github.com/gomaja/go-ctxsync v0.0.0-20261223062723-79a9e45dd342 // indirect
	github.com/gomaja/go-dtls-sctp v0.0.0-20261223065635-86f17142624d // indirect
	github.com/gomaja/go-sctp v0.0.0-20261223064617-7f657bb482d7 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/gomaja/go-diameter => ..
