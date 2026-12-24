module github.com/gomaja/go-diameter/dnsdiam

go 1.26.0

require (
	codeberg.org/miekg/dns v0.6.97
	github.com/gomaja/go-diameter v0.0.0-20261223082214-49df2d822f26
)

require (
	github.com/gomaja/go-ctxsync v0.0.0-20261223062723-79a9e45dd342 // indirect
	github.com/gomaja/go-dtls-sctp v0.0.0-20261224170142-8d40a434fc44 // indirect
	github.com/gomaja/go-sctp v0.0.0-20261224165630-d5b2b921bb5f // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/gomaja/go-diameter => ..
