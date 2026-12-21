module github.com/gomaja/go-diameter/dnsdiam

go 1.26.0

require (
	codeberg.org/miekg/dns v0.6.97
	github.com/gomaja/go-diameter v0.0.0-20261221001138-47edf12a689a
)

require (
	github.com/gomaja/go-ctxsync v0.0.0-20261015170731-23c9cb67b19b // indirect
	github.com/gomaja/go-dtls-sctp v0.0.0-20261220233906-adf53d9bf38c // indirect
	github.com/gomaja/go-sctp v0.0.0-20261220220300-044bb3b675f5 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/gomaja/go-diameter => ../
