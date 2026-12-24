package sm

import (
	"testing"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/dict"
)

// An application installed by command index may have no dictionary grammar.
func BenchmarkOverloadUndeclaredCommand(b *testing.B) {
	d := newSMTestDictionary(dict.Base())
	machine, err := New(testMessageErrorSettings(d))
	if err != nil {
		b.Fatal(err)
	}
	conn := newHandshakeConn()
	hs := acceptedHandshake{sm: machine, conn: conn}
	req := diam.NewMessage(7780, diam.RequestFlag, 778, 55, 66, d)
	for b.Loop() {
		hs.rejectOverloadedRequest(req)
		select {
		case <-conn.writes:
		default:
			b.Fatal("missing overload answer")
		}
	}
}
