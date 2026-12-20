package sm

import (
	"crypto/tls"
	"errors"
	"testing"

	"github.com/gomaja/go-diameter/diam"
)

func TestClientRejectsTLSOverSCTP(t *testing.T) {
	for _, network := range []string{"sctp", " SCTP4 ", "sctp6"} {
		cli := &Client{}
		check := func(err error) {
			t.Helper()
			if !errors.Is(err, diam.ErrTLSOverSCTPUnsupported) {
				t.Fatalf("%s: %v", network, err)
			}
		}
		_, err := cli.DialNetworkTLS(network, "bad", "missing", "missing", nil)
		check(err)
		_, err = cli.DialTLSExt(network, "bad", "missing", "missing", 0, nil)
		check(err)
		_, err = cli.DialTLSContext(t.Context(), network, "bad", "missing", "missing", nil)
		check(err)
		cli.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}
		_, err = cli.DialExt(network, "bad", 0, nil)
		check(err)
		_, err = cli.DialContext(t.Context(), network, "bad", nil)
		check(err)
		_, err = cli.DialNetworkBind(network, "bad", "bad")
		check(err)
	}
}
