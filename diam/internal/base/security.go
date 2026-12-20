package base

import (
	"time"

	"github.com/gomaja/go-diameter/diam"
)

// ConnectionSecurity prefers the physical generation's immutable evidence.
// Legacy Conn implementations expose only the TLS peer chain.
func ConnectionSecurity(c diam.Conn) diam.SecurityState {
	if tc, ok := diam.ConnAs[diam.TransportConn](c); ok {
		return tc.Security()
	}
	if state := c.TLS(); state != nil {
		return diam.SecurityStateFromTLS(*state, false, time.Time{})
	}
	return diam.SecurityState{}
}
