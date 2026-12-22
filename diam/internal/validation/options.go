// Package validation carries private options between Diameter's validator and
// its internal error-answer builder without exposing a public validation bypass.
package validation

import (
	"strings"

	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
)

// ErrorAnswer is an internal capability; its zero value keeps all checks.
type ErrorAnswer struct{ missingSessionID bool }

// WithoutSessionID is used only when the request's first top-level Session-Id
// was absent or undecodable (RFC 6733 §6.2).
func WithoutSessionID() ErrorAnswer { return ErrorAnswer{missingSessionID: true} }

// MissingSessionID reports the sole presence exception authorized by the builder.
func (o ErrorAnswer) MissingSessionID() bool { return o.missingSessionID }

// NeedsRequestValue identifies command fields for which a zero-filled example
// (RFC 6733 §§7.1.5, 7.5) cannot supply an answer value. RFC 8506 §§3.2,
// 8.2–8.3 reserve request type zero and make the number a request identifier,
// even when its actual value happens to be zero.
func NeedsRequestValue(def *dict.AVP) bool {
	if def.VendorID == 0 && (def.Code == avp.CCRequestType || def.Code == avp.CCRequestNumber) {
		return true
	}
	if def.Data.Type != datatype.EnumeratedType {
		return false
	}
	for _, item := range def.Data.Enum {
		if item.Code == 0 {
			// Some dictionaries list the reserved slot explicitly.
			return strings.EqualFold(strings.TrimSpace(item.Name), "Reserved")
		}
	}
	return true
}
