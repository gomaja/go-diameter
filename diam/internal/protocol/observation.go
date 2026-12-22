package protocol

import (
	"sync/atomic"

	"github.com/gomaja/go-diameter/diam"
)

// ExchangeObservation belongs to an adapter generation. A rejected initial
// CER can produce a protocol notice before a handshake is pending. A later
// terminal notice must not report that failure twice.
type ExchangeObservation struct{ finished atomic.Bool }

func (x *ExchangeObservation) Result(n Notification) (diam.EventKind, diam.Reason) {
	reason := diam.ReasonProtocolRejected
	switch {
	case n.Protocol == diam.ProtocolHandshakeTimeout || n.Kind == HandshakeNotice && n.Outcome == TimedOut:
		reason = diam.ReasonTimeout
	case n.Protocol == diam.ProtocolCERRejected || n.Protocol == diam.ProtocolCEARejected || n.Protocol == diam.ProtocolHandshakeState:
	case n.Kind == HandshakeNotice:
		if n.Outcome == Completed && n.Handshake.Err() == nil {
			reason = diam.ReasonNone
		} else if n.Outcome == Cancelled {
			reason = diam.ReasonCanceled
		}
	default:
		return diam.EventUnknown, diam.ReasonNone
	}
	if !x.finished.CompareAndSwap(false, true) {
		return diam.EventUnknown, diam.ReasonNone
	}
	if reason == diam.ReasonNone {
		return diam.EventCapabilitiesCompleted, reason
	}
	return diam.EventCapabilitiesFailed, reason
}

// Fail finishes an exchange observation with an explicit failure reason when
// no terminal capability result has been emitted yet.
func (x *ExchangeObservation) Fail(reason diam.Reason) (diam.EventKind, diam.Reason) {
	if !x.finished.CompareAndSwap(false, true) {
		return diam.EventUnknown, diam.ReasonNone
	}
	if reason == diam.ReasonNone {
		reason = diam.ReasonInternalError
	}
	return diam.EventCapabilitiesFailed, reason
}
