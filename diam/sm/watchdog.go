package sm

import (
	"fmt"
	"math"
	"math/rand"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/internal/transport"
	"github.com/gomaja/go-diameter/diam/internal/watchdog"
	"github.com/gomaja/go-diameter/diam/sm/smparser"
)

// WatchdogConfig configures RFC 3539 / RFC 6733 §5.5 watchdog supervision for
// a single connection generation.
type WatchdogConfig struct {
	// Enabled turns RFC 3539 watchdog supervision on or off for the connection.
	Enabled bool
	// Interval is RFC 3539 §3.4.1 [1] Twinit. Zero uses 30s when Enabled is
	// true. Values below 6s are rejected when Enabled is true.
	Interval time.Duration
	// Stream selects the outgoing SCTP stream for DWR probes. Valid negotiated
	// SCTP stream identifiers satisfy 0 <= Stream < outboundStreams (max 65534
	// per RFC 9260 §5.1.1/§6.5). Ignored on TCP/TLS stream transports.
	Stream uint
	// WriteTimeout optionally bounds outgoing DWR probe writes independently of
	// Server.WriteTimeout / Client.WriteTimeout. Zero inherits the transport's
	// WriteTimeout (no extra deadline). Negative values are rejected.
	WriteTimeout time.Duration
	// OnEvent optionally overrides Settings.OnWatchdogConnEvent (for accepted
	// connections) or Client watchdog callbacks (for dialed connections).
	// When nil, the parent StateMachine or Client callback configuration is used.
	OnEvent func(diam.Conn, WatchdogEvent)
}

// WatchdogPeer describes the validated peer identity and capabilities from an
// accepted CER when selecting per-peer watchdog policy via Settings.SelectWatchdog.
type WatchdogPeer struct {
	Conn               diam.Conn
	OriginHost         datatype.DiameterIdentity
	OriginRealm        datatype.DiameterIdentity
	HostIPAddresses    []datatype.Address
	OriginStateID      uint32
	HasOriginStateID   bool
	Applications       []uint32
	CommonApplications []uint32
	Security           diam.SecurityState
	CER                *smparser.CER
}

// WatchdogSelector selects the RFC 3539 watchdog policy for an accepted
// connection generation after its CER validates and before CEA is built or sent.
// Returning a non-nil error or an invalid WatchdogConfig rejects the CER with
// DIAMETER_UNABLE_TO_COMPLY (5012) and closes the connection without opening it.
type WatchdogSelector func(peer WatchdogPeer, base WatchdogConfig) (WatchdogConfig, error)

func validateWatchdogConfig(cfg WatchdogConfig, timing *watchdogTiming, c diam.Conn) (time.Duration, error) {
	// RFC 9260 §5.1.1/§6.5: a 16-bit negotiated outbound stream count holds at
	// most 65535 streams (identifiers 0..65534).
	if cfg.Stream >= math.MaxUint16 {
		return 0, fmt.Errorf("watchdog stream %d exceeds SCTP maximum %d", cfg.Stream, math.MaxUint16-1)
	}
	if cfg.WriteTimeout < 0 {
		return 0, fmt.Errorf("negative watchdog write timeout %s", cfg.WriteTimeout)
	}
	if !cfg.Enabled {
		return 0, nil
	}
	twinit := cfg.Interval
	if twinit == 0 {
		twinit = watchdog.DefaultTw
	}
	floor, _ := timing.parameters()
	if twinit < floor {
		return 0, fmt.Errorf("watchdog interval %s is below RFC 3539 §3.4.1 minimum %s", twinit, floor)
	}
	if err := validateWatchdogStream(cfg.Stream, c); err != nil {
		return 0, err
	}
	return twinit, nil
}

func validateWatchdogStream(stream uint, c diam.Conn) error {
	if c == nil {
		return nil
	}
	if ms, ok := diam.ConnAs[interface{ OutboundStreams() uint16 }](c); ok {
		if out := ms.OutboundStreams(); out > 0 && stream >= uint(out) {
			return fmt.Errorf("watchdog stream %d out of range for %d negotiated SCTP outbound streams (0 <= stream < %d)", stream, out, out)
		}
	}
	return nil
}

type watchdogTiming struct {
	floor  time.Duration
	jitter time.Duration
}

func (t *watchdogTiming) parameters() (floor, jitter time.Duration) {
	if t != nil {
		return t.floor, t.jitter
	}
	return watchdog.MinimumTw, watchdog.DefaultJitter
}

func jitteredTw(twinit, jitter time.Duration) time.Duration {
	return watchdog.Tw(twinit, jitter, rand.Int63n)
}

// connectionDone honors the first wrapper exposing either lifecycle interface.
// At the same layer DispatchDone takes precedence and avoids CloseNotify's TCP
// read pump. An outer CloseNotifier still intercepts closure.
func connectionDone(c diam.Conn) <-chan struct{} {
	for c != nil {
		switch n := c.(type) {
		case interface{ DispatchDone() <-chan struct{} }:
			return n.DispatchDone()
		case diam.CloseNotifier:
			return n.CloseNotify()
		case interface{ Unwrap() diam.Conn }:
			c = n.Unwrap()
		default:
			return nil
		}
	}
	return nil
}

// clientConnectionDone preserves an outer wrapper's CloseNotify interception.
// Native byte streams report terminal reads before concurrent callbacks drain,
// without reading while a sequential callback or dispatch admission is blocked.
func clientConnectionDone(c diam.Conn) <-chan struct{} {
	for c != nil {
		if done, ok := transport.ReadDone(c); ok {
			return done
		}
		if n, ok := c.(diam.CloseNotifier); ok {
			return n.CloseNotify()
		}
		if n, ok := c.(interface{ Unwrap() diam.Conn }); ok {
			c = n.Unwrap()
		} else {
			return nil
		}
	}
	return nil
}

// orderedConnectionDone returns a channel that closes only after every message
// read before transport EOF has completed dispatch admission, falling back to
// private ReadDone (for clients) or CloseNotify when OrderedEOF is absent.
func orderedConnectionDone(c diam.Conn, client bool) <-chan struct{} {
	for c != nil {
		if done, ok := transport.OrderedEOF(c); ok {
			return done
		}
		if client {
			if done, ok := transport.ReadDone(c); ok {
				return done
			}
		}
		if n, ok := c.(diam.CloseNotifier); ok {
			return n.CloseNotify()
		}
		if n, ok := c.(interface{ Unwrap() diam.Conn }); ok {
			c = n.Unwrap()
		} else {
			return nil
		}
	}
	return nil
}

func localCloseNotification(c diam.Conn) <-chan struct{} {
	for c != nil {
		if done, ok := transport.LocalClosed(c); ok {
			return done
		}
		if n, ok := c.(interface{ Unwrap() diam.Conn }); ok {
			c = n.Unwrap()
		} else {
			return nil
		}
	}
	return nil
}

func deferWriteClose(c diam.Conn) transport.WriteCloseGuard {
	for c != nil {
		if guard, ok := transport.DeferWriteClose(c); ok {
			return guard
		}
		if n, ok := c.(interface{ Unwrap() diam.Conn }); ok {
			c = n.Unwrap()
		} else {
			return transport.WriteCloseGuard{}
		}
	}
	return transport.WriteCloseGuard{}
}
