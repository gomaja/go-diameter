package protocol

import (
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/internal/watchdog"
)

func TestUnknownCommandClassificationAndWatchdogParity(t *testing.T) {
	for _, validate := range []bool{false, true} {
		t.Run("validate="+map[bool]string{false: "false", true: "true"}[validate], func(t *testing.T) {
			c := opened(t, func(cfg *Config) {
				cfg.Watchdog = true
				cfg.WatchdogInterval = 6 * time.Second
				cfg.ValidateRequests = validate
			})
			_ = probe(t, c)
			tick(t, c)
			if got := c.Snapshot().Watchdog().State; got != watchdog.Suspect {
				t.Fatalf("watchdog state = %s, want SUSPECT", got)
			}

			// Supported application (4) unknown command 999 must classify as
			// ProtocolUnsupportedCommand and credit validActivity (SUSPECT -> OKAY)
			// identically regardless of ValidateRequests.
			unknownReq := diam.NewRequest(999, 4, c.cfg.Dictionary)
			unknownReq.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("remote.example")))
			unknownReq.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example")))
			in := receive(unknownReq)
			in.Unhandled = true
			in.At = epoch.Add(13 * time.Second)
			es := c.Handle(in)

			var foundSend bool
			var foundFailback bool
			for _, e := range es {
				if e.Kind == Send {
					foundSend = true
					if e.Notification.Protocol != diam.ProtocolUnsupportedCommand || e.Notification.ResultCode != diam.CommandUnsupported {
						t.Fatalf("Send notice = (%s, %d), want (%s, %d)",
							e.Notification.Protocol, e.Notification.ResultCode, diam.ProtocolUnsupportedCommand, diam.CommandUnsupported)
					}
				}
				if e.Kind == Notify && e.Notification.Kind == WatchdogNotice && e.Notification.Watchdog == watchdog.Okay {
					foundFailback = true
				}
			}
			if !foundSend {
				t.Fatal("expected 3001 Send effect for unknown command")
			}
			if !foundFailback || c.Snapshot().Watchdog().State != watchdog.Okay {
				t.Fatalf("unknown command for supported app did not recover SUSPECT->OKAY (validate=%t): state=%s failback=%t",
					validate, c.Snapshot().Watchdog().State, foundFailback)
			}
		})
	}
}

func TestReopenDiscardsApplicationRequestBeforeValidateRequests(t *testing.T) {
	newReopenCore := func(t *testing.T) *Core {
		t.Helper()
		c := opened(t, func(cfg *Config) {
			cfg.Watchdog = true
			cfg.WatchdogInterval = 6 * time.Second
			cfg.Recovery = true
			cfg.ValidateRequests = true
		})
		if got := c.Snapshot().Watchdog().State; got != watchdog.Reopen {
			t.Fatalf("state = %s, want REOPEN", got)
		}
		return c
	}

	t.Run("unknown command discarded", func(t *testing.T) {
		c := newReopenCore(t)
		req := diam.NewRequest(999, 4, c.cfg.Dictionary)
		in := receive(req)
		in.Unhandled = true
		in.At = epoch.Add(time.Second)
		es := c.Handle(in)
		for _, e := range es {
			if e.Kind == Send || e.Kind == Admit {
				t.Fatalf("unexpected application work during REOPEN: %+v", e)
			}
		}
		find(t, es, Discard)
	})

	t.Run("recoverable application decode error discarded", func(t *testing.T) {
		c := newReopenCore(t)
		req := diam.NewRequest(diam.CreditControl, 4, c.cfg.Dictionary)
		in := receive(req)
		in.ErrorInput = true
		in.Error = &diam.MessageError{ResultCode: diam.InvalidAVPLength, Fatal: false}
		in.At = epoch.Add(time.Second)
		es := c.Handle(in)
		for _, e := range es {
			if e.Kind == Send || e.Kind == Admit || e.Kind == Close {
				t.Fatalf("unexpected reply/admit/close for recoverable app decode error in REOPEN: %+v", e)
			}
		}
		find(t, es, Discard)
	})

	t.Run("fatal framing error still closes during REOPEN", func(t *testing.T) {
		c := newReopenCore(t)
		in := receive(nil)
		in.ErrorInput = true
		in.Error = &diam.MessageError{ResultCode: diam.InvalidMessageLength, Fatal: true}
		in.At = epoch.Add(time.Second)
		es := c.Handle(in)
		find(t, es, Close)
	})
}
