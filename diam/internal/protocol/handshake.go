package protocol

import (
	"errors"
	"slices"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/internal/base"
	"github.com/gomaja/go-diameter/diam/internal/watchdog"
)

// ErrUnexpectedPeer identifies configured-host rejection after CEA parsing.
var ErrUnexpectedPeer = errors.New("protocol: unexpected peer identity")

func (c *Core) candidate(es []Effect, in Input) []Effect {
	// A genuine CER owns all later admission decisions (RFC 6733 §§5.3, 5.6).
	c.passiveResponder = false
	var parsed base.CER
	_, err := parsed.Parse(in.Message, base.ParseOptions{Role: base.Server, Security: c.cfg.Security, Dictionary: c.cfg.Dictionary, LocalApplications: c.caps.LocalApplications})
	if err != nil {
		return c.rejectCER(es, in, err)
	}
	if c.cfg.ExpectedHost != "" && !equalIdentity(c.cfg.ExpectedHost, string(parsed.OriginHost)) {
		return c.rejectCER(es, in, errors.New("unexpected remote host"))
	}
	c.caps.CER = copyCER(&parsed)
	c.caps.ParsedApplications = parsed.Applications()
	c.negotiate(string(parsed.OriginHost), string(parsed.OriginRealm), base.AdvertisedApplicationIDs(base.Settings{AuthApplicationID: parsed.AuthApplicationID, AcctApplicationID: parsed.AcctApplicationID, VendorSpecificApplicationID: parsed.VendorSpecificApplicationID}))
	c.candidateToken = c.token()
	c.cer = copyMessage(in.Message)
	e := c.effect(ValidatedCER)
	e.Token = c.candidateToken
	snapshot := c.Snapshot()
	e.Snapshot = &snapshot
	if c.cfg.CandidateDeadlineOwnedByPeer {
		return append(c.stop(es, HandshakeTimer), e)
	}
	return append(es, e)
}
func (c *Core) activate(es []Effect, in Input) []Effect {
	if c.phase != PreCER || c.candidateToken == 0 || in.Token != c.candidateToken {
		return es
	}
	c.candidateToken = 0
	cerMsg := c.cer
	c.cer = nil
	if in.SetWatchdog {
		if in.Watchdog && in.WatchdogInterval < watchdog.MinimumTw {
			in.Message = cerMsg
			in.Err = errors.New("protocol: watchdog interval below minimum")
			return c.fail(es, in, diam.ProtocolCERRejected, diam.UnableToComply)
		}
		c.cfg.Watchdog = in.Watchdog
		c.cfg.WatchdogInterval = in.WatchdogInterval
	}
	handshakeTimeoutChanged := false
	if in.SetHandshakeTimeout {
		if in.HandshakeTimeout < 0 {
			in.Message = cerMsg
			in.Err = errors.New("protocol: negative handshake timeout")
			return c.fail(es, in, diam.ProtocolCERRejected, diam.UnableToComply)
		}
		handshakeTimeoutChanged = in.HandshakeTimeout != c.cfg.HandshakeTimeout
		c.cfg.HandshakeTimeout = in.HandshakeTimeout
	}
	if in.SetClosingTimeout {
		if in.ClosingTimeout < 0 {
			in.Message = cerMsg
			in.Err = errors.New("protocol: negative closing timeout")
			return c.fail(es, in, diam.ProtocolCERRejected, diam.UnableToComply)
		}
		c.cfg.ClosingTimeout = in.ClosingTimeout
	}
	if in.Recovery {
		c.wd.State = watchdog.Down
	}
	answer, err := base.BuildCEA(cerMsg, c.cfg.Local, diam.Success)
	if err != nil {
		in.Message = cerMsg
		in.Err = err
		return c.fail(es, in, diam.ProtocolReplyFailure, diam.Success)
	}
	c.handshakePending = true
	if c.cfg.QueueWrites && !c.cfg.PublishOnWriteComplete {
		// Queued frontends without staged publication commit Open/Publish ahead
		// of asynchronous queue delivery; synchronous and staged-publication
		// frontends use SendingCEA below so Publish waits for physical CEA completion.
		c.phase = Open
		c.admission = c.token()
		es = c.stop(es, HandshakeTimer)
		e := c.effect(Publish)
		e.Token = c.admission
		snapshot := c.Snapshot()
		e.Snapshot = &snapshot
		es = append(es, e)
		return c.send(es, answer, nil, true, false, true, nil, cerMsg)
	}
	c.phase = SendingCEA
	// Ensure SendingCEA has an active handshake bound even if an earlier
	// election stopped HandshakeTimer under CandidateDeadlineOwnedByPeer, and
	// re-arm when Activate changes HandshakeTimeout to a peer-specific value.
	if handshakeTimeoutChanged {
		es = c.stop(es, HandshakeTimer)
	}
	if c.timers[HandshakeTimer].Token == 0 && c.cfg.HandshakeTimeout > 0 {
		es = c.arm(es, HandshakeTimer, in.At, c.cfg.HandshakeTimeout)
	}
	return c.send(es, answer, nil, true, false, true, nil, cerMsg)
}
func (c *Core) handshakeReady() Effect {
	c.callbackReady = true
	e := c.effect(HandshakeReady)
	e.Token = c.admission
	snapshot := c.Snapshot()
	e.Snapshot = &snapshot
	return e
}
func (c *Core) cea(es []Effect, in Input) []Effect {
	r := c.controls[diam.CapabilitiesExchange]
	// RFC 6733 §3: an uncorrelated body report cannot reject a pending CER.
	// Framing failure still terminates independently of exchange ownership.
	fatal := base.FatalHeaderError(in.Error)
	if !fatal && !c.matches(r, in.Message) {
		// Discarding the answer does not make a fatal decoder report recoverable.
		// The selected closure owner still ends the connection.
		fatalInput := in.Error != nil && in.Error.Fatal
		if fatalInput && !c.cfg.ReaderOwnsMessageErrorClosure {
			return c.fail(es, in, diam.ProtocolUnexpectedMessage, 0)
		}
		es = c.discard(es, in, diam.ProtocolUnexpectedMessage, 0)
		es[len(es)-1].Notification.Closing = fatalInput
		return es
	}
	if in.Error != nil {
		c.handshake = newHandshakeResult(in.Error, nil)
		return c.fail(es, in, diam.ProtocolCEARejected, in.Error.ResultCode)
	}
	if err := base.ValidateMessage(in.Message); err != nil {
		c.handshake = newHandshakeResult(err, nil)
		kind := base.AnswerErrorKind(in.Message)
		if base.ValidateHeader(in.Message) != nil {
			kind = diam.ProtocolInvalidHeader
		}
		return c.fail(es, in, kind, err.ResultCode)
	}
	var parsed base.CEA
	err := parsed.Parse(in.Message, base.ParseOptions{Role: base.Client, Security: c.cfg.Security, Dictionary: c.cfg.Dictionary, LocalApplications: c.caps.LocalApplications})
	c.handshake = newHandshakeResult(err, &parsed)
	if err != nil {
		var code uint32
		var failed *base.ErrFailedResultCode
		var malformed *diam.MessageError
		if errors.As(err, &failed) {
			code = failed.ResultCode
		} else if errors.Is(err, base.ErrNoCommonSecurity) {
			code = diam.NoCommonSecurity
		} else if errors.As(err, &malformed) {
			code = malformed.ResultCode
		}
		return c.fail(es, in, diam.ProtocolCEARejected, code)
	}
	if c.cfg.ExpectedHost != "" && !equalIdentity(c.cfg.ExpectedHost, string(parsed.OriginHost)) {
		c.handshake = newHandshakeResult(ErrUnexpectedPeer, &parsed)
		return c.fail(es, in, diam.ProtocolCEARejected, 0)
	}
	es = append(es, c.consumed(in.Message))
	es = c.settle(es, r)
	// Synchronous frontends complete their initial CER write before opening
	// the connection, publishing peer metadata, or invoking OnHandshake.
	if !c.cfg.QueueWrites && !r.written && r.writers != 0 {
		es = c.stop(es, RetryTimer)
		hdr := *in.Message.Header
		c.earlyCEA = &hdr
		c.earlyCEAParsed = copyCEA(&parsed)
		c.earlyCEAApps = slices.Clone(parsed.Applications())
		return es
	}
	return c.completeCEA(es, in.Message.Header, &parsed, parsed.Applications())
}

func (c *Core) completeCEA(es []Effect, header *diam.Header, parsed *base.CEA, apps []uint32) []Effect {
	es = c.stop(es, HandshakeTimer)
	es = c.stop(es, RetryTimer)
	c.caps.CEA = copyCEA(parsed)
	h := *header
	c.completedCEA = &h
	c.caps.ParsedApplications = slices.Clone(apps)
	c.negotiate(string(parsed.OriginHost), string(parsed.OriginRealm), base.AdvertisedApplicationIDs(base.Settings{AuthApplicationID: parsed.AuthApplicationID, AcctApplicationID: parsed.AcctApplicationID, VendorSpecificApplicationID: parsed.VendorSpecificApplicationID}))
	c.phase = Open
	c.handshakePending = true
	c.admission = c.token()
	e := c.effect(Publish)
	e.Token = c.admission
	snapshot := c.Snapshot()
	e.Snapshot = &snapshot
	return append(es, e, c.handshakeReady())
}
func (c *Core) rejectCER(es []Effect, in Input, err error) []Effect {
	code := uint32(diam.UnableToComply)
	if errors.Is(err, base.ErrNoCommonApplication) {
		code = diam.NoCommonApplication
	}
	if errors.Is(err, base.ErrNoCommonSecurity) {
		code = diam.NoCommonSecurity
	}
	var me *diam.MessageError
	if errors.As(err, &me) {
		return c.reject(es, in, diam.ProtocolCERRejected, me)
	}
	answer, buildErr := base.BuildCEA(in.Message, c.cfg.Local, code)
	if buildErr != nil {
		return c.failedRejection(es, in, diam.ProtocolCERRejected, code, buildErr)
	}
	c.terminal = true
	n := Notification{Protocol: diam.ProtocolCERRejected, ResultCode: code, ReplyCode: code, Closing: true, Message: metadata(in.Message), CauseError: copyHandshakeError(err)}
	return c.send(es, answer, nil, true, true, false, &n)
}
