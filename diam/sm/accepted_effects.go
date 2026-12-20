package sm

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/internal/base"
	"github.com/gomaja/go-diameter/diam/internal/parserbridge"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
	"github.com/gomaja/go-diameter/diam/internal/watchdog"
	"github.com/gomaja/go-diameter/diam/sm/smparser"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

// fromValidatedCER is smparser's private conversion; smparser installs it
// before this package initializes.
var fromValidatedCER = parserbridge.CER[*smparser.CER]()
var fromValidatedCEA = parserbridge.CEA[*smparser.CEA]()

func (s *acceptedHandshake) run(batch acceptedBatch) {
	var timedHandshake *protocol.Notification
	pendingClose := false
	completed := false
	for _, e := range batch.effects {
		if e.Kind == protocol.Close {
			pendingClose = true
			break
		}
	}
	defer func() {
		if !completed {
			// Ensure terminal cleanup still runs even if a user observer
			// callback panics or terminates via runtime.Goexit().
			for _, e := range batch.effects {
				if e.Kind == protocol.Notify && e.Notification.Kind == protocol.DisconnectNotice {
					s.completeDisconnect(e.Token, e.Notification)
				}
			}
			if pendingClose {
				if requests := pendingRequests(s.conn); requests != nil {
					requests.CloseAdmission()
				}
				if w := s.watchdogState(); w != nil {
					w.latchStop()
				}
				s.conn.Close()
			}
		}
		if timedHandshake != nil {
			s.completeHandshake(*timedHandshake, batch.input)
		}
		s.releaseBatchHandlers(batch)
		for _, o := range batch.observers {
			o.finish()
		}
	}()
	hasDisconnectNotice := false
	for _, e := range batch.effects {
		if e.Kind == protocol.Notify && e.Notification.Kind == protocol.DisconnectNotice {
			hasDisconnectNotice = true
			break
		}
	}
	if batch.releaseDispatch && !hasDisconnectNotice {
		batch.input.Message.BeginDispatch()()
	}
	for _, m := range batch.overloaded {
		s.enqueueOverloadRejection(m)
	}
	for _, m := range batch.droppedAnswers {
		logMessage(s.conn, m, slog.LevelError, "sm: application answer queue full; answer discarded without consuming request ownership", nil)
	}
	if batch.input.Kind == protocol.TimerExpired && batch.input.Timer == protocol.WatchdogTimer {
		if w := s.watchdogState(); w != nil {
			terminal := false
			for _, e := range batch.effects {
				if e.Kind == protocol.Close {
					terminal = true
				}
			}
			if terminal {
				w.mu.Lock()
				if w.stopped.Load() || s.conn.Closed() {
					// Stop cancels stale timeout publication, not the committed
					// batch's dispatch, writer-pin or waiter obligations.
					pendingClose = false
					for i, e := range batch.effects {
						if e.Kind == protocol.Close || e.Kind == protocol.Notify && (e.Notification.Protocol == diam.ProtocolWatchdogTimeout || e.Notification.Kind == protocol.WatchdogNotice) {
							batch.effects[i] = protocol.Effect{Kind: protocol.Discard}
						}
					}
				} else {
					w.closing.Add(1)
					defer w.closing.Done()
				}
				w.mu.Unlock()
			}
		}
	}
	// Logs complete before the corresponding Close and observer publication.
	for i, e := range batch.effects {
		var observer *acceptedObservation
		if i < len(batch.observers) {
			observer = batch.observers[i]
		}
		recorded := false
		if s.client != nil && e.Kind == protocol.Notify && e.Notification.Protocol == diam.ProtocolRejectedDWA {
			// Client's rejection warning precedes its invalid-answer callback;
			// malformed DWA diagnostics follow that callback.
			observer.wait()
			s.record(batch.input, e.Notification)
			recorded = true
		}
		if e.Kind == protocol.Notify {
			if k, r := s.exchange.Result(e.Notification); k != diam.EventUnknown {
				diam.ObserveCapabilities(s.conn, k, r)
			}
			switch e.Notification.Protocol {
			case diam.ProtocolInvalidDWA, diam.ProtocolRejectedDWA:
				observer.call(func() { s.emit(WatchdogInvalidAnswer) })
			case diam.ProtocolWatchdogTimeout:
				observer.call(func() { s.emit(WatchdogTimedOut) })
			}
		}
		if e.Kind == protocol.Notify && e.Notification.Protocol != "" && e.Notification.Protocol != diam.ProtocolDisconnectTimeout {
			if batch.input.Kind != protocol.WriteResult && !recorded {
				s.record(batch.input, e.Notification)
			} else if e.Notification.Protocol == diam.ProtocolUnsupportedCommand || e.Notification.Protocol == diam.ProtocolUnsupportedApplication || e.Notification.Diagnostic == "external-reject-cer" && e.Notification.Reply == diam.ProtocolReplyWritten {
				s.record(batch.input, e.Notification)
			}
			n := e.Notification
			if n.Reply == diam.ProtocolReplyFailed && batch.input.Kind != protocol.WriteResult {
				text := "sm: error answer failed"
				switch n.Protocol {
				case diam.ProtocolCERRejected:
					text = "sm: CEA failed; closing connection"
				case diam.ProtocolReplyFailure:
					switch {
					case batch.input.Message != nil && batch.input.Message.Header != nil && batch.input.Message.Header.CommandCode == diam.DeviceWatchdog:
						text = "sm: DWA failed"
					case batch.input.Message != nil && batch.input.Message.Header != nil && batch.input.Message.Header.CommandCode == diam.DisconnectPeer:
						text = "sm: DPA failed; closing connection"
					default:
						text = "sm: CEA failed; closing connection"
					}
				}
				err := batch.input.Err
				if err == nil && n.Diagnostic == "external-message-error" {
					err = n.CauseError
				}
				if err == nil {
					err = fmt.Errorf("required Diameter reply could not be built")
				}
				logMessage(s.conn, batch.input.Message, slog.LevelError, text, err)
			}
			rejectedCER := n.Reply == diam.ProtocolReplyWritten && n.Protocol != diam.ProtocolCERRejected && n.Protocol != diam.ProtocolReplyFailure || n.Reply == diam.ProtocolReplyFailed && (n.Protocol == diam.ProtocolInvalidRequest || n.Protocol == diam.ProtocolUnsupportedAVP)
			if n.Diagnostic == "reject-cer" && n.Closing && rejectedCER && batch.input.Message != nil && batch.input.Message.Header.CommandCode == diam.CapabilitiesExchange {
				logMessage(s.conn, batch.input.Message, slog.LevelWarn, "sm: rejected CER; closing connection", diam.NewProtocolError(n.Protocol, n.ResultCode))
			}
		}
		if e.Kind == protocol.Notify && e.Notification.Kind == protocol.DisconnectNotice {
			s.completeDisconnect(e.Token, e.Notification)
		}
	}
	if batch.releaseDispatch && hasDisconnectNotice {
		batch.input.Message.BeginDispatch()()
	}
	for i, e := range batch.effects {
		var observer *acceptedObservation
		if i < len(batch.observers) {
			observer = batch.observers[i]
		}
		switch e.Kind {
		case protocol.ValidatedCER:
			s.selectWatchdog(e)
		case protocol.RunHook:
			func() {
				returned := false
				defer func() {
					if !returned {
						logMessage(s.conn, e.Message, slog.LevelError, "sm: protocol hook terminated without returning; closing connection", nil)
						s.apply(protocol.Input{Kind: protocol.Abort})
					}
				}()
				hook := s.sm.cfg.OnDWR
				if e.Message.Header.CommandCode == diam.CapabilitiesExchange {
					hook = s.sm.cfg.OnCER
				}
				if hook != nil {
					hook(s.conn, e.Message)
				}
				returned = true
				s.apply(protocol.Input{Kind: protocol.Continue, Token: e.Token, Message: e.Message, TransportClosed: s.conn.Closed()})
			}()
		case protocol.Publish:
			caps := e.Snapshot.Capabilities()
			var meta *smpeer.Metadata
			if s.client != nil {
				cea, _ := fromValidatedCEA(caps.CEA, caps.ParsedApplications, nil)
				meta = smpeer.FromCEA(cea)
			} else {
				meta = smpeer.FromCER(fromValidatedCER(caps.CER, caps.ParsedApplications))
			}
			// Serialize metadata publication atomically with Abort/Close under
			// s.mu so cancellation cannot leave stale peer metadata installed
			// on a closed generation.
			s.mu.Lock()
			if !s.conn.Closed() && s.core.Phase() == protocol.Open && (e.Token == 0 || s.core.AdmissionToken() == e.Token) {
				ctx := s.conn.Context()
				if ctx == nil {
					ctx = context.Background()
				}
				s.conn.SetContext(smpeer.NewContext(context.WithValue(ctx, advertisedAppsKey{}, caps.LocalApplications), meta))
				s.published = true
				s.publishedToken = e.Token
				s.publishedMeta = meta
			}
			s.mu.Unlock()
		case protocol.FreezeAdmission:
			// Every selected Send still receives a terminal writer result when
			// transport closure wins the join, disposing its core-owned pin.
			s.joinWatchdog()
		case protocol.Send:
			// On bounded-concurrency connections, decouple valid DWA replies
			// (whose BeginDispatch barrier is already released) onto a bounded
			// reply writer so a write-stalled transport cannot exhaust ctrlSem
			// and block inbound reads of watchdogs, disconnect exchanges, or
			// matched application answers. Required protocol error replies
			// (e.Notification.Protocol != "") stay synchronous to preserve
			// admission-barrier ordering and overlapping OnProtocolError hooks.
			if !e.CloseAfter && e.AnswerHook && e.Notification.Protocol == "" &&
				e.Message != nil && e.Message.Header != nil &&
				e.Message.Header.CommandFlags&diam.RequestFlag == 0 &&
				e.Message.Header.CommandCode == diam.DeviceWatchdog &&
				s.enqueueControlReply(e, batch.input, observer) {
				continue
			}
			s.send(e, batch.input, observer)
		case protocol.ReserveIDs:
			s.reserveControlIDs(e.Token)
		case protocol.ReleaseIDs:
			if requests := pendingRequests(s.conn); requests != nil {
				requests.ReleaseControlHopByHop(e.Reservation.Hop)
			}
			if s.hopAlloc != nil {
				s.hopAlloc.Release(e.Reservation.Hop)
			}
		case protocol.HandshakeReady:
			s.mu.Lock()
			valid := !s.conn.Closed() && s.core.Phase() == protocol.Open && s.published && (e.Token == 0 || (s.publishedToken == e.Token && s.core.AdmissionToken() == e.Token))
			meta := s.publishedMeta
			s.mu.Unlock()
			if !valid {
				continue
			}
			func() {
				returned := false
				defer func() {
					if !returned {
						err := fmt.Errorf("sm: OnHandshake terminated without returning")
						logMessage(s.conn, batch.input.Message, slog.LevelError, "sm: OnHandshake terminated; closing connection", err)
						if s.client != nil {
							s.finishHandshake(err)
						}
						s.apply(protocol.Input{Kind: protocol.Abort})
						return
					}
					s.sm.registerAcceptedWatchdog(s)
					s.apply(protocol.Input{Kind: protocol.ReleaseAdmission, Token: e.Token})
				}()
				if s.sm.cfg.OnHandshake != nil {
					if meta == nil {
						meta, _ = smpeer.FromContext(s.conn.Context())
					}
					s.sm.cfg.OnHandshake(s.conn, meta)
				}
				returned = true
			}()
		case protocol.Admit:
			m := e.Message
			h, _ := s.sm.mux.Handler(m)
			if m.Header.CommandFlags&diam.RequestFlag != 0 {
				batch.handlers--
			}
			s.serveApplication(h, m)
		case protocol.Hold:
			// Native BeginDispatch retains the handshake barrier. Direct callers can
			// retry after the current callback; no asynchronous application dispatch.
		case protocol.CompleteRequest:
			// Already committed atomically under s.mu in prepareLockedWithMessage.
		case protocol.Notify:
			if s.client != nil && e.Notification.Kind == protocol.HandshakeNotice && e.Notification.Outcome == protocol.TimedOut {
				// Timeout observers finish before Dial returns, including the
				// protocol observer below.
				notice := e.Notification
				timedHandshake = &notice
				continue
			}
			if e.Notification.Protocol == diam.ProtocolDisconnectTimeout {
				in := batch.input
				if e.Message != nil {
					in.Message = e.Message
				}
				s.record(in, e.Notification)
			}
			if e.Notification.Protocol != "" {
				m, n := batch.input.Message, e.Notification
				holdCER := m != nil && m.Header != nil && m.Header.CommandCode == diam.CapabilitiesExchange && batch.input.Error == nil && (n.Protocol == diam.ProtocolCERRejected || n.Protocol == diam.ProtocolReplyFailure || n.Protocol == diam.ProtocolUnexpectedMessage || n.Protocol == diam.ProtocolHandshakeState)
				if !holdCER {
					m.BeginDispatch()()
				}
			}
			observer.call(func() { s.notify(e, batch.input) })
		case protocol.Close:
			pendingClose = false
			if requests := pendingRequests(s.conn); requests != nil {
				requests.CloseAdmission()
			}
			if w := s.watchdogState(); w != nil {
				w.latchStop()
			}
			s.conn.Close()
		}
	}
	completed = true
	for len(batch.following) != 0 {
		next := batch.following[0]
		batch.following = batch.following[1:]
		s.run(next)
	}
	if timedHandshake != nil {
		notice := *timedHandshake
		timedHandshake = nil
		s.completeHandshake(notice, batch.input)
	}
}

func (s *acceptedHandshake) selectWatchdog(e protocol.Effect) {
	caps := e.Snapshot.Capabilities()
	cer := fromValidatedCER(caps.CER, caps.ParsedApplications)
	var osid uint32
	var hasOSID bool
	if caps.CER != nil && caps.CER.OriginStateID != nil {
		if v, ok := caps.CER.OriginStateID.Data.(datatype.Unsigned32); ok {
			osid, hasOSID = uint32(v), true
		}
	}
	peer := WatchdogPeer{
		Conn:               s.conn,
		OriginHost:         datatype.DiameterIdentity(caps.Host),
		OriginRealm:        datatype.DiameterIdentity(caps.Realm),
		HostIPAddresses:    base.CloneAddresses(cer.HostIPAddresses),
		OriginStateID:      osid,
		HasOriginStateID:   hasOSID,
		Applications:       caps.RemoteApplications,
		CommonApplications: caps.CommonApplications,
		Security:           caps.Security,
		CER:                cer,
	}
	baseCfg := WatchdogConfig{
		Enabled:  s.sm.watchdog != nil,
		Interval: s.sm.cfg.WatchdogInterval,
		Stream:   s.sm.cfg.WatchdogStream,
		OnEvent:  s.sm.cfg.OnWatchdogConnEvent,
	}
	if s.sm.watchdog != nil {
		baseCfg.Interval = s.sm.watchdog.twinit
	}
	var chosen WatchdogConfig
	var selectErr error
	completed := false
	func() {
		defer func() {
			if p := recover(); p != nil {
				selectErr = fmt.Errorf("sm: SelectWatchdog panicked: %v", p)
				completed = true
			} else if !completed {
				selectErr = fmt.Errorf("sm: SelectWatchdog terminated without returning")
				s.apply(protocol.Input{Kind: protocol.RejectCandidate, Token: e.Token, ResultCode: diam.UnableToComply})
			}
		}()
		chosen, selectErr = s.sm.cfg.SelectWatchdog(peer, baseCfg)
		completed = true
	}()
	if selectErr != nil {
		logMessage(s.conn, nil, slog.LevelError, "sm: SelectWatchdog rejected CER; closing connection", selectErr)
		s.apply(protocol.Input{Kind: protocol.RejectCandidate, Token: e.Token, ResultCode: diam.UnableToComply})
		return
	}
	twinit, err := validateWatchdogConfig(chosen, s.sm.cfg.watchdogTiming, s.conn)
	if err != nil {
		logMessage(s.conn, nil, slog.LevelError, "sm: SelectWatchdog returned invalid watchdog config; closing connection", err)
		s.apply(protocol.Input{Kind: protocol.RejectCandidate, Token: e.Token, ResultCode: diam.UnableToComply})
		return
	}
	var policy *watchdogPolicy
	var interval time.Duration
	if chosen.Enabled {
		_, jitter := s.sm.cfg.watchdogTiming.parameters()
		onEvent := chosen.OnEvent
		if onEvent == nil {
			onEvent = s.sm.cfg.OnWatchdogConnEvent
		}
		policy = &watchdogPolicy{twinit: twinit, jitter: jitter, stream: chosen.Stream, writeTimeout: chosen.WriteTimeout, onEvent: onEvent}
		interval = max(twinit, watchdog.MinimumTw)
	}
	s.mu.Lock()
	s.policy = policy
	s.mu.Unlock()
	s.apply(protocol.Input{
		Kind:             protocol.Activate,
		Token:            e.Token,
		SetWatchdog:      true,
		Watchdog:         chosen.Enabled,
		WatchdogInterval: interval,
	})
}

func (s *acceptedHandshake) joinWatchdog() bool {
	w := s.watchdogState()
	if w == nil {
		return true
	}
	s.apply(protocol.Input{Kind: protocol.StopSupervision})
	w.latchStop()
	closed := closeNotification(s.conn, s.client != nil)
	select {
	case <-w.exited:
		return !s.conn.Closed()
	case <-closed:
		return !s.conn.Closed()
	}
}

func (s *acceptedHandshake) watchdogState() *acceptedWatchdog {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.watchdog
}
func (s *acceptedHandshake) emit(event WatchdogEvent) {
	if w := s.watchdogState(); w != nil {
		w.observe(s.conn, event)
	}
}

func (s *acceptedHandshake) notify(e protocol.Effect, in protocol.Input) {
	n := e.Notification
	if s.client != nil && in.Error != nil && n.Protocol == diam.ProtocolCEARejected {
		n.Protocol = diam.ProtocolHandshakeState
	}
	switch n.Kind {
	case protocol.HandshakeNotice:
		if s.client != nil {
			s.completeHandshake(n, in)
		}
	case protocol.ProtocolNotice:
		if n.Protocol == "" {
			return
		}

		if s.sm.cfg.OnProtocolError != nil {
			s.sm.HandleProtocolError(diam.ProtocolErrorEvent{Conn: s.conn, Err: diam.NewProtocolError(n.Protocol, n.ResultCode), Message: n.Message, Closing: n.Closing, Reply: n.Reply, ReplyCode: n.ReplyCode})
		}
	case protocol.PeerDisconnectNotice:
		if s.sm.cfg.OnDPR != nil {
			s.sm.cfg.OnDPR(s.conn, DisconnectCause(n.Cause))
		}
	case protocol.WatchdogNotice:
		if n.Diagnostic == "answer" {
			s.emit(WatchdogAnswerReceived)
			return
		}
		if in.Kind != protocol.WriteResult {
			if n.Watchdog == watchdog.Suspect {
				s.emit(WatchdogSuspect)
			} else {
				s.emit(WatchdogRecovered)
			}
		}
	case protocol.DisconnectNotice:
	}
}

func (s *acceptedHandshake) reserveControlIDs(token uint64) {
	// Atomically reserve a connection-scoped Hop-by-Hop identifier under
	// PendingRequests when available so application requests cannot collide
	// with control exchanges (RFC 6733 §3). Fall back to s.hopAlloc on
	// synthetic connections without PendingRequests.
	var hop uint32
	var err error
	var releaseHop func()
	if requests := pendingRequests(s.conn); requests != nil {
		hop, err = requests.ReserveControlHopByHop()
		if err == nil {
			releaseHop = func() { requests.ReleaseControlHopByHop(hop) }
		}
	} else {
		s.mu.Lock()
		if s.hopAlloc == nil {
			s.hopAlloc = diam.NewHopByHopAllocator()
		}
		alloc := s.hopAlloc
		s.mu.Unlock()
		hop, err = alloc.Reserve()
		if err == nil {
			releaseHop = func() { alloc.Release(hop) }
		}
	}
	if err != nil {
		s.apply(protocol.Input{Kind: protocol.ReserveResult, Token: token, Err: err})
		return
	}
	if s.sm == nil || s.sm.cfg.EndToEnd == nil {
		end := diam.NextEndToEndID()
		s.apply(protocol.Input{Kind: protocol.ReserveResult, Token: token, Reservation: protocol.Reservation{Token: token, Hop: hop, End: end}})
		return
	}
	// Isolate the user EndToEnd callback in a helper goroutine so both panic
	// and runtime.Goexit return a clean ReserveResult error without killing
	// synchronous callers (such as Client.DialContext during initial CER) or
	// leaking the Hop-by-Hop lease.
	type endToEndResult struct {
		end      uint32
		err      error
		panicked bool
		exited   bool
	}
	resCh := make(chan endToEndResult, 1)
	go func() {
		returned := false
		defer func() {
			if v := recover(); v != nil {
				resCh <- endToEndResult{err: fmt.Errorf("sm: EndToEnd panicked: %v", v), panicked: true}
				return
			}
			if !returned {
				resCh <- endToEndResult{err: fmt.Errorf("sm: EndToEnd terminated without returning"), exited: true}
			}
		}()
		end, callErr := s.sm.cfg.EndToEnd()
		returned = true
		resCh <- endToEndResult{end: end, err: callErr}
	}()
	res := <-resCh
	if res.err != nil {
		if res.panicked {
			logMessage(s.conn, nil, slog.LevelError, "sm: EndToEnd allocator panicked", res.err)
		} else if res.exited {
			logMessage(s.conn, nil, slog.LevelError, "sm: EndToEnd allocator terminated without returning", res.err)
		}
		releaseHop()
		s.apply(protocol.Input{Kind: protocol.ReserveResult, Token: token, Err: res.err})
		return
	}
	s.apply(protocol.Input{Kind: protocol.ReserveResult, Token: token, Reservation: protocol.Reservation{Token: token, Hop: hop, End: res.end}})
}

func (s *acceptedHandshake) serveApplication(h diam.Handler, m *diam.Message) {
	s.serveApplicationInline(h, m)
}

func (s *acceptedHandshake) serveApplicationInline(h diam.Handler, m *diam.Message) {
	if m.Header.CommandFlags&diam.RequestFlag != 0 {
		defer s.runningHandlers.Add(-1)
	}
	if h != nil {
		h.ServeDIAM(s.conn, m)
	} else {
		s.apply(protocol.Input{Kind: protocol.Unhandled, Message: m})
	}
}

// Release committed requests whose handler handoff was abandoned, including
// following batches that never started. A started run owns its own cleanup.
func (s *acceptedHandshake) releaseBatchHandlers(batch acceptedBatch) {
	if batch.handlers != 0 {
		s.runningHandlers.Add(-batch.handlers)
	}
	for _, next := range batch.following {
		s.releaseBatchHandlers(next)
	}
}
