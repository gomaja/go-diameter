package sm

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/internal/base"
	"github.com/gomaja/go-diameter/diam/internal/executor"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
	"github.com/gomaja/go-diameter/diam/internal/resource"
	"github.com/gomaja/go-diameter/diam/internal/watchdog"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

var acceptedInstance atomic.Uint64

// contextCoreKey keys the core of a Conn that exposes no lifecycle signal.
// Nothing reports such a Conn's closure, so its core lives in the Conn's own
// context, like the peer metadata: callbacks still queued after Closed keep
// their admission state, and the core goes away with the Conn.
type contextCoreKey struct{ sm *StateMachine }

// acceptedHandshake serializes one generation's core. It owns execution only:
// sockets, timers, native write tickets and callbacks never enter the core.
// RFC 6733 §§5.3–5.6; RFC 3539 §3.4.1 and Appendix A.
type acceptedHandshake struct {
	exchange            protocol.ExchangeObservation
	mu                  sync.Mutex
	runningHandlers     atomic.Int64
	core                *protocol.Core
	sm                  *StateMachine
	conn                diam.Conn
	id                  protocol.Connection
	sequence            uint64
	timers              [protocol.ReceiverDisconnectTimer + 1]*time.Timer
	waiter              chan error
	waiterToken         uint64
	held                []protocol.Input
	heldBytes           int64
	heldPermits         []*resource.Permit
	writes              map[uint64]acceptedWrite
	watchdog            *acceptedWatchdog
	observerTail        <-chan struct{}
	client              *Client
	handshake           chan error
	handshakeDone       chan struct{}
	handshakeOnce       sync.Once
	handshakeTimedOut   bool
	policy              *watchdogPolicy
	hopAlloc            *diam.HopByHopAllocator
	reqExec             *boundedExecutor
	ansExec             *boundedExecutor
	overloadExec        *boundedExecutor
	controlReplyExec    *boundedExecutor
	limitsChecked       bool
	maxConcurrent       int
	maxQueued           int
	hasDispatchLimits   bool
	published           bool
	publishedToken      uint64
	publishedMeta       *smpeer.Metadata
	disconnectDone      bool
	disconnectDoneToken uint64
	disconnectErr       error
	cerWriteDone        chan struct{}
	cerWriteOnce        sync.Once
	aborted             chan struct{}
	abortedOnce         sync.Once
	renewing            bool
	initialCERDone      bool
	initialCERErr       error
}

func (s *acceptedHandshake) finishInitialCERWrite() {
	if s.cerWriteDone != nil {
		s.cerWriteOnce.Do(func() { close(s.cerWriteDone) })
	}
}

func (s *acceptedHandshake) markAborted() {
	if s.aborted != nil {
		s.abortedOnce.Do(func() { close(s.aborted) })
	}
}

// acceptedWrite binds the core's operation token to its native writer resource.
// Retransmissions of one control share correlation in the core; completion
// cancels all selected native writers for that command before publication.
type acceptedWrite struct {
	ticket  *diam.RequestWrite
	command uint32
}

type acceptedObservation struct {
	previous <-chan struct{}
	done     chan struct{}
	once     sync.Once
}

func (o *acceptedObservation) wait() {
	if o != nil && o.previous != nil {
		<-o.previous
	}
}
func (o *acceptedObservation) finish() {
	if o != nil {
		o.once.Do(func() { close(o.done) })
	}
}
func (o *acceptedObservation) call(fn func()) { o.wait(); defer o.finish(); fn() }

type acceptedBatch struct {
	effects         []protocol.Effect
	input           protocol.Input
	releaseDispatch bool
	observers       []*acceptedObservation
	following       []acceptedBatch
	handlers        int64 // counted request Admits not yet handed to their handlers
	overloaded      []*diam.Message
	droppedAnswers  []*diam.Message
}

func (sm *StateMachine) acceptedCore(c diam.Conn, m *diam.Message, create bool) *acceptedHandshake {
	return sm.acceptedCoreWithAdmission(c, m, create, m != nil)
}

func (sm *StateMachine) acceptedCoreWithAdmission(c diam.Conn, m *diam.Message, create, adopt bool) *acceptedHandshake {
	if value, ok := sm.cores.Load(c); ok {
		return value.(*acceptedHandshake)
	}
	if state := sm.contextCore(c); state != nil {
		return state
	}
	if !create || c.Closed() {
		return nil
	}
	if lifecycle, ok := diam.ConnAs[diam.ConnLifecycle](c); ok && lifecycle.RetirementReason() != 0 {
		return nil
	}
	var peer *protocol.PeerClaims
	if adopt {
		peer = externalPeerClaims(c)
	}
	state := &acceptedHandshake{
		sm:       sm,
		conn:     c,
		id:       protocol.Connection{Instance: acceptedInstance.Add(1), Generation: connectionGeneration(c)},
		writes:   make(map[uint64]acceptedWrite),
		hopAlloc: diam.NewHopByHopAllocator(),
	}
	cfg := sm.capabilities(c, m)
	d := sm.cfg.HandshakeTimeout
	if d < 0 {
		d = 0
	} else if d == 0 {
		d = DefaultHandshakeTimeout
	}
	// Opaque wrappers still gate CER, but cannot start an accept deadline.
	if m != nil {
		d = 0
	}
	interval := watchdog.DefaultTw
	if sm.watchdog != nil {
		interval = max(sm.watchdog.twinit, watchdog.MinimumTw)
	}
	closingTimeout := sm.receiverCloseTimeout()
	if _, ok := diam.ConnAs[diam.CloseNotifier](c); !ok {
		closingTimeout = 0
	}
	coreConfig := protocol.Config{Connection: state.id, Role: protocol.Responder,
		Local: cfg, Dictionary: sm.capabilityDictionary(c, m), Security: base.ConnectionSecurity(c),
		Hooks: true, HandshakeTimeout: d, ClosingTimeout: closingTimeout,
		LocalDisconnectInClosing: true,
		SkipDWRGrammarAfterHook:  true,
		RequireAnswerOwnership:   pendingRequests(c) != nil && !sm.cfg.AllowUntrackedAnswers,
		Watchdog:                 sm.watchdog != nil, WatchdogInterval: interval,
		ValidateRequests: sm.cfg.ValidateRequests, RejectUnknownMandatoryAVPs: sm.cfg.RejectUnknownMandatoryAVPs}
	var core *protocol.Core
	var err error
	if peer != nil {
		core, err = protocol.NewAdmitted(coreConfig, *peer)
	} else {
		core, err = protocol.New(coreConfig)
	}
	if err != nil {
		logMessage(c, m, slog.LevelError, "sm: protocol initialization failed; closing connection", err)
		c.Close()
		return nil
	}
	state.core = core
	state.policy = sm.watchdog
	var done <-chan struct{}
	if m != nil || peer != nil {
		if done = connectionDone(c); done == nil {
			return sm.storeContextCore(c, state)
		}
	}
	actual, loaded := sm.cores.LoadOrStore(c, state)
	if loaded {
		return actual.(*acceptedHandshake)
	}
	diam.ObserveCapabilities(c, diam.EventCapabilitiesStarted, diam.ReasonNone)
	state.apply(protocol.Input{Kind: protocol.Start})
	if done != nil {
		go func() {
			<-done
			state.apply(protocol.Input{Kind: protocol.TransportLost})
			sm.cores.CompareAndDelete(c, state)
		}()
	}
	return state
}

// externalPeerClaims reads only the connection's saved offer. Deriving an offer
// from current settings would change validation for manually admitted peers.
func externalPeerClaims(c diam.Conn) *protocol.PeerClaims {
	ctx := c.Context()
	if ctx == nil {
		return nil
	}
	metadata, ok := smpeer.FromContext(ctx)
	if !ok || metadata == nil {
		return nil
	}
	local, _ := ctx.Value(advertisedAppsKey{}).([]uint32)
	return &protocol.PeerClaims{Host: string(metadata.OriginHost), Realm: string(metadata.OriginRealm),
		LocalApplications: local, RemoteApplications: metadata.Applications, CER: metadata.CEA == nil}
}

func (s *acceptedHandshake) passiveResponder() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.core.PassiveResponder()
}

func (sm *StateMachine) contextCore(c diam.Conn) *acceptedHandshake {
	if ctx := c.Context(); ctx != nil {
		state, _ := ctx.Value(contextCoreKey{sm}).(*acceptedHandshake)
		return state
	}
	return nil
}

// storeContextCore publishes the first core for a Conn without a lifecycle
// signal; concurrent first messages share it.
func (sm *StateMachine) storeContextCore(c diam.Conn, state *acceptedHandshake) *acceptedHandshake {
	sm.contextCores.Lock()
	if existing := sm.contextCore(c); existing != nil {
		sm.contextCores.Unlock()
		return existing
	}
	ctx := c.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	c.SetContext(context.WithValue(ctx, contextCoreKey{sm}, state))
	sm.contextCores.Unlock()
	state.apply(protocol.Input{Kind: protocol.Start})
	return state
}

func (sm *StateMachine) receiverCloseTimeout() time.Duration {
	if sm.cfg.DPRCloseTimeout > 0 {
		return sm.cfg.DPRCloseTimeout
	}
	return 5 * time.Second
}

func (s *acceptedHandshake) snapshot() protocol.Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.core.Snapshot()
}

func (s *acceptedHandshake) prepare(in protocol.Input) acceptedBatch {
	// DispatchDone can race the retirement callback. Both must terminate
	// this generation with the same cause, even while waiting for CEA.
	if in.Kind == protocol.TransportLost {
		if l, ok := diam.ConnAs[diam.ConnLifecycle](s.conn); ok && l.RetirementReason() == diam.DTLSAssociationRestart {
			in.Kind, in.Reason = protocol.Retire, diam.DTLSAssociationRestart
		}
	}
	if in.Kind == protocol.Retire && in.Reason == diam.DTLSAssociationRestart {
		in.Err = diam.ErrDTLSAssociationRestart
	}
	if (in.Kind == protocol.Receive || in.Kind == protocol.Continue) && len(s.sm.baseCaps.HostIPAddresses) == 0 && s.phase() == protocol.PreCER {
		in.RefreshLocalAddresses = true
		in.LocalAddresses, in.Err = getLocalAddresses(s.conn)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.core.PassiveResponder() && (in.Kind == protocol.Receive || in.Kind == protocol.Continue || in.Kind == protocol.Disconnect) {
		s.core.RefreshAdmission(externalPeerClaims(s.conn))
	}
	in.Connection = s.id
	if in.At.IsZero() {
		in.At = time.Now()
	}
	if s.policy != nil {
		in.Interval = jitteredTw(s.policy.twinit, s.policy.jitter)
	}
	if in.Kind == protocol.Receive {
		s.sequence++
		in.Sequence = s.sequence
		if in.Message != nil {
			_, found := s.sm.mux.Handler(in.Message)
			in.Unhandled = !found
			in.HasHandler = found
		}
		requests := pendingRequests(s.conn)
		if requests != nil {
			if requests.MatchAnswer(in.Message, false) {
				in.Ownership = s.sequence
			}
		}
		in.InFlight = s.inFlight(requests)
	}
	// Core.Handle may clone a pre-open Receive before returning Hold.
	// Reserve under the same lock as replay and terminal cleanup.
	var permit *resource.Permit
	before := len(s.held)
	if in.Kind == protocol.Receive && s.core.HoldsReceive() && s.core.Phase() < protocol.Closing {
		var ok bool
		permit, ok = s.reserveHeld(in.Message)
		if !ok {
			abort := protocol.Input{Kind: protocol.Abort, Connection: s.id, At: in.At}
			return s.batchLocked(in, s.core.Handle(abort))
		}
	}
	releasing := in.Kind == protocol.ReleaseAdmission && s.core.CanReleaseAdmission(in.Token)
	if releasing {
		// Commit before advancing the core to ready, publishing handshake
		// success, or replaying held input so Abort still emits the terminal
		// handshake failure notification.
		if err := diam.CommitCapabilities(s.conn); err != nil {
			if s.client != nil {
				s.finishHandshake(err)
			}
			abort := protocol.Input{Kind: protocol.Abort, Connection: s.id, At: in.At, Err: err}
			return s.batchLocked(abort, s.core.Handle(abort))
		}
	}
	effects := s.core.Handle(in)
	batch := s.batchLocked(in, effects)
	if permit != nil {
		if len(s.held) > before {
			s.heldPermits = append(s.heldPermits, permit)
		} else {
			permit.Release()
		}
	}
	if releasing && s.core.Ready() {
		held := s.held
		s.clearHeld()
		requests := pendingRequests(s.conn)
		for _, saved := range held {
			if saved.Kind == protocol.Receive && saved.Message != nil {
				if requests != nil && saved.Ownership == 0 && requests.MatchAnswer(saved.Message, false) {
					saved.Ownership = saved.Sequence
				}
				saved.InFlight = s.inFlight(requests)
			}
			batch.following = append(batch.following, s.batchLocked(saved, s.core.Handle(saved)))
		}
	}
	return batch
}

func (s *acceptedHandshake) batchLocked(in protocol.Input, effects []protocol.Effect) acceptedBatch {
	batch := acceptedBatch{input: in}
	batch.effects = s.prepareLockedWithMessage(effects, in.Message, &batch.releaseDispatch, &batch.overloaded, &batch.droppedAnswers)
	if s.core != nil && s.core.Phase() >= protocol.Closed {
		s.clearHeld()
		s.markAborted()
	}
	for i, e := range batch.effects {
		// Commit terminal disconnect outcomes under s.mu atomically with the
		// core transition so EOF/local-close waiters cannot overtake a
		// committed completion whose writer has not yet entered run().
		if e.Kind == protocol.Notify && e.Notification.Kind == protocol.DisconnectNotice {
			switch e.Notification.Outcome {
			case protocol.NotOpen, protocol.AlreadyPending:
			default:
				if !s.disconnectDone {
					s.disconnectDone = true
					s.disconnectDoneToken = e.Token
					s.disconnectErr = disconnectNoticeError(e.Notification)
				}
			}
		}
		// Count at commit, before run releases dispatch to the next message.
		if e.Kind == protocol.Admit && e.Message.Header.CommandFlags&diam.RequestFlag != 0 {
			s.runningHandlers.Add(1)
			batch.handlers++
		}
		if s.client != nil && e.Kind == protocol.Notify && e.Notification.Kind == protocol.HandshakeNotice && e.Notification.Outcome == protocol.TimedOut {
			// Delivery belongs to the committed timeout, including when caller
			// cancellation arrives while its synchronous observer is running.
			s.handshakeTimedOut = true
		}
		observe := e.Kind == protocol.Send && e.Message.Header.CommandCode == diam.DeviceWatchdog && e.Message.Header.CommandFlags&diam.RequestFlag != 0 ||

			e.Kind == protocol.Notify && (e.Notification.Kind == protocol.WatchdogNotice && in.Kind != protocol.WriteResult || e.Notification.Protocol == diam.ProtocolInvalidDWA || e.Notification.Protocol == diam.ProtocolRejectedDWA || e.Notification.Protocol == diam.ProtocolWatchdogTimeout)
		if observe {
			if batch.observers == nil {
				batch.observers = make([]*acceptedObservation, len(batch.effects))
			}
			o := &acceptedObservation{previous: s.observerTail, done: make(chan struct{})}
			s.observerTail = o.done
			batch.observers[i] = o
		}
	}
	return batch
}

// Freeze is acknowledged under the same admission mutex as Closing. Timer
// installation is bounded bookkeeping; every callback/write runs after unlock.
// The input effects belong to this batch. Compact consumed bookkeeping in
// place; recursive expansion must detach before overwriting unread effects.
func (s *acceptedHandshake) prepareLocked(effects []protocol.Effect, releaseDispatch *bool) []protocol.Effect {
	return s.prepareLockedWithMessage(effects, nil, releaseDispatch, nil, nil)
}

func (s *acceptedHandshake) prepareLockedWithMessage(effects []protocol.Effect, inMessage *diam.Message, releaseDispatch *bool, overloaded *[]*diam.Message, droppedAnswers *[]*diam.Message) []protocol.Effect {
	out := effects[:0]
	for _, e := range effects {
		// Admission release is an obligation of the committed input, including
		// effects consumed here. Execute it only after the mutex is unlocked.
		*releaseDispatch = *releaseDispatch || e.ReleaseDispatch
		switch e.Kind {
		case protocol.ValidatedCER:
			if s.sm != nil && s.sm.cfg.SelectWatchdog != nil {
				out = append(out, e)
				continue
			}
			if s.sm != nil && s.sm.watchdog != nil {
				if err := validateWatchdogStream(s.sm.watchdog.stream, s.conn); err != nil {
					logMessage(s.conn, inMessage, slog.LevelWarn, "sm: accepted watchdog stream invalid for negotiated SCTP streams; rejecting CER", err)
					out = append(out[:len(out):len(out)], s.prepareLockedWithMessage(s.core.Handle(protocol.Input{Kind: protocol.RejectCandidate, Connection: s.id, Token: e.Token, ResultCode: diam.UnableToComply}), inMessage, releaseDispatch, overloaded, droppedAnswers)...)
					continue
				}
			}
			out = append(out[:len(out):len(out)], s.prepareLockedWithMessage(s.core.Handle(protocol.Input{Kind: protocol.Activate, Connection: s.id, Token: e.Token}), inMessage, releaseDispatch, overloaded, droppedAnswers)...)
		case protocol.FreezeAdmission:
			requests := pendingRequests(s.conn)
			if requests != nil {
				requests.CloseAdmission()
			}
			if s.watchdog != nil {
				s.watchdog.latchStop()
			}
			out = append(out, e)
			out = append(out[:len(out):len(out)], s.prepareLockedWithMessage(s.core.Handle(protocol.Input{Kind: protocol.Frozen, Connection: s.id, Token: e.Token, InFlight: s.inFlight(requests)}), inMessage, releaseDispatch, overloaded, droppedAnswers)...)
		case protocol.ArmTimer:
			if e.Timer == protocol.WatchdogTimer && s.watchdog == nil {
				continue
			}
			if timer := s.timers[e.Timer]; timer != nil {
				timer.Stop()
			}
			timerKind, token := e.Timer, e.Token
			s.timers[timerKind] = time.AfterFunc(time.Until(e.Deadline), func() { s.apply(protocol.Input{Kind: protocol.TimerExpired, Timer: timerKind, Token: token}) })
		case protocol.StopTimer:
			if timer := s.timers[e.Timer]; timer != nil {
				timer.Stop()
			}
		case protocol.Hold:
			if !s.fitsHeld(e.Input.Message) {
				out = append(out, protocol.Effect{Kind: protocol.Close})
				continue
			}
			s.heldBytes += heldSize(e.Input.Message)
			s.held = append(s.held, *e.Input)
		case protocol.CancelSend:
			s.writes[e.Token].ticket.Cancel()
		case protocol.CompleteRequest:
			// Complete logical ownership atomically under s.mu before
			// BeginDispatch releases the next message, and cancel any selected
			// writer waiting for the native gate (RFC 6733 §6.2.1).
			if inMessage != nil {
				completePendingAnswer(s.conn, inMessage)
			}
			m := inMessageForCompletion(e)
			if m != nil {
				for _, writer := range s.writes {
					if writer.command == m.CommandCode {
						writer.ticket.Cancel()
					}
				}
			}
		case protocol.Admit:
			if e.Message == nil || e.Message.Header == nil {
				continue
			}
			isRequest := e.Message.Header.CommandFlags&diam.RequestFlag != 0
			if exec := s.executorForLocked(e.Message); exec != nil {
				// Reserve before consuming answer ownership, including the
				// Runtime slot and byte budget when this item must wait.
				item, status := exec.Reserve(appWorkItem{m: e.Message, request: isRequest})
				if status != executor.Admitted {
					if isRequest && overloaded != nil {
						*overloaded = append(*overloaded, e.Message)
					}
					if !isRequest && droppedAnswers != nil {
						*droppedAnswers = append(*droppedAnswers, e.Message)
					}
					continue
				}
				done, ok := trackConnectionWork(s.conn)
				if !ok {
					exec.Cancel(item)
					continue
				}
				item.done = done
				if !isRequest && e.Ownership != 0 && !completePendingAnswer(s.conn, e.Message) {
					exec.Cancel(item)
					continue
				}
				item.h, _ = s.sm.mux.Handler(e.Message)
				if isRequest {
					s.runningHandlers.Add(1)
				}
				exec.Commit(item)
				continue
			}
			if !isRequest && e.Ownership != 0 {
				if !completePendingAnswer(s.conn, e.Message) {
					continue
				}
			}
			out = append(out, e)
		default:
			out = append(out, e)
		}
	}
	return out
}

func inMessageForCompletion(e protocol.Effect) *diam.Header {
	if e.Notification.Message.HasHeader {
		return &e.Notification.Message.Header
	}
	return nil
}

func (s *acceptedHandshake) apply(in protocol.Input) { s.run(s.prepare(in)) }

// RFC 6733 §5.4: admitted handlers may still owe application answers.
func (s *acceptedHandshake) inFlight(requests *diam.PendingRequests) bool {
	return s.runningHandlers.Load() != 0 || requests != nil && requests.HasPending()
}

const (
	maxHeldMessages = 64
	maxHeldBytes    = 4 << 20
)

func heldSize(m *diam.Message) int64 {
	if m == nil {
		return 0
	}
	// RFC 6733 §3. Version errors retain only the received header for
	// a 5011 reply. Charge the declared frame without trying to send it.
	if m.Header != nil && m.Header.Version != 1 && len(m.AVP) == 0 {
		return max(diam.HeaderLength, int64(m.Header.MessageLength))
	}
	n, err := m.SerializedLength()
	if err != nil {
		return maxHeldBytes + 1
	}
	size := int64(n)
	if m.Header != nil {
		size = max(size, int64(m.Header.MessageLength))
	}
	return size
}
func (s *acceptedHandshake) fitsHeld(m *diam.Message) bool {
	return len(s.held) < maxHeldMessages && heldSize(m) <= maxHeldBytes-s.heldBytes
}
func (s *acceptedHandshake) controller() *resource.Controller {
	if c, ok := diam.ConnAs[interface{ Runtime() *diam.Runtime }](s.conn); ok {
		return c.Runtime().ResourceController()
	}
	return nil
}
func (s *acceptedHandshake) reserveHeld(m *diam.Message) (*resource.Permit, bool) {
	if !s.fitsHeld(m) {
		return nil, false
	}
	p, err := s.controller().Acquire(context.Background(), nil, resource.Queued, heldSize(m), resource.Reject)
	return p, err == nil
}
func (s *acceptedHandshake) clearHeld() {
	for _, p := range s.heldPermits {
		p.Release()
	}
	s.heldPermits = nil
	s.held = nil
	s.heldBytes = 0
}
