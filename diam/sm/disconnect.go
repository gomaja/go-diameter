package sm

import (
	"errors"
	"fmt"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

var (
	ErrDisconnectTimeout = errors.New("diam: DPA timeout")
	ErrDisconnectClosed  = errors.New("diam: disconnect on closed connection")
	ErrDisconnectPending = errors.New("diam: disconnect already pending")
)

// Disconnect sends a DPR and waits for its matching DPA on conn. It closes
// the transport after the answer, peer closure, or timeout (RFC 6733 §§5.4,
// 5.6). A positive timeout is required. Do not call synchronously from a
// handler on a sequentially dispatched connection: the read loop must remain
// free to receive the DPA. Use BeginDisconnect to initiate disconnect without
// blocking a sequential handler.
func (sm *StateMachine) Disconnect(c diam.Conn, cause DisconnectCause, timeout time.Duration) error {
	state, batch, waiter, token, err := sm.startDisconnect(c, cause, timeout)
	if err != nil {
		return err
	}
	return sm.waitDisconnect(state, batch, waiter, token)
}

// BeginDisconnect atomically initiates RFC 6733 §5.4 Disconnect-Peer-Request
// processing on conn and returns a channel that receives the disconnect outcome
// once the matching DPA, peer closure, or timeout completes and conn is closed.
// Unlike Disconnect, BeginDisconnect is safe to call from a sequential handler
// as long as the handler returns without blocking on the returned channel.
func (sm *StateMachine) BeginDisconnect(c diam.Conn, cause DisconnectCause, timeout time.Duration) (<-chan error, error) {
	state, batch, waiter, token, err := sm.startDisconnect(c, cause, timeout)
	if err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() {
		done <- sm.waitDisconnect(state, batch, waiter, token)
	}()
	return done, nil
}

func (sm *StateMachine) startDisconnect(c diam.Conn, cause DisconnectCause, timeout time.Duration) (*acceptedHandshake, acceptedBatch, chan error, uint64, error) {
	if c == nil || timeout <= 0 {
		return nil, acceptedBatch{}, nil, 0, fmt.Errorf("invalid disconnect connection or timeout")
	}
	if cause > DisconnectDoNotWantToTalkToYou {
		return nil, acceptedBatch{}, nil, 0, fmt.Errorf("invalid Disconnect-Cause %d", cause)
	}
	if lifecycle, ok := diam.ConnAs[diam.ConnLifecycle](c); ok && lifecycle.RetirementReason() != 0 {
		return nil, acceptedBatch{}, nil, 0, ErrDisconnectClosed
	}
	if _, ok := smpeer.FromContext(c.Context()); !ok {
		return nil, acceptedBatch{}, nil, 0, fmt.Errorf("disconnect before CER/CEA handshake")
	}
	_, ok := diam.ConnAs[diam.CloseNotifier](c)
	if !ok {
		return nil, acceptedBatch{}, nil, 0, fmt.Errorf("disconnect requires CloseNotifier")
	}
	if c.Closed() {
		return nil, acceptedBatch{}, nil, 0, ErrDisconnectClosed
	}
	state := sm.acceptedCore(c, nil, false)
	closed := closeNotification(c, state != nil && state.client != nil)
	select {
	case <-closed:
		return nil, acceptedBatch{}, nil, 0, ErrDisconnectClosed
	default:
	}
	state = sm.acceptedCoreWithAdmission(c, nil, true, true)
	if state == nil {
		return nil, acceptedBatch{}, nil, 0, ErrDisconnectClosed
	}
	batch, waiter, token, err := state.beginDisconnect(cause, timeout)
	if err != nil {
		return nil, acceptedBatch{}, nil, 0, err
	}
	return state, batch, waiter, token, nil
}

func (s *acceptedHandshake) beginDisconnect(cause DisconnectCause, timeout time.Duration) (acceptedBatch, chan error, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.core.PassiveResponder() {
		s.core.RefreshAdmission(externalPeerClaims(s.conn))
	}
	if s.conn.Closed() || s.renewing || s.core.Phase() >= protocol.Closed {
		return acceptedBatch{}, nil, 0, ErrDisconnectClosed
	}
	if s.waiter != nil {
		return acceptedBatch{}, nil, 0, ErrDisconnectPending
	}
	waiter := make(chan error, 1)
	s.waiterToken++
	token := s.waiterToken
	s.waiter = waiter
	in := protocol.Input{
		Kind:       protocol.Disconnect,
		Connection: s.id,
		At:         time.Now(),
		Cause:      uint32(cause),
		Timeout:    timeout,
		Token:      token,
	}
	if s.policy != nil {
		in.Interval = jitteredTw(s.policy.twinit, s.policy.jitter)
	}
	batch := s.batchLocked(in, s.core.Handle(in))
	for _, e := range batch.effects {
		if e.Kind == protocol.Notify && e.Notification.Kind == protocol.DisconnectNotice {
			switch e.Notification.Outcome {
			case protocol.NotOpen:
				s.waiter = nil
				return acceptedBatch{}, nil, 0, ErrDisconnectClosed
			case protocol.AlreadyPending:
				s.waiter = nil
				return acceptedBatch{}, nil, 0, ErrDisconnectPending
			}
		}
	}
	if s.core.Phase() != protocol.Closing {
		s.waiter = nil
		return acceptedBatch{}, nil, 0, ErrDisconnectClosed
	}
	return batch, waiter, token, nil
}

func disconnectNoticeError(n protocol.Notification) error {
	switch n.Outcome {
	case protocol.TimedOut:
		return ErrDisconnectTimeout
	case protocol.AlreadyPending:
		return ErrDisconnectPending
	case protocol.Completed:
		if n.ResultCode != diam.Success {
			return fmt.Errorf("DPA Result-Code %d", n.ResultCode)
		}
		return nil
	default:
		return ErrDisconnectClosed
	}
}

func (s *acceptedHandshake) disconnectStatus(token uint64) (committed, stillClosing bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.disconnectDone && (s.disconnectDoneToken == 0 || s.disconnectDoneToken == token) {
		return true, false, s.disconnectErr
	}
	return false, s.core != nil && s.core.Phase() == protocol.Closing, nil
}

func (s *acceptedHandshake) completeDisconnect(token uint64, n protocol.Notification) {
	err := disconnectNoticeError(n)
	s.mu.Lock()
	var waiter chan error
	if s.waiter != nil && (token == 0 || s.waiterToken == token) {
		if s.disconnectDone && (s.disconnectDoneToken == 0 || s.disconnectDoneToken == token) {
			err = s.disconnectErr
		}
		waiter = s.waiter
	}
	s.mu.Unlock()
	if waiter != nil {
		// A buffered writer error already completes this one-shot waiter.
		select {
		case waiter <- err:
		default:
		}
	}
}

func (sm *StateMachine) waitDisconnect(s *acceptedHandshake, batch acceptedBatch, waiter chan error, token uint64) error {
	defer func() {
		s.conn.Close()
		s.mu.Lock()
		if s.waiterToken == token {
			s.waiter = nil
		}
		s.mu.Unlock()
	}()
	// The deadline/retirement can complete the waiter while an observer or custom
	// writer is blocked. The caller never waits for the writer to exit.
	go s.run(batch)
	localClosed := localCloseNotification(s.conn)
	orderedEOF := orderedCloseNotification(s.conn, s.client != nil)
	for {
		select {
		case err := <-waiter:
			return err
		case <-localClosed:
			// Explicit local Close(), abort, or retirement terminates promptly
			// even if a sequential handler is holding the reader loop.
			select {
			case err := <-waiter:
				return err
			default:
			}
			s.apply(protocol.Input{Kind: protocol.Abort})
			select {
			case err := <-waiter:
				return err
			default:
			}
			if committed, _, err := s.disconnectStatus(token); committed {
				return err
			}
			return ErrDisconnectClosed
		case <-orderedEOF:
			select {
			case err := <-waiter:
				return err
			default:
			}
			s.apply(protocol.Input{Kind: protocol.TransportLost})
			select {
			case err := <-waiter:
				return err
			default:
			}
			// Consult committed disconnect completion atomically with Closing
			// state under s.mu so EOF cannot overtake a committed crossed-DPR
			// completion whose writer has not yet published to waiter. If our
			// local DPA already matched and an outbound peer-DPA write is still
			// finishing across a peer TCP half-close (CloseWrite), keep waiting
			// (bounded by ClosingTimer or explicit local Close).
			committed, stillClosing, err := s.disconnectStatus(token)
			if committed {
				return err
			}
			if stillClosing {
				orderedEOF = nil
				continue
			}
			return ErrDisconnectClosed
		}
	}
}

func orderedCloseNotification(c diam.Conn, client bool) <-chan struct{} {
	if done := orderedConnectionDone(c, client); done != nil {
		return done
	}
	return closeNotification(c, client)
}

func closeNotification(c diam.Conn, client bool) <-chan struct{} {
	if client {
		return clientConnectionDone(c)
	}
	n, _ := diam.ConnAs[diam.CloseNotifier](c)
	if n == nil {
		return nil
	}
	return n.CloseNotify()
}
