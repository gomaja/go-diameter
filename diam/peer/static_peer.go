package peer

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/sm"
)

// RemovePeerOptions configures graceful administrative removal of a static peer.
type RemovePeerOptions struct {
	// Cause sets the Disconnect-Cause AVP sent in DPR (RFC 6733 §5.4.3).
	// When nil, RemovePeer sends DisconnectDoNotWantToTalkToYou.
	Cause *sm.DisconnectCause
}

var (
	ErrPeerNotFound = errors.New("peer: peer not found")
	ErrPeerRemoving = errors.New("peer: peer removal in progress")
	ErrPeerRemoved  = errors.New("peer: peer removed")
	ErrPeerDynamic  = errors.New("peer: peer is discovery-managed")
)

type peerRemoval struct {
	cause sm.DisconnectCause
	done  chan struct{}
	err   error // actor-owned until done closes
	grace Timer
}

func validateStaticHost(host datatype.DiameterIdentity) error {
	if host == "" {
		return errors.New("peer: empty peer Host")
	}
	if !host.Valid() {
		return fmt.Errorf("peer: invalid peer Host %q", string(host))
	}
	return nil
}

// RemovePeer stops routing to a static peer, prunes its static routes and
// disconnects it (RFC 6733 §5.4). Concurrent callers join the first removal.
// Once committed, cancellation only stops the caller's wait. A disconnect
// error does not restore the registration. Direct requests and requests
// without an alternate may finish for up to the shorter of the request and
// closing timeouts, followed by a bounded DPR/DPA exchange. Routes must be
// reconfigured if the host is added again. Empty exact routes continue to
// shadow the default until withdrawn by SetRoutes.
// Handlers should call RemovePeer
// asynchronously, as removal gives admitted handlers time to finish.
func (m *Manager) RemovePeer(ctx context.Context, host datatype.DiameterIdentity, opts ...RemovePeerOptions) error {
	if ctx == nil {
		return errors.New("peer: nil context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(opts) > 1 {
		return errors.New("peer: expected at most one RemovePeerOptions")
	}
	cause := sm.DisconnectDoNotWantToTalkToYou
	if len(opts) == 1 && opts[0].Cause != nil {
		cause = *opts[0].Cause
	}
	if cause > sm.DisconnectDoNotWantToTalkToYou {
		return fmt.Errorf("invalid Disconnect-Cause %d", cause)
	}
	if err := validateStaticHost(host); err != nil {
		return err
	}

	a, r, retry, err := m.beginPeerRemoval(ctx, identity(host), cause)
	if err != nil {
		return err
	}
	if a != nil {
		m.scheduleRetries(retry)
		if a.activeSession.Load() == nil && a.handlersInFlight.Load() == 0 {
			// Interrupt a connecting actor even if it is waiting for a CER ID.
			a.requestStop(cause)
		} else {
			a.signalRemoval()
		}
	}
	select {
	case <-r.done:
		return r.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Only the caller committing the removal receives the actor and retry work.
// Joining remains possible while Close or Drain is in progress.
func (m *Manager) beginPeerRemoval(ctx context.Context, key string, cause sm.DisconnectCause) (*actor, *peerRemoval, []*pendingRequest, error) {
	m.drainMu.RLock()
	defer m.drainMu.RUnlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.peers[key]
	if a != nil {
		if r := a.removal.Load(); r != nil {
			return nil, r, nil, nil
		}
	}
	if m.closing {
		return nil, nil, nil, net.ErrClosed
	}
	if m.isDraining() {
		return nil, nil, nil, ErrDraining
	}
	if a == nil {
		return nil, nil, nil, ErrPeerNotFound
	}
	if a.discovery.Load() != nil {
		return nil, nil, nil, ErrPeerDynamic
	}
	routes := m.routes.Load().without(key)
	m.pendingMu.Lock()
	defer m.pendingMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	r := &peerRemoval{cause: cause, done: make(chan struct{})}
	a.removal.Store(r)
	a.markRetiring()
	m.routes.Store(routes)
	return a, r, m.claimRemovalRetriesLocked(a), nil
}

// claimRemovalRetriesLocked runs with mu and pendingMu held. The same
// critical section excludes new reservations and both writer selections.
func (m *Manager) claimRemovalRetriesLocked(a *actor) []*pendingRequest {
	var retry []*pendingRequest
	for s, entries := range m.pending {
		if owner, _ := s.binding(); owner != a {
			continue
		}
		for _, p := range entries {
			attempt := p.entries[s]
			// Only cancel this application write at the native gate. Watchdog
			// traffic and admitted replies remain live until protocol Closing.
			unsent := attempt.write.CancelIfUnsent() || !attempt.writing || attempt.unsent
			if unsent {
				m.releasePendingLocked(s, p, attempt)
				delete(p.entries, s)
			}
			if p.done || p.current != s {
				continue
			}
			if unsent {
				p.current = nil
			} else {
				p.everSent = true
				// RFC 6733 §5.5.4: keep answer ownership on the original leg.
				// Let the retry loop select an alternate exactly once, so a
				// newly configured final destination cannot disappear between
				// a speculative lookup and the actual selection.
				if p.directHost != "" {
					attempt.grace = true
					p.entries[s] = attempt
					continue
				}
				// Retry runs asynchronously. Hold off DPR until admission
				// succeeds or this leg resumes waiting for its answer.
				attempt.transferring = true
				p.entries[s] = attempt
			}
			if !p.failovering {
				p.failovering = true
				retry = append(retry, p)
			}
		}
	}
	return retry
}

func (a *actor) signalRemoval() {
	if a.removal.Load() == nil {
		return
	}
	select {
	case a.removalWake <- struct{}{}:
	default:
	}
}

// The actor must keep processing answers and peer controls throughout grace.
func (a *actor) progressRemoval() {
	r := a.removal.Load()
	if r == nil || a.ownStop {
		return
	}
	if a.handlersInFlight.Load() != 0 || (a.active != nil && (a.state == IOpen || a.state == ROpen) && a.m.waitingForAnswer(a.active)) {
		if r.grace == nil {
			r.grace = a.m.cfg.Clock.AfterFunc(min(a.m.cfg.Timers.Request, a.closingTimeout()), func() { a.requestStop(r.cause) })
		}
		return
	}
	a.requestStop(r.cause)
}

func (m *Manager) waitingForAnswer(s *session) bool {
	m.pendingMu.Lock()
	defer m.pendingMu.Unlock()
	for _, p := range m.pending[s] {
		if attempt := p.entries[s]; attempt.grace || attempt.transferring {
			return true
		}
	}
	return false
}

func (a *actor) finishRemoval() {
	r := a.removal.Load()
	if r == nil {
		return
	}
	if r.grace != nil {
		r.grace.Stop()
	}
	reason := ErrPeerRemoved
	if r.err != nil {
		reason = errors.Join(reason, r.err)
	}
	e := PeerEvent{Peer: a.snapshot(), Reason: reason}
	m := a.m
	key := identity(a.cfg.Host)
	m.mu.Lock()
	if m.peers[key] == a {
		delete(m.peers, key)
	}
	queued := m.queueEvent(e)
	close(r.done)
	m.mu.Unlock()
	if !queued {
		m.logDroppedEvent(e)
	}
}
