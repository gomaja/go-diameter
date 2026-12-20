package diam

import (
	"context"
	"errors"
	"sync"

	"github.com/gomaja/go-diameter/diam/internal/resource"
)

// ErrConnectionClosing rejects requests whose write call acquires the
// connection's write gate after Closing is latched (RFC 6733 §5.6).
// Every transport uses this boundary. An admitted write may already have sent
// bytes even if it blocks or fails, so it remains likely in flight (§5.4) until
// its request completes. Queued writes own no answers and cannot publish later.
var ErrConnectionClosing = errors.New("diam: connection is Closing")

// ErrRequestCompleted rejects a reserved write completed before gate admission.
var ErrRequestCompleted = errors.New("diam: request completed before publication")

// ErrDuplicateHopByHop rejects a request whose Hop-by-Hop identifier is already
// owned by a different in-flight or reserved request on the same connection
// (RFC 6733 §3). Exact-tuple retransmissions (same Hop-by-Hop, End-to-End,
// Command-Code, and Application-Id) remain permitted.
var ErrDuplicateHopByHop = errors.New("diam: Hop-by-Hop identifier already in use on connection")

type hopLease struct {
	control bool
	bound   bool
	key     requestKey
}

// PendingRequests tracks request ownership for one connection generation.
// Native connections expose it through PendingRequests() *PendingRequests;
// wrappers can forward that method or expose it through Unwrap. Tracking is
// enabled only when the method is called. Gate acquisition, Hop-by-Hop
// reservation, and Closing are serialized under the same lock, without holding
// that lock during transport I/O.
type PendingRequests struct {
	stats       *serverCounters
	budgets     map[requestKey]*pendingBudget
	mu          sync.Mutex
	closing     bool
	closed      chan struct{}
	pending     map[requestKey]*RequestWrite
	reserved    map[requestKey]*RequestWrite
	hopPending  map[uint32]requestKey
	hopReserved map[uint32]requestKey
	hopLeased   map[uint32]hopLease
	nextHop     uint32
	hopSeeded   bool
}

// RequestWrite coordinates a selected request with completion and publication.
// It owns no answer until the native connection acquires its write gate.
// Cancel and Release may run concurrently with that acquisition.
type RequestWrite struct {
	managed   bool
	tracker   *PendingRequests
	key       requestKey
	done      chan struct{}
	cancelled bool
	admitted  bool
	sent      bool
	control   bool
	dpr       bool
	duplicate bool
	// Overlapping retransmissions keep rollback links to restore prior live owners.
	previous *RequestWrite
	failed   bool
}

type pendingTicket struct {
	tracker *PendingRequests
	req     *RequestWrite
	settled bool
}

type requestKey struct{ hop, end, command, application uint32 }

func keyForRequest(h *Header) requestKey {
	return requestKey{h.HopByHopID, h.EndToEndID, h.CommandCode, h.ApplicationID}
}

func isDPRHeader(h *Header) bool {
	return h != nil && h.ApplicationID == 0 && h.CommandCode == DisconnectPeer
}

func publicationHeader(b []byte) *Header {
	var h Header
	if h.DecodeFromBytes(b) != nil || int(h.MessageLength) != len(b) ||
		h.CommandFlags&RequestFlag == 0 {
		return nil
	}
	return &h
}

func isBaseControlHeader(h *Header) bool {
	if h == nil || h.ApplicationID != 0 {
		return false
	}
	return h.CommandCode == CapabilitiesExchange || h.CommandCode == DeviceWatchdog || h.CommandCode == DisconnectPeer
}

// PrepareWrite reserves a selected request without acquiring answer ownership.
// The caller must keep its identifiers unique until Release, call Cancel when
// the request completes, and Release after the selected writer returns or skips
// the write. A cancelled reservation stays visible until Release so a writer
// paused before its native Write call cannot publish a completed request.
// If another distinct request or an active control Hop-by-Hop lease already
// owns h.HopByHopID, PrepareWrite does not overwrite that owner and marks the
// returned RequestWrite so gate admission rejects it with ErrDuplicateHopByHop.
func (p *PendingRequests) PrepareWrite(h *Header) *RequestWrite {
	return p.prepareWrite(h, false, false)
}

// PrepareControlWrite reserves a selected base-protocol control request
// (CER/DWR/DPR) whose Hop-by-Hop identifier was allocated via
// ReserveControlHopByHop. It binds the active control lease to this request
// tuple so uncoordinated application writes or unrelated control writes cannot
// reuse the leased identifier (RFC 6733 §3).
func (p *PendingRequests) PrepareControlWrite(h *Header) *RequestWrite {
	return p.prepareWrite(h, true, false)
}

// PrepareManagedWrite shares the manager's logical reservation across retries.
func (p *PendingRequests) PrepareManagedWrite(h *Header, permit *resource.Permit) *RequestWrite {
	return p.prepareWrite(h, false, permit != nil)
}
func (p *PendingRequests) prepareWrite(h *Header, control, managed bool) *RequestWrite {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.reserved == nil {
		p.reserved = make(map[requestKey]*RequestWrite)
	}
	if p.hopReserved == nil {
		p.hopReserved = make(map[uint32]requestKey)
	}
	key := keyForRequest(h)
	r := &RequestWrite{managed: managed, tracker: p, key: key, done: make(chan struct{}), control: control, dpr: isDPRHeader(h)}
	if owner, ok := p.hopPending[key.hop]; ok && owner != key {
		r.duplicate = true
		return r
	}
	if owner, ok := p.hopReserved[key.hop]; ok && owner != key {
		r.duplicate = true
		return r
	}
	if lease, ok := p.hopLeased[key.hop]; ok && lease.control {
		if !control || !isBaseControlHeader(h) || (lease.bound && lease.key != key) {
			r.duplicate = true
			return r
		}
		if !lease.bound {
			lease.bound = true
			lease.key = key
			p.hopLeased[key.hop] = lease
		}
	}
	p.reserved[key] = r
	p.hopReserved[key.hop] = key
	return r
}

// Cancel completes the request, waking queued writers and removing only this
// request's answer ownership. A writer already holding the gate may finish.
func (r *RequestWrite) Cancel() {
	if r == nil {
		return
	}
	p := r.tracker
	p.mu.Lock()
	defer p.mu.Unlock()
	if !r.cancelled {
		r.cancelled = true
		close(r.done)
	}
	if p.pending[r.key] == r {
		delete(p.pending, r.key)
		if p.stats != nil {
			p.stats.pending.Add(-1)
		}
		p.releaseBudgetLocked(r.key)
		if owner, ok := p.hopPending[r.key.hop]; ok && owner == r.key {
			delete(p.hopPending, r.key.hop)
		}
	}
}

// CancelIfUnsent atomically cancels r if it has not yet acquired the native
// physical write gate, or if its admitted write has already settled with
// definitive NotSent delivery without any prior sent attempt. Returning true
// proves zero bytes were or can ever be sent by this RequestWrite. If r is
// currently executing a physical write or has already settled as Sent or
// DeliveryUnknown, CancelIfUnsent returns false without disturbing answer
// ownership so late answers can still match.
func (r *RequestWrite) CancelIfUnsent() bool {
	if r == nil {
		return false
	}
	p := r.tracker
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.admitted && (!r.failed || r.sent) {
		return false
	}
	if !r.cancelled {
		r.cancelled = true
		close(r.done)
	}
	return true
}

// Release disposes of the selection reservation after the writer returns.
// Answer ownership survives until Cancel or a matching answer consumes it.
func (r *RequestWrite) Release() {
	if r == nil {
		return
	}
	p := r.tracker
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.reserved[r.key] == r {
		delete(p.reserved, r.key)
		if owner, ok := p.hopReserved[r.key.hop]; ok && owner == r.key {
			delete(p.hopReserved, r.key.hop)
		}
	}
}

func (p *PendingRequests) publication(b []byte) *RequestWrite {
	h := publicationHeader(b)
	if h == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	key := keyForRequest(h)
	if r := p.reserved[key]; r != nil {
		return r
	}
	return &RequestWrite{tracker: p, key: key, done: make(chan struct{}), dpr: isDPRHeader(h)}
}

func (p *PendingRequests) closedLocked() <-chan struct{} {
	if p.closed == nil {
		p.closed = make(chan struct{})
	}
	return p.closed
}

// admitTicket holds the Closing lock while the physical gate becomes owned.
// Neither gate acquisition nor ownership can straddle Closing (RFC 6733 §§5.4, 5.6).
// The returned ticket MUST be settled with finish(delivery) once the write
// outcome is known so definitely-unsent writes release ownership cleanly.
func (r *RequestWrite) admitTicket(acquire func()) (*pendingTicket, error) {
	p := r.tracker
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.cancelled {
		return nil, ErrRequestCompleted
	}
	if r.duplicate {
		return nil, ErrDuplicateHopByHop
	}
	if p.closing && !r.dpr {
		return nil, ErrConnectionClosing
	}
	// RFC 6733 §3: enforce connection-scoped Hop-by-Hop uniqueness atomically
	// across application requests, controls (including DPR), and active control
	// leases while allowing exact-tuple retransmissions (same hop/end/command/app).
	if owner, ok := p.hopPending[r.key.hop]; ok && owner != r.key {
		return nil, ErrDuplicateHopByHop
	}
	if owner, ok := p.hopReserved[r.key.hop]; ok && owner != r.key {
		return nil, ErrDuplicateHopByHop
	}
	if lease, ok := p.hopLeased[r.key.hop]; ok && lease.control {
		if !lease.bound || lease.key != r.key {
			return nil, ErrDuplicateHopByHop
		}
		if !r.control && !r.dpr && p.pending[r.key] == nil {
			return nil, ErrDuplicateHopByHop
		}
	}
	acquire()
	r.admitted = true
	if r.dpr {
		// DPR carries separate disconnect ownership and must remain allowed
		// during Closing without populating p.pending / HasPending(), while
		// still enforcing connection-scoped Hop-by-Hop uniqueness above
		// (RFC 6733 §§3, 5.4, 5.6).
		return nil, nil
	}
	if p.pending == nil {
		p.pending = make(map[requestKey]*RequestWrite)
	}
	if p.hopPending == nil {
		p.hopPending = make(map[uint32]requestKey)
	}
	if existing := p.pending[r.key]; existing != r {
		r.previous = existing
	}
	r.failed = false
	if p.stats != nil && p.pending[r.key] == nil {
		p.stats.pending.Add(1)
	}
	p.pending[r.key] = r
	p.hopPending[r.key.hop] = r.key
	return &pendingTicket{tracker: p, req: r}, nil
}

func (t *pendingTicket) finish(delivery DeliveryState) {
	if t == nil {
		return
	}
	p := t.tracker
	r := t.req
	p.mu.Lock()
	defer p.mu.Unlock()
	if t.settled {
		return
	}
	t.settled = true
	switch delivery {
	case Sent, DeliveryUnknown:
		// A sent or uncertain transmission owns this key regardless of prior
		// retransmission outcomes (RFC 6733 §5.4).
		r.sent = true
		r.failed = false
		r.previous = nil
	case NotSent:
		if r.sent {
			// A prior attempt with the same RequestWrite was already sent or
			// uncertain; do not revoke its answer ownership.
			return
		}
		r.failed = true
		if p.pending[r.key] == r {
			previous := r.previous
			for previous != nil && (previous.failed || previous.cancelled) {
				previous = previous.previous
			}
			if previous == nil {
				delete(p.pending, r.key)
				if p.stats != nil {
					p.stats.pending.Add(-1)
				}
				p.releaseBudgetLocked(r.key)
				if owner, ok := p.hopPending[r.key.hop]; ok && owner == r.key {
					delete(p.hopPending, r.key.hop)
				}
			} else {
				p.pending[r.key] = previous
			}
		}
	}
}

func (r *RequestWrite) closingDone() <-chan struct{} {
	if r.dpr {
		return nil
	}
	p := r.tracker
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closedLocked()
}

// BeginWrite registers complete request frames before publication, so an
// immediate answer can find its owner (RFC 6733 §§3, 6.2.1). Call the returned
// function with the write outcome. DPR has separate disconnect ownership.
// Closing freezes the set: later writes cannot admit new Closing answers.
// Custom connections must call BeginWrite while acquiring their own write gate;
// native connections coordinate admission internally. PrepareWrite additionally
// coordinates request cancellation with native gate acquisition.
func (p *PendingRequests) BeginWrite(b []byte) func(bool) {
	var header Header
	if header.DecodeFromBytes(b) != nil || int(header.MessageLength) != len(b) ||
		header.CommandFlags&RequestFlag == 0 || header.ApplicationID == 0 && header.CommandCode == DisconnectPeer {
		return func(bool) {}
	}
	p.mu.Lock()
	if p.closing {
		p.mu.Unlock()
		return func(bool) {}
	}
	if p.pending == nil {
		p.pending = make(map[requestKey]*RequestWrite)
	}
	if p.hopPending == nil {
		p.hopPending = make(map[uint32]requestKey)
	}
	key := keyForRequest(&header)
	publication := p.reserved[key]
	if publication != nil && publication.cancelled {
		p.mu.Unlock()
		return func(bool) {}
	}
	if owner, ok := p.hopPending[key.hop]; ok && owner != key {
		p.mu.Unlock()
		return func(bool) {}
	}
	if owner, ok := p.hopReserved[key.hop]; ok && owner != key {
		p.mu.Unlock()
		return func(bool) {}
	}
	if lease, ok := p.hopLeased[key.hop]; ok && lease.control {
		if !lease.bound || lease.key != key || (publication != nil && !publication.control && p.pending[key] == nil) || (publication == nil && p.pending[key] == nil) {
			p.mu.Unlock()
			return func(bool) {}
		}
	}
	if publication == nil {
		publication = &RequestWrite{tracker: p, key: key, done: make(chan struct{})}
	}
	if p.pending[key] != publication {
		publication.previous = p.pending[key]
	}
	if p.stats != nil && p.pending[key] == nil {
		p.stats.pending.Add(1)
	}
	p.pending[key] = publication
	p.hopPending[key.hop] = key
	p.mu.Unlock()
	return func(written bool) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if written {
			// One successful transmission owns this key regardless of prior
			// retransmission outcomes. Older rollback tickets can be released.
			publication.previous = nil
			return
		}
		publication.failed = true
		if p.pending[key] == publication {
			previous := publication.previous
			// An overlapping request may have failed or completed underneath
			// this ticket. Neither may regain ownership on rollback.
			for previous != nil && (previous.failed || previous.cancelled) {
				previous = previous.previous
			}
			if previous == nil {
				delete(p.pending, key)
				if p.stats != nil {
					p.stats.pending.Add(-1)
				}
				p.releaseBudgetLocked(key)
				if owner, ok := p.hopPending[key.hop]; ok && owner == key {
					delete(p.hopPending, key.hop)
				}
			} else {
				p.pending[key] = previous
			}
		}
	}
}

// ReserveHopByHop atomically allocates a connection-scoped Hop-by-Hop
// identifier that does not collide with any active pending, reserved, or
// leased request on this connection (RFC 6733 §3). Call ReleaseHopByHop once
// the transaction completes or is abandoned before transmission.
//
// Probing is bounded to 1<<20 consecutive candidates; if all probed candidates
// are occupied by pending, reserved, or leased identifiers on this connection,
// ReserveHopByHop returns ErrHopByHopExhausted rather than spinning indefinitely.
func (p *PendingRequests) ReserveHopByHop() (uint32, error) {
	return p.reserveHop(false)
}

// ReleaseHopByHop releases an identifier previously acquired with
// ReserveHopByHop.
func (p *PendingRequests) ReleaseHopByHop(hop uint32) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if lease, ok := p.hopLeased[hop]; ok && !lease.control {
		delete(p.hopLeased, hop)
	}
	p.mu.Unlock()
}

// ReserveControlHopByHop atomically allocates a Hop-by-Hop identifier for a
// base protocol control exchange (CER/DWR/DPR). Uncoordinated application
// writes (prepared or unprepared) attempting to reuse this identifier before
// ReleaseControlHopByHop are rejected with ErrDuplicateHopByHop. Prepare the
// matching control frame with PrepareControlWrite. Probing is bounded to 1<<20
// consecutive candidates before returning ErrHopByHopExhausted.
func (p *PendingRequests) ReserveControlHopByHop() (uint32, error) {
	return p.reserveHop(true)
}

// ReleaseControlHopByHop releases an identifier previously acquired with
// ReserveControlHopByHop.
func (p *PendingRequests) ReleaseControlHopByHop(hop uint32) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if lease, ok := p.hopLeased[hop]; ok && lease.control {
		delete(p.hopLeased, hop)
	}
	p.mu.Unlock()
}

func (p *PendingRequests) reserveHop(control bool) (uint32, error) {
	if p == nil {
		return 0, ErrHopByHopExhausted
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.hopSeeded {
		p.nextHop = cryptoSeed32()
		p.hopSeeded = true
	}
	if p.hopLeased == nil {
		p.hopLeased = make(map[uint32]hopLease)
	}
	const maxProbes = 1 << 20
	for range maxProbes {
		id := p.nextHop
		p.nextHop++
		if _, used := p.hopPending[id]; used {
			continue
		}
		if _, used := p.hopReserved[id]; used {
			continue
		}
		if _, used := p.hopLeased[id]; used {
			continue
		}
		p.hopLeased[id] = hopLease{control: control}
		return id, nil
	}
	return 0, ErrHopByHopExhausted
}

// CloseAdmission freezes request ownership at logical Closing (RFC 6733 §5.6).
func (p *PendingRequests) CloseAdmission() {
	p.mu.Lock()
	if !p.closing {
		p.closedLocked()
		p.closing = true
		close(p.closed)
	}
	p.mu.Unlock()
}

// HasPending reports whether requests sent here still await answers (§5.4).
func (p *PendingRequests) HasPending() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.pending) != 0
}

// HasHopByHop reports whether any pending, reserved, or leased request on this
// connection currently owns Hop-by-Hop identifier hop (RFC 6733 §3).
func (p *PendingRequests) HasHopByHop(hop uint32) bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.hopPending[hop]; ok {
		return true
	}
	if _, ok := p.hopReserved[hop]; ok {
		return true
	}
	_, ok := p.hopLeased[hop]
	return ok
}

// MatchAnswer consumes a matching request once when consume is true. Matching
// includes command, application and both identifiers (RFC 6733 §§3, 6.2.1).
func (p *PendingRequests) MatchAnswer(m *Message, consume bool) bool {
	if m == nil || m.Header == nil || m.Header.CommandFlags&RequestFlag != 0 {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	key := keyForRequest(m.Header)
	if p.pending[key] == nil {
		return false
	}
	if consume {
		delete(p.pending, key)
		if p.stats != nil {
			p.stats.pending.Add(-1)
		}
		p.releaseBudgetLocked(key)
		if owner, ok := p.hopPending[key.hop]; ok && owner == key {
			delete(p.hopPending, key.hop)
		}
	}
	return true
}

// PendingRequests enables tracking on this native connection generation.
func (w *response) PendingRequests() *PendingRequests {
	p := w.requests.Load()
	if p == nil {
		p = &PendingRequests{stats: &w.conn.server.counters}
		if !w.requests.CompareAndSwap(nil, p) {
			p = w.requests.Load()
		}
	}
	return p
}

func (w *response) requestPublication(b []byte) *RequestWrite {
	if p := w.requests.Load(); p != nil {
		return p.publication(b)
	}
	return nil
}

// A retransmission shares its key's budget while any writer or answer
// ownership remains. Never wait for capacity under the tracker or gate lock.
type pendingBudget struct {
	permit  *resource.Permit
	writers int
}

func (r *RequestWrite) reservePending(c *resource.Controller, ctx context.Context, fence, closing <-chan struct{}) (func(), error) {
	p := r.tracker
	p.mu.Lock()
	b := p.budgets[r.key]
	if b == nil {
		p.mu.Unlock()
		permit, err := c.AcquireUntil(ctx, fence, closing, r.done, resource.Pending, 1, resource.Policy)
		if err != nil {
			return nil, err
		}
		p.mu.Lock()
		b = p.budgets[r.key]
		if b == nil {
			b = &pendingBudget{permit: permit}
			if p.budgets == nil {
				p.budgets = make(map[requestKey]*pendingBudget)
			}
			p.budgets[r.key] = b
		} else {
			permit.Release()
		}
	}
	b.writers++
	p.mu.Unlock()
	return func() {
		p.mu.Lock()
		b.writers--
		p.releaseBudgetLocked(r.key)
		p.mu.Unlock()
	}, nil
}
func (p *PendingRequests) releaseBudgetLocked(k requestKey) {
	if b := p.budgets[k]; b != nil && b.writers == 0 && p.pending[k] == nil {
		b.permit.Release()
		delete(p.budgets, k)
	}
}
func (p *PendingRequests) releaseBudgets() {
	p.mu.Lock()
	for _, b := range p.budgets {
		b.permit.Release()
	}
	if p.stats != nil {
		p.stats.pending.Add(-int64(len(p.pending)))
		p.stats = nil
	}
	p.budgets = nil
	p.mu.Unlock()
}
