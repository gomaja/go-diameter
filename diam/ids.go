package diam

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// ErrHopByHopExhausted reports that no available Hop-by-Hop identifier was
// found — either because all 2^32 identifiers are reserved on the connection or
// because the bounded probe budget (1<<20 consecutive candidates) was exhausted
// against occupied identifiers (internal active entries or an external inUse
// predicate on HopByHopAllocator, or pending, reserved, and leased entries on
// PendingRequests).
var ErrHopByHopExhausted = errors.New("diam: Hop-by-Hop identifier allocation exhausted")

// HopByHopAllocator assigns connection-scoped Hop-by-Hop identifiers that do
// not collide with currently reserved or in-flight requests (RFC 6733 §3).
// It is safe for concurrent use.
type HopByHopAllocator struct {
	mu     sync.Mutex
	next   uint32
	active map[uint32]struct{}
}

// NewHopByHopAllocator returns a HopByHopAllocator seeded from crypto/rand.
func NewHopByHopAllocator() *HopByHopAllocator {
	return NewHopByHopAllocatorWithSeed(cryptoSeed32())
}

// NewHopByHopAllocatorWithSeed returns a HopByHopAllocator starting from seed.
// Useful for deterministic collision and wraparound tests.
func NewHopByHopAllocatorWithSeed(seed uint32) *HopByHopAllocator {
	return &HopByHopAllocator{
		next:   seed,
		active: make(map[uint32]struct{}),
	}
}

// Reserve allocates the next Hop-by-Hop identifier not currently active (and
// not busy according to optional inUse checks, such as PendingRequests).
func (a *HopByHopAllocator) Reserve(inUse ...func(uint32) bool) (uint32, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.active == nil {
		a.active = make(map[uint32]struct{})
	}
	if uint64(len(a.active)) >= 1<<32 {
		return 0, ErrHopByHopExhausted
	}
	// Limit probing to avoid spinning forever if an external predicate claims
	// every identifier. In normal operation the first probe succeeds in O(1).
	const maxProbes = 1 << 20
	for range maxProbes {
		id := a.next
		a.next++
		if _, used := a.active[id]; used {
			continue
		}
		conflict := false
		for _, fn := range inUse {
			if fn != nil && fn(id) {
				conflict = true
				break
			}
		}
		if conflict {
			continue
		}
		a.active[id] = struct{}{}
		return id, nil
	}
	return 0, ErrHopByHopExhausted
}

// Release frees a previously reserved Hop-by-Hop identifier for reuse once its
// transaction and writer pins have completed.
func (a *HopByHopAllocator) Release(id uint32) {
	a.mu.Lock()
	delete(a.active, id)
	a.mu.Unlock()
}

// Len reports the number of currently reserved Hop-by-Hop identifiers.
func (a *HopByHopAllocator) Len() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.active)
}

// EndToEndAllocator generates origin-scoped End-to-End identifiers initialized
// using the RFC 6733 §3 timestamp/random scheme: the high 12 bits are seeded
// from the low 12 bits of the current Unix timestamp (seconds) and the low 20
// bits start at a cryptographically random value, advancing monotonically by 1
// across the full 32-bit space.
//
// Within a single process lifetime, Next never repeats until 2^32 (~4.29B)
// identifiers have been generated, avoiding the birthday collisions (~77k
// messages) of independent uniform random generation.
//
// Across process restarts, RFC 6733 §3's timestamp/random seeding provides
// probabilistic collision avoidance rather than an unconditional guarantee:
// same-second restarts or carry from the low 20 bits into the 12-bit timestamp
// field can still overlap. Deployments requiring strict deterministic 4-minute
// uniqueness across arbitrary crashes or restarts must durably persist and
// advance the allocator watermark BEFORE an identifier becomes externally
// visible on the wire (for example, by checkpointing an ahead-of-use block via
// State / NewEndToEndAllocatorFromState; restoring a stale checkpoint can
// repeat identifiers), or supply a durable generator (such as
// sm.Settings.EndToEnd or peer.Config.EndToEnd).
type EndToEndAllocator struct {
	state atomic.Uint32
}

// NewEndToEndAllocator initializes an EndToEndAllocator seeded from time.Now
// and crypto/rand per RFC 6733 §3.
func NewEndToEndAllocator() *EndToEndAllocator {
	return NewEndToEndAllocatorAt(time.Now(), cryptoSeed32())
}

// NewEndToEndAllocatorAt initializes an EndToEndAllocator from explicit time
// and random seed values (for deterministic tests and restart simulations).
func NewEndToEndAllocatorAt(now time.Time, randomSeed uint32) *EndToEndAllocator {
	high := uint32(now.Unix()&0xfff) << 20
	low := randomSeed & 0xfffff
	a := &EndToEndAllocator{}
	a.state.Store(high | low)
	return a
}

// NewEndToEndAllocatorFromState initializes an EndToEndAllocator resuming from
// a previously persisted 32-bit state (see State). For crash-safe deterministic
// uniqueness across restarts, callers must durably persist an ahead-of-use
// watermark before emitting identifiers up to that watermark; restoring a stale
// checkpoint can repeat identifiers.
func NewEndToEndAllocatorFromState(saved uint32) *EndToEndAllocator {
	a := &EndToEndAllocator{}
	a.state.Store(saved)
	return a
}

// State returns the last allocated 32-bit value (or initial seed before the
// first Next call) so callers can checkpoint progress to durable storage.
// For crash-safe deterministic uniqueness across restarts, persist an advanced
// watermark durably before identifiers up to that watermark become externally
// visible on the wire.
func (a *EndToEndAllocator) State() uint32 {
	return a.state.Load()
}

// Next returns the next End-to-End identifier. It is lock-free and safe for
// concurrent use.
func (a *EndToEndAllocator) Next() uint32 {
	return a.state.Add(1)
}

var (
	defaultEndToEndOnce sync.Once
	defaultEndToEnd     *EndToEndAllocator
)

// NextEndToEndID returns an origin-scoped End-to-End identifier from the
// process-wide RFC 6733 §3 allocator.
func NextEndToEndID() uint32 {
	defaultEndToEndOnce.Do(func() {
		defaultEndToEnd = NewEndToEndAllocator()
	})
	return defaultEndToEnd.Next()
}

func cryptoSeed32() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err == nil {
		return binary.BigEndian.Uint32(b[:])
	}
	return uint32(time.Now().UnixNano())
}
