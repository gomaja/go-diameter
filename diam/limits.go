package diam

import (
	"errors"
	"time"

	"github.com/gomaja/go-diameter/diam/internal/resource"
)

var (
	ErrInvalidLimits = errors.New("diam: invalid limits or timeouts")
	ErrLimitReached  = resource.ErrLimitReached
	ErrRuntimeClosed = resource.ErrClosed
)

type LimitError = resource.LimitError

// SaturationPolicy controls whether admission waits for capacity or fails immediately.
type SaturationPolicy uint8

const (
	Backpressure SaturationPolicy = iota
	RejectImmediately
)

// ServerLimits applies across all servers sharing a Runtime. Zero selects
// finite defaults. MaxConcurrentHandlers and MaxQueuedHandlers are per connection.
type ServerLimits struct {
	MaxConnections, MaxConcurrentHandshakes, MaxUnauthenticated int
	MaxConcurrentHandlers, MaxQueuedHandlers                    int
	MaxTotalHandlers, MaxTotalQueuedHandlers                    int
	MaxPendingRequests, MaxWriteWaiters                         int
	MaxBufferedBytes, MaxQueuedBytes                            int64
	MaxShutdownWorkers, MaxAbortWorkers                         int
	SaturationPolicy                                            SaturationPolicy
}

// Timeouts bounds each establishment, I/O and shutdown stage. Zero selects
// the corresponding value from DefaultTimeouts.
type Timeouts struct {
	Connect, Handshake, Capabilities, Read, Write, Retirement, Shutdown time.Duration
}

func DefaultServerLimits() ServerLimits {
	return ServerLimits{MaxConnections: 1024, MaxConcurrentHandshakes: 64, MaxUnauthenticated: 128,
		MaxConcurrentHandlers: 32, MaxQueuedHandlers: 128, MaxTotalHandlers: 512, MaxTotalQueuedHandlers: 4096,
		MaxPendingRequests: 16384, MaxWriteWaiters: 4096, MaxBufferedBytes: 128 << 20, MaxQueuedBytes: 128 << 20,
		MaxShutdownWorkers: 32, MaxAbortWorkers: 32}
}
func DefaultTimeouts() Timeouts {
	return Timeouts{Connect: 10 * time.Second, Handshake: 10 * time.Second, Capabilities: 10 * time.Second,
		Read: 5 * time.Minute, Write: 30 * time.Second, Retirement: defaultRetirementTimeout, Shutdown: 30 * time.Second}
}
func finite[T ~int | ~int64](v *T, d T) bool {
	if *v == 0 {
		*v = d
	}
	return *v > 0
}
func defaults(l *ServerLimits, t *Timeouts) bool {
	d, s := DefaultServerLimits(), DefaultTimeouts()
	return l.SaturationPolicy <= RejectImmediately &&
		finite(&l.MaxConnections, d.MaxConnections) &&
		finite(&l.MaxConcurrentHandshakes, d.MaxConcurrentHandshakes) &&
		finite(&l.MaxUnauthenticated, d.MaxUnauthenticated) &&
		finite(&l.MaxConcurrentHandlers, d.MaxConcurrentHandlers) &&
		finite(&l.MaxQueuedHandlers, d.MaxQueuedHandlers) &&
		finite(&l.MaxTotalHandlers, d.MaxTotalHandlers) &&
		finite(&l.MaxTotalQueuedHandlers, d.MaxTotalQueuedHandlers) &&
		finite(&l.MaxPendingRequests, d.MaxPendingRequests) &&
		finite(&l.MaxWriteWaiters, d.MaxWriteWaiters) &&
		finite(&l.MaxBufferedBytes, d.MaxBufferedBytes) &&
		finite(&l.MaxQueuedBytes, d.MaxQueuedBytes) &&
		finite(&l.MaxShutdownWorkers, d.MaxShutdownWorkers) &&
		finite(&l.MaxAbortWorkers, d.MaxAbortWorkers) &&
		finite(&t.Connect, s.Connect) &&
		finite(&t.Handshake, s.Handshake) &&
		finite(&t.Capabilities, s.Capabilities) &&
		finite(&t.Read, s.Read) &&
		finite(&t.Write, s.Write) &&
		finite(&t.Retirement, s.Retirement) &&
		finite(&t.Shutdown, s.Shutdown)
}
