package diam

import (
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/gomaja/go-diameter/diam/internal/observe"
	"github.com/gomaja/go-sctp"
)

var nextConnectionID atomic.Uint64

type serverCounters struct {
	connections, handshakes, active, queued, buffered, queuedBytes, pending, waiters, awaiting atomic.Int64
	accepted, rejected, failed, restarts, oversize                                             atomic.Uint64
}

// ServerStats contains live gauges followed by cumulative event counts.
type ServerStats struct {
	Connections          int64
	Handshakes           int64
	AwaitingCapabilities int64
	ActiveHandlers       int64
	QueuedHandlers       int64
	PendingRequests      int64
	WriteWaiters         int64
	BufferedBytes        int64
	QueuedBytes          int64
	AcceptedTotal        uint64
	RejectedTotal        uint64
	HandshakeFailures    uint64
	AssociationRestarts  uint64
	OversizeRejections   uint64
	ObserverDrops        uint64
	ObserverFailures     uint64
}

// Stats samples independent server-local counters without taking locks.
func (s *Server) Stats() ServerStats {
	c := &s.counters
	return ServerStats{
		Connections:          c.connections.Load(),
		Handshakes:           c.handshakes.Load(),
		AwaitingCapabilities: c.awaiting.Load(),
		ActiveHandlers:       c.active.Load(),
		QueuedHandlers:       c.queued.Load(),
		PendingRequests:      c.pending.Load(),
		WriteWaiters:         c.waiters.Load(),
		BufferedBytes:        c.buffered.Load(),
		QueuedBytes:          c.queuedBytes.Load(),
		AcceptedTotal:        c.accepted.Load(),
		RejectedTotal:        c.rejected.Load(),
		HandshakeFailures:    c.failed.Load(),
		AssociationRestarts:  c.restarts.Load(),
		OversizeRejections:   c.oversize.Load(),
		ObserverDrops:        s.dispatcher.Drops.Load(),
		ObserverFailures:     s.dispatcher.Failures.Load(),
	}
}

// ConnectionSnapshot includes privileged local addresses. Do not export it as labels.
type ConnectionSnapshot struct {
	ID, Generation                     uint64
	Transport                          Transport
	Security                           SecuritySummary
	Local, Remote                      []netip.AddrPort
	Streams                            StreamInfo
	EstablishedAt, LastRead, LastWrite time.Time
	Pending, Active, Queued            int
	BufferedBytes                      int64
	Draining, Retired                  bool
	Retirement                         RetirementReason
}

func timestamp(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.Unix(0, v)
}

func addressPorts(a net.Addr) []netip.AddrPort {
	switch v := a.(type) {
	case *sctp.Addr:
		if v == nil {
			return nil
		}
		out := make([]netip.AddrPort, 0, len(v.IPs))
		for _, ip := range v.IPs {
			out = append(out, netip.AddrPortFrom(ip, v.Port))
		}
		return out
	case *net.TCPAddr:
		if v != nil {
			return []netip.AddrPort{v.AddrPort()}
		}
	}
	if a != nil {
		if ap, err := netip.ParseAddrPort(a.String()); err == nil {
			return []netip.AddrPort{ap}
		}
	}
	return nil
}

// Snapshot returns a detached diagnostic view of a native connection generation.
func Snapshot(c Conn) ConnectionSnapshot {
	w, ok := ConnAs[*response](c)
	if !ok {
		return ConnectionSnapshot{}
	}
	return w.conn.snapshot()
}

func (c *conn) snapshot() ConnectionSnapshot {
	p := c.owner
	v := ConnectionSnapshot{ID: p.connID, Generation: c.generation, Transport: p.kind, Security: c.Security().Summary(), Streams: c.Streams(),
		EstablishedAt: timestamp(p.establishedAt.Load()), LastRead: timestamp(p.lastRead.Load()), LastWrite: timestamp(p.lastWrite.Load()),
		Active: int(c.running.Load()), Queued: int(c.queued.Load()), BufferedBytes: c.buffered.Load(), Retirement: RetirementReason(c.retirement.Load())}
	v.Retired = v.Retirement != 0
	c.drainMu.Lock()
	v.Draining = c.draining
	c.drainMu.Unlock()
	if r := c.writer.requests.Load(); r != nil {
		r.mu.Lock()
		v.Pending = len(r.pending)
		r.mu.Unlock()
	}
	if sc, ok := p.rwc.(interface {
		LocalAddrs() (*sctp.Addr, error)
		PeerAddrs() (*sctp.Addr, error)
	}); ok {
		if a, err := sc.LocalAddrs(); err == nil {
			v.Local = addressPorts(a)
		}
		if a, err := sc.PeerAddrs(); err == nil {
			v.Remote = addressPorts(a)
		}
	} else if dc, ok := p.rwc.(interface {
		LocalAddrs() ([]netip.AddrPort, error)
		RemoteAddrs() ([]netip.AddrPort, error)
	}); ok {
		if a, err := dc.LocalAddrs(); err == nil {
			v.Local = a
		}
		if a, err := dc.RemoteAddrs(); err == nil {
			v.Remote = a
		}
	}
	if len(v.Local) == 0 {
		v.Local = addressPorts(p.rwc.LocalAddr())
	}
	if len(v.Remote) == 0 {
		v.Remote = addressPorts(p.rwc.RemoteAddr())
	}
	return v
}

// Connections samples live generations without holding registry locks during I/O.
func (s *Server) Connections() []ConnectionSnapshot {
	s.mu.Lock()
	list := make([]*physicalConn, 0, len(s.diagnostics))
	for p := range s.diagnostics {
		list = append(list, p)
	}
	s.mu.Unlock()
	out := make([]ConnectionSnapshot, 0, len(list))
	for _, p := range list {
		p.mu.Lock()
		c, old := p.current, p.retired
		p.mu.Unlock()
		out = append(out, c.snapshot())
		if old != nil {
			select {
			case <-old.done:
			default:
				out = append(out, old.snapshot())
			}
		}
	}
	return out
}

func (c *conn) registered() {
	s := c.server
	s.mu.Lock()
	if s.diagnostics == nil {
		s.diagnostics = make(map[*physicalConn]struct{})
	}
	s.diagnostics[c.owner] = struct{}{}
	s.counters.connections.Add(1)
	s.mu.Unlock()
	if c.accepted {
		s.counters.accepted.Add(1)
		c.emit(Event{Kind: EventAccepted, Layer: LayerTransport, Outcome: OutcomeSuccess})
	}
	if c.Transport().IsSCTP() && s.observing() {
		c.emit(Event{Kind: EventAssociationEstablished, Layer: LayerSCTP, Outcome: OutcomeSuccess, Streams: c.Streams()})
	}
}

func (s *Server) observing() bool {
	return s.Observer != nil || s.LogMode != 0 || s.Runtime != nil && s.Runtime.Observer != nil
}

func (c *conn) emit(e Event) {
	if !c.server.observing() {
		return
	}
	e.ConnectionID = c.owner.connID
	e.Generation = c.generation
	e.Transport = c.Transport()
	e.Security = c.Security().Summary()
	if e.Direction == DirectionUnknown {
		e.Direction = DirectionOutbound
		if c.accepted {
			e.Direction = DirectionInbound
		}
	}
	c.server.emit(e)
}
func (s *Server) emit(e Event) {
	r := s.Runtime
	if s.Observer != nil && (r == nil || !sameObserver(s.Observer, r.Observer)) {
		if sink, ok := s.Observer.(observe.Sink[Event]); ok {
			sink.Observe(e)
		} else {
			s.dispatcher.Emit(s.Observer, e, droppedEvent)
		}
	}
	if r != nil && r.Observer != nil {
		r.dispatcher.Emit(r.Observer, e, droppedEvent)
	}
	if mode := s.logMode(); mode != 0 {
		s.events.Log(s.Logger, mode, e)
	}
}

func (s *Server) rejected(err error) {
	s.counters.rejected.Add(1)
	s.limit(err)
	s.emit(Event{Kind: EventRejected, Direction: DirectionInbound, Layer: LayerTransport, Outcome: OutcomeRejected, Reason: ClassifyReason(err)})
}
func (s *Server) limit(err error) {
	var l *LimitError
	if !errors.As(err, &l) {
		return
	}
	e := Event{Kind: EventLimitReached, Layer: LayerAdmission, Reason: ReasonCapacity, Outcome: OutcomeRejected, Limit: l.Limit, Current: l.Current}
	for k := ResourceConnections; k <= ResourceQueuedBytes; k++ {
		if k.String() == l.Resource {
			e.Resource = k
			break
		}
	}
	s.emit(e)
	if e.Resource == ResourceQueuedHandlers || e.Resource == ResourceQueuedBytes {
		e.Kind = EventQueueFull
		e.Reason = ReasonQueueFull
		s.emit(e)
	}
}

func (c *conn) frameFailure(err error, dir Direction, info MessageInfo, size int) {
	var bad *ppidError
	if errors.As(err, &bad) {
		info = bad.info
	}
	e := Event{Layer: LayerFraming, Reason: ClassifyReason(err), Outcome: OutcomeRejected, Direction: dir, Stream: info.Stream, PPID: info.PPID, Unordered: info.Unordered, Bytes: int64(size)}
	switch e.Reason {
	case ReasonMessageTooLarge:
		c.server.counters.oversize.Add(1)
		e.Kind = EventMessageRejected
	case ReasonInvalidFrame:
		e.Kind = EventInvalidFrame
	case ReasonInvalidStream:
		e.Kind = EventInvalidStream
	case ReasonInvalidPPID:
		e.Kind = EventInvalidPPID
	case ReasonCapacity:
		c.server.limit(err)
		return
	default:
		return
	}
	c.emit(e)
}

func (c *conn) handlerDelta(n int64) { c.running.Add(n); c.server.counters.active.Add(n) }
func (c *conn) queueDelta(n, size int64) {
	c.queued.Add(n)
	c.server.counters.queued.Add(n)
	c.server.counters.queuedBytes.Add(n * size)
}

// Without runtime permits, count frames owned by dispatch directly.
func (c *conn) bufferDelta(n int64) {
	if c.server.runtime == nil {
		c.buffered.Add(n)
		c.server.counters.buffered.Add(n)
	}
}

func (s *Server) observeShutdown(result *error) func() {
	if !s.shutdownStarted.CompareAndSwap(false, true) {
		return func() {}
	}
	s.emit(Event{Layer: LayerLifecycle, Kind: EventShutdownStarted})
	return func() {
		outcome := OutcomeSuccess
		if *result != nil {
			outcome = OutcomeFailure
		}
		s.emit(Event{Layer: LayerLifecycle, Kind: EventShutdownCompleted, Outcome: outcome, Reason: ClassifyReason(*result)})
		s.dispatcher.Close()
	}
}
