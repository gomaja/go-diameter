package peer

import (
	"container/list"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
)

// DuplicateSuppressionConfig controls one Manager's inbound request cache.
// Zero fields take the defaults below. Running handlers stay pinned until
// they return. Retention runs for TTL after handler completion.
// A missing, oversized or discarded answer suppresses further execution
// until expiry without replay.
type DuplicateSuppressionConfig struct {
	TTL            time.Duration // 4 minutes, the sender uniqueness interval (RFC 6733 §3)
	WaitTimeout    time.Duration // Timers.Request
	MaxEntries     int           // 16384, including running handlers and tombstones
	MaxBytes       int           // 32 MiB shared by captures, cached answers and replay copies
	MaxAnswerBytes int           // 64 KiB per original or rebuilt answer
	MaxWaiters     int           // 1024 across all connections

	// Authorize checks each arrival and returns a stable trust scope of
	// 1–256 bytes. It must be concurrency-safe, treat request as read-only
	// and enforce any access checks that replay would skip. Waiting retries
	// are checked again before replay. A denial or scope conflict fails closed.
	// Nil confines both direct and relayed requests to the admitted peer
	// registration across reconnects. Only matching explicit scopes can
	// share answers across registrations.
	// Authorize runs synchronously on the request worker. It must return
	// promptly, respect request.Context() and never call Manager.Close or
	// RemovePeer synchronously.
	Authorize func(c diam.Conn, request *diam.Message) (scope string, allowed bool)
}

func (c *DuplicateSuppressionConfig) defaults(request time.Duration) error {
	if c.TTL < 0 || c.WaitTimeout < 0 || c.MaxEntries < 0 || c.MaxBytes < 0 || c.MaxAnswerBytes < 0 || c.MaxWaiters < 0 {
		return errors.New("peer: negative duplicate suppression limit")
	}
	if c.TTL == 0 {
		c.TTL = 4 * time.Minute
	}
	if c.WaitTimeout == 0 {
		c.WaitTimeout = request
	}
	if c.MaxEntries == 0 {
		c.MaxEntries = 16384
	}
	if c.MaxBytes == 0 {
		c.MaxBytes = 32 << 20
	}
	if c.MaxAnswerBytes == 0 {
		c.MaxAnswerBytes = 64 << 10
	}
	if c.MaxWaiters == 0 {
		c.MaxWaiters = 1024
	}
	if c.MaxAnswerBytes < diam.HeaderLength || c.MaxAnswerBytes > diam.MaxMessageLength || c.MaxAnswerBytes > c.MaxBytes {
		return errors.New("peer: duplicate suppression MaxAnswerBytes outside message or byte limits")
	}
	return nil
}

// RFC 6733 §§3, 5.5.4. Neither T nor the hop identifier participates in
// identity. The scope and fingerprint guard hits, never create a second leader.
type duplicateKey struct {
	origin string
	end    uint32
}

type duplicateScope struct {
	registration <-chan struct{} // unique actor lifetime, without retaining its sessions
	name         string
}

type duplicateState uint8

const (
	duplicateInFlight duplicateState = iota
	duplicateReady
	duplicateNoReplay
)

type duplicateEntry struct {
	key          duplicateKey
	scope        duplicateScope
	app, command uint32
	fingerprint  [sha256.Size]byte
	expires      time.Time
	ready        chan struct{}
	state        duplicateState
	answer       []byte
	prev, next   *duplicateEntry
	cached       *list.Element
}

type duplicateSuppressor struct {
	owner          *Manager
	totals         DuplicateStats
	cfg            DuplicateSuppressionConfig
	mu             sync.Mutex
	entries        map[duplicateKey]*duplicateEntry
	oldest, newest *duplicateEntry // completed in publication order
	sweep          *duplicateEntry
	answers        list.List // ready subset, so demotion never scans tombstones
	bytes, waiters int
}

// RFC 6733 §§4.3.1, 6.3, 7.1.5 and 7.5. Report the first excess
// occurrence, or the zero-filled missing AVP in one Failed-AVP (Erratum 4615).
func duplicateOrigin(req *diam.Message) (string, uint32, []*diam.AVP) {
	var host *diam.AVP
	for _, a := range req.AVP {
		if a == nil || a.Code != avp.OriginHost || a.VendorID != 0 || a.Flags&avp.Vbit != 0 {
			continue
		}
		if host != nil {
			return "", diam.AVPOccursTooManyTimes, []*diam.AVP{a}
		}
		host = a
	}
	if host == nil {
		return "", diam.MissingAVP, []*diam.AVP{diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(""))}
	}
	id, ok := host.Data.(datatype.DiameterIdentity)
	if !ok || !id.Valid() {
		return "", diam.InvalidAVPValue, []*diam.AVP{host}
	}
	return identity(id), 0, nil
}

func (d *duplicateSuppressor) authorize(s *session, a *actor, req *diam.Message) (duplicateScope, bool) {
	if d.cfg.Authorize == nil {
		return duplicateScope{registration: a.done}, a.done != nil
	}
	name, ok := d.cfg.Authorize(s.handlerConn, req)
	return duplicateScope{name: name}, ok && len(name) > 0 && len(name) <= 256
}

// Stream self-delimiting AVPs in order, including Session-Id, destination
// and vendor-specific AVPs. Only base hop data can change on failover
// (RFC 6733 §§3, 6.1 and 6.2). Never serialize a whole request for a hit.
func duplicateFingerprint(req *diam.Message, origin string) ([sha256.Size]byte, error) {
	h := duplicateHasher{Hash: sha256.New()}
	var fixed [9]byte
	binary.BigEndian.PutUint32(fixed[:4], req.Header.ApplicationID)
	binary.BigEndian.PutUint32(fixed[4:8], req.Header.CommandCode)
	fixed[8] = req.Header.CommandFlags & diam.ProxiableFlag
	h.Write(fixed[:])
	var sum [sha256.Size]byte
	for _, a := range req.AVP {
		if a == nil {
			return sum, ErrInvalidRequest
		}
		if a.VendorID == 0 && a.Flags&avp.Vbit == 0 {
			switch a.Code {
			case avp.RouteRecord, avp.ProxyInfo:
				continue
			case avp.OriginHost:
				a = diam.NewAVP(a.Code, a.Flags, 0, datatype.DiameterIdentity(origin))
			}
		}
		if err := h.field(a); err != nil {
			return sum, err
		}
	}
	h.Sum(sum[:0])
	return sum, nil
}

// A single AVP may span nearly the entire request. Hash large strings in
// chunks and walk decoded groups directly, without allocating a second frame.
type duplicateHasher struct {
	hash.Hash
	scratch [1024]byte
}

func (h *duplicateHasher) field(a *diam.AVP) error {
	if a == nil || a.Data == nil || a.Data == (*diam.GroupedAVP)(nil) {
		return ErrInvalidRequest
	}
	// Frame every value by type and size. For groups use the child count
	// instead of re-measuring every subtree at each level.
	header := h.scratch[:14]
	binary.BigEndian.PutUint32(header[:4], a.Code)
	binary.BigEndian.PutUint32(header[4:8], a.VendorID)
	// RFC 6733 §4.1: receivers ignore reserved flag bits.
	header[8], header[9] = a.Flags&(avp.Vbit|avp.Mbit|avp.Pbit), byte(a.Data.Type())
	if group, ok := a.Data.(*diam.GroupedAVP); ok {
		binary.BigEndian.PutUint32(header[10:], uint32(len(group.AVP)))
		h.Write(header)
		for _, child := range group.AVP {
			if err := h.field(child); err != nil {
				return err
			}
		}
		return nil
	}
	binary.BigEndian.PutUint32(header[10:], uint32(a.Data.Len()))
	h.Write(header)
	switch v := a.Data.(type) {
	case datatype.UTF8String:
		h.text(string(v))
	case datatype.OctetString:
		h.text(string(v))
	case datatype.DiameterIdentity:
		h.text(string(v))
	case datatype.DiameterURI:
		h.text(string(v))
	case datatype.IPFilterRule:
		h.text(string(v))
	case datatype.QoSFilterRule:
		h.text(string(v))
	case datatype.Unknown:
		h.Write(v)
	case datatype.Grouped:
		h.Write(v)
	default:
		h.Write(v.Serialize())
	}
	return nil
}

func (h *duplicateHasher) text(value string) {
	for len(value) > 0 {
		n := copy(h.scratch[:], value)
		h.Write(h.scratch[:n])
		value = value[n:]
	}
}

func (d *duplicateSuppressor) serve(s *session, handler diam.Handler, req *diam.Message) {
	a, gen := s.binding()
	if a == nil || !duplicateLive(s, a, gen, req) {
		return
	}
	origin, code, failed := duplicateOrigin(req)
	if code != 0 {
		s.rejectDuplicate(req, code, failed)
		return
	}
	if !s.validateDuplicateAVPs(req) {
		return
	}
	scope, allowed := d.authorize(s, a, req)
	if !duplicateLive(s, a, gen, req) {
		return
	}
	if !allowed {
		s.rejectDuplicate(req, diam.AuthorizationRejected, nil)
		return
	}
	sum, err := duplicateFingerprint(req, origin)
	if err != nil {
		s.rejectDuplicate(req, diam.UnableToComply, nil)
		return
	}
	// Fingerprinting a large request may span shutdown.
	if !duplicateLive(s, a, gen, req) {
		return
	}
	key := duplicateKey{origin, req.Header.EndToEndID}
	now := s.m.now()
	d.mu.Lock()
	d.expire(now)
	e := d.entries[key]
	if e != nil && e.state != duplicateInFlight && !now.Before(e.expires) {
		d.remove(e)
		e = nil
	}
	if e == nil {
		d.count(diam.EventDuplicateMiss)
		if len(d.entries) >= d.cfg.MaxEntries {
			d.mu.Unlock()
			s.rejectOverloadedRequest(req)
			return
		}
		scope.name = strings.Clone(scope.name)
		e = &duplicateEntry{
			key: key, scope: scope, fingerprint: sum,
			app: req.Header.ApplicationID, command: req.Header.CommandCode,
			ready: make(chan struct{}),
		}
		d.entries[key] = e
		d.mu.Unlock()
		c := &recordingConn{Conn: s.handlerConn, d: d, request: *req.Header}
		defer c.finish(e, s.m)
		handler.ServeDIAM(c, req)
		return
	}
	if e.scope != scope || e.app != req.Header.ApplicationID || e.command != req.Header.CommandCode || e.fingerprint != sum {
		d.mu.Unlock()
		s.rejectDuplicate(req, diam.UnableToComply, nil)
		return
	}
	d.count(diam.EventDuplicateHit)
	wait := e.state == duplicateInFlight
	if wait {
		if d.waiters >= d.cfg.MaxWaiters {
			d.count(diam.EventDuplicateWaiterRejected)
			d.mu.Unlock()
			s.rejectOverloadedRequest(req)
			return
		}
		d.waiters++
	}
	d.mu.Unlock()
	if wait {
		if !d.wait(s, a, req, e) || !duplicateLive(s, a, gen, req) {
			return
		}
		current, ok := d.authorize(s, a, req)
		if !duplicateLive(s, a, gen, req) {
			return
		}
		if !ok || current != scope {
			s.rejectDuplicate(req, diam.AuthorizationRejected, nil)
			return
		}
	}
	err = d.replay(s, a, gen, req, e)
	d.mu.Lock()
	if err != nil {
		d.count(diam.EventDuplicateReplayFailed)
	} else {
		d.totals.Replays++
	}
	d.mu.Unlock()
	if err != nil {
		s.m.logFailure(s, req, "", slog.LevelDebug, "peer: duplicate request replay failed", err)
	}
}

// RFC 6733 §§4.1.1, 4.4, 7.1.3 and 7.5. Reject ambiguous vendor headers and
// malformed proxy paths before any handler can change application state.
func (s *session) validateDuplicateAVPs(req *diam.Message) bool {
	for i, field := range req.AVP {
		if field == nil {
			continue
		}
		code := uint32(diam.InvalidAVPValue)
		evidence := field
		switch {
		case field.Flags&avp.Vbit != 0 && field.VendorID == 0:
			code = diam.InvalidAVPBits
		case isProxyInfo(field):
			if validProxyInfoField(field, req) {
				continue
			}
			// Invalid group framing would also corrupt Failed-AVP. Keep the
			// offending header with an empty group (RFC 6733 §7.5).
			evidence = diam.NewAVP(field.Code, field.Flags, 0, &diam.GroupedAVP{})
		default:
			continue
		}
		// Message.Answer echoes Proxy-Info. Keep the invalid field only as
		// Failed-AVP evidence, preserving the original request for its owner.
		clean := *req
		clean.AVP = append(req.AVP[:i:i], req.AVP[i+1:]...)
		s.rejectDuplicate(&clean, code, []*diam.AVP{evidence})
		return false
	}
	return true
}

func validProxyInfoField(field *diam.AVP, req *diam.Message) bool {
	switch data := field.Data.(type) {
	case nil:
		return false
	case *diam.GroupedAVP:
		return validGroupedAVP(data)
	case datatype.Grouped:
		_, err := diam.DecodeGroupedWithSnapshot(data, req.Header.ApplicationID, req.DictionarySnapshot())
		return err == nil
	default:
		return true
	}
}

func validGroupedAVP(group *diam.GroupedAVP) bool {
	if group == nil {
		return false
	}
	for _, child := range group.AVP {
		if child == nil || child.Data == nil {
			return false
		}
		if nested, ok := child.Data.(*diam.GroupedAVP); ok && !validGroupedAVP(nested) {
			return false
		}
	}
	return true
}

func (s *session) rejectDuplicate(req *diam.Message, code uint32, failed []*diam.AVP) {
	answer, err := s.requestErrorAnswer(req, code, failed, code >= 3000 && code < 4000)
	if err != nil {
		s.m.logFailure(s, req, "", slog.LevelWarn, "peer: cannot build duplicate suppression error answer", err)
		return
	}
	if _, err := answer.WriteToContext(req.Context(), s.handlerConn); err != nil {
		s.m.logFailure(s, req, "", slog.LevelDebug, "peer: duplicate suppression error answer write failed", err)
	}
}

func duplicateLive(s *session, a *actor, gen uint64, req *diam.Message) bool {
	select {
	case <-s.closed:
		return false
	case <-s.m.closingCh:
		return false
	case <-a.retireSignal():
		return false
	case <-a.leaseStop:
		return false
	default:
	}
	if a.discovery.Load() != nil && req.Header.ApplicationID != 0 && !a.discoveryAllows(req.Header.ApplicationID) {
		return false
	}
	if active := a.activeSession.Load(); active != nil && active != s {
		return false
	}
	bound, generation := s.binding()
	return bound == a && gen == generation && req.Context().Err() == nil && !s.isRetired() &&
		s.securityLive() && !s.closing.Load() && !s.c.Closed() && !a.retiring.Load() && a.leaseLive()
}

func (d *duplicateSuppressor) wait(s *session, a *actor, req *diam.Message, e *duplicateEntry) bool {
	defer func() {
		d.mu.Lock()
		d.waiters--
		d.mu.Unlock()
	}()
	deadline := s.m.now().Add(d.cfg.WaitTimeout)
	for {
		remaining := deadline.Sub(s.m.now())
		leaseFirst := false
		if lease := a.discovery.Load(); lease != nil {
			if lease.revoked {
				return false
			}
			if until := lease.expires.Sub(s.m.cfg.Now()); until < remaining {
				remaining, leaseFirst = until, true
			}
		}
		if remaining <= 0 {
			return false
		}
		tick := make(chan struct{})
		timer := s.m.cfg.Clock.AfterFunc(remaining, func() { close(tick) })
		select {
		case <-e.ready:
			timer.Stop()
			return s.m.now().Before(deadline)
		case <-req.Context().Done():
		case <-s.closed:
		case <-a.leaseStop:
		case <-s.m.closingCh:
		case <-a.retireSignal():
		case <-tick:
			timer.Stop()
			if !leaseFirst {
				return false
			}
			// A refreshed lease may extend beyond the old deadline.
			continue
		}
		timer.Stop()
		return false
	}
}

// All list and budget operations run under mu. Completion order may differ
// from admission order, so rotate a bounded sweep past unexpired entries.
func (d *duplicateSuppressor) expire(now time.Time) {
	if d.sweep == nil {
		d.sweep = d.oldest
	}
	for i := 0; i < 16 && d.sweep != nil; i++ {
		e := d.sweep
		d.sweep = e.next
		if !now.Before(e.expires) {
			d.remove(e)
		}
	}
}

func (d *duplicateSuppressor) remove(e *duplicateEntry) {
	d.count(diam.EventDuplicateEvicted)
	delete(d.entries, e.key)
	d.discard(e)
	if d.sweep == e {
		d.sweep = e.next
	}
	if e.prev == nil {
		d.oldest = e.next
	} else {
		e.prev.next = e.next
	}
	if e.next == nil {
		d.newest = e.prev
	} else {
		e.next.prev = e.prev
	}
	e.prev, e.next = nil, nil
}

func (d *duplicateSuppressor) discard(e *duplicateEntry) {
	d.bytes -= len(e.answer)
	e.answer = nil
	e.state = duplicateNoReplay
	if e.cached != nil {
		d.answers.Remove(e.cached)
		e.cached = nil
	}
}

// reserve may discard older cached answers but never an active capture,
// an active replay buffer, or the template being copied.
func (d *duplicateSuppressor) reserve(n int, source *duplicateEntry) bool {
	for cur := d.answers.Front(); n > d.cfg.MaxBytes-d.bytes && cur != nil; {
		next := cur.Next()
		if entry := cur.Value.(*duplicateEntry); entry != source {
			d.count(diam.EventDuplicateEvicted)
			d.discard(entry)
		}
		cur = next
	}
	if n > d.cfg.MaxBytes-d.bytes {
		return false
	}
	d.bytes += n
	return true
}

func (d *duplicateSuppressor) complete(e *duplicateEntry, answer []byte, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	e.expires = now.Add(d.cfg.TTL)
	e.state = duplicateNoReplay
	if answer != nil {
		e.answer = answer
		e.state = duplicateReady
		e.cached = d.answers.PushBack(e)
	}
	e.prev = d.newest
	if d.newest != nil {
		d.newest.next = e
	} else {
		d.oldest = e
	}
	d.newest = e
	close(e.ready)
}
