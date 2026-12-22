package peer

import (
	"container/heap"
	"container/list"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"log/slog"
	"slices"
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
	heapIdx      int // -1 until completion and after removal
	sequence     uint64
	readers      int // concurrent copies of the immutable template
	cached       *list.Element
}

type duplicateSuppressor struct {
	owner *Manager
	cfg   DuplicateSuppressionConfig

	mu       sync.Mutex
	closed   bool
	entries  map[duplicateKey]*duplicateEntry
	expiry   expiryHeap
	sequence uint64
	maxNow   time.Time
	answers  list.List // ready subset in completion order

	totals                                    DuplicateStats
	inFlight, replayable, tombstones, waiters int
	bytes, pinnedBytes, answerBytes           int
}

// expiryHeap stores pointers directly. Reserve each leader's slot at admission
// so publishing its expiry needs neither a wrapper nor a backing array growth.
type expiryHeap []*duplicateEntry

func (h expiryHeap) Len() int { return len(h) }
func (h expiryHeap) Less(i, j int) bool {
	if cmp := h[i].expires.Compare(h[j].expires); cmp != 0 {
		return cmp < 0
	}
	return h[i].sequence < h[j].sequence
}
func (h expiryHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIdx, h[j].heapIdx = i, j
}
func (h *expiryHeap) Push(x any) {
	e := x.(*duplicateEntry)
	e.heapIdx = len(*h)
	*h = append(*h, e)
}
func (h *expiryHeap) Pop() any {
	last := len(*h) - 1
	e := (*h)[last]
	(*h)[last] = nil
	*h = (*h)[:last]
	e.heapIdx = -1
	return e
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
	raw := s.m.clockNow()
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	before := d.evictions()
	e, leader := d.lookupOrInsert(key, scope, req.Header, sum, d.logicalNow(raw))
	if e == nil {
		d.unlockAndEmit(before, diam.EventDuplicateMiss, diam.EventDuplicateAdmissionRejected)
		s.rejectOverloadedRequest(req)
		return
	}
	if leader {
		d.unlockAndEmit(before, diam.EventDuplicateMiss)
		c := &recordingConn{Conn: s.handlerConn, d: d, request: *req.Header}
		defer c.finish(e, s.m)
		handler.ServeDIAM(c, req)
		return
	}
	if e.scope != scope || e.app != req.Header.ApplicationID || e.command != req.Header.CommandCode || e.fingerprint != sum {
		d.unlockAndEmit(before)
		s.rejectDuplicate(req, diam.UnableToComply, nil)
		return
	}
	d.totals.Hits++
	wait := e.state == duplicateInFlight
	if wait {
		if d.waiters >= d.cfg.MaxWaiters {
			d.totals.WaiterRejections++
			d.unlockAndEmit(before, diam.EventDuplicateHit, diam.EventDuplicateWaiterRejected)
			s.rejectOverloadedRequest(req)
			return
		}
		d.waiters++
	}
	d.unlockAndEmit(before, diam.EventDuplicateHit)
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
		d.totals.ReplayFailures++
	} else {
		d.totals.Replays++
	}
	d.mu.Unlock()
	if err != nil {
		d.emit(diam.EventDuplicateReplayFailed)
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
	if !s.security.ValidUntil.IsZero() || a.discovery.Load() != nil {
		now := s.m.clockNow()
		if !s.securityLiveAt(now) || !a.leaseLiveAt(now) {
			return false
		}
	}
	bound, generation := s.binding()
	return bound == a && gen == generation && req.Context().Err() == nil && !s.isRetired() &&
		!s.closing.Load() && !s.c.Closed() && !a.retiring.Load()
}

func (d *duplicateSuppressor) wait(s *session, a *actor, req *diam.Message, e *duplicateEntry) bool {
	defer func() {
		d.mu.Lock()
		if !d.closed {
			d.waiters--
		}
		d.mu.Unlock()
	}()
	waitBudget := d.cfg.WaitTimeout
	for {
		if waitBudget <= 0 {
			return false
		}
		remaining := waitBudget
		leaseFirst := false
		if lease := a.discovery.Load(); lease != nil {
			if lease.revoked {
				return false
			}
			if until := lease.expires.Sub(s.m.clockNow()); until < remaining {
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
			stopped := timer.Stop()
			return stopped || leaseFirst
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
			waitBudget -= remaining
			// A refreshed lease may extend beyond the old deadline.
			continue
		}
		timer.Stop()
		return false
	}
}

// Sample the configured clock outside mu. Concurrent workers may acquire mu
// in a different order than they sampled it.
func (d *duplicateSuppressor) now() time.Time {
	raw := d.owner.clockNow()
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.logicalNow(raw)
}

// All index, budget and logical clock operations below require mu.
func (d *duplicateSuppressor) logicalNow(raw time.Time) time.Time {
	if raw.Before(d.maxNow) {
		return d.maxNow
	}
	d.maxNow = raw
	return raw
}

// lookupOrInsert returns a nil entry only when every slot is live. A hit
// still requires scope and fingerprint validation before waiting or replay.
func (d *duplicateSuppressor) lookupOrInsert(key duplicateKey, scope duplicateScope, h *diam.Header, sum [sha256.Size]byte, now time.Time) (*duplicateEntry, bool) {
	d.expire(now)
	if e := d.entries[key]; e != nil {
		if e.state == duplicateInFlight || now.Before(e.expires) {
			return e, false
		}
		d.removeExpired(e)
	}

	d.totals.Misses++
	for len(d.entries) >= d.cfg.MaxEntries && d.expired(now) {
		d.removeExpired(d.expiry[0])
	}
	if len(d.entries) >= d.cfg.MaxEntries {
		d.totals.AdmissionRejections++
		return nil, false
	}
	scope.name = strings.Clone(scope.name)
	e := &duplicateEntry{
		key: key, scope: scope, fingerprint: sum,
		app: h.ApplicationID, command: h.CommandCode,
		ready: make(chan struct{}),
	}
	d.insert(e)
	return e, true
}

func (d *duplicateSuppressor) insert(e *duplicateEntry) {
	e.heapIdx = -1
	d.expiry = slices.Grow(d.expiry, d.inFlight+1)
	d.entries[e.key] = e
	d.inFlight++
}

func (d *duplicateSuppressor) expired(now time.Time) bool {
	return len(d.expiry) != 0 && !now.Before(d.expiry[0].expires)
}

func (d *duplicateSuppressor) expire(now time.Time) {
	for i := 0; i < 16 && d.expired(now); i++ {
		d.removeExpired(d.expiry[0])
	}
}

func (d *duplicateSuppressor) removeExpired(e *duplicateEntry) {
	d.totals.Expirations++
	delete(d.entries, e.key)
	if e.heapIdx >= 0 {
		heap.Remove(&d.expiry, e.heapIdx)
	}
	switch e.state {
	case duplicateReady:
		d.dropAnswer(e)
	case duplicateNoReplay:
		d.tombstones--
	case duplicateInFlight:
		d.inFlight--
	}
}

func (d *duplicateSuppressor) discard(e *duplicateEntry) {
	d.dropAnswer(e)
	d.tombstones++
}

func (d *duplicateSuppressor) dropAnswer(e *duplicateEntry) {
	// When expiry races a copy, the last reader releases the template.
	if e.readers == 0 {
		d.answerBytes -= len(e.answer)
		d.bytes -= len(e.answer)
	}
	d.answers.Remove(e.cached)
	e.cached = nil
	e.answer = nil
	e.state = duplicateNoReplay
	d.replayable--
}

// reserve charges an active capture or replay. First reclaim expired
// identities, then verify that demoting live answers can actually suffice.
func (d *duplicateSuppressor) reserve(n int, now time.Time, source *duplicateEntry) bool {
	if d.closed {
		return false
	}
	for n > d.cfg.MaxBytes-d.bytes && d.expired(now) {
		d.removeExpired(d.expiry[0])
	}
	sourceBytes := 0
	if source != nil && source.state == duplicateReady && source.readers == 0 {
		sourceBytes = len(source.answer) // otherwise already pinned
	}
	if n > d.cfg.MaxBytes-d.pinnedBytes-sourceBytes {
		return false
	}
	for cur := d.answers.Front(); n > d.cfg.MaxBytes-d.bytes; {
		next := cur.Next()
		if entry := cur.Value.(*duplicateEntry); entry != source && entry.readers == 0 {
			d.discard(entry)
			d.totals.AnswerEvictions++
		}
		cur = next
	}
	d.pinnedBytes += n
	d.bytes += n
	return true
}

func (d *duplicateSuppressor) complete(e *duplicateEntry, answer []byte, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || e.state != duplicateInFlight {
		return
	}
	d.inFlight--
	e.expires = d.logicalNow(now).Add(d.cfg.TTL)
	d.sequence++
	e.sequence = d.sequence
	if answer != nil {
		d.pinnedBytes -= len(answer)
		d.answerBytes += len(answer)
		d.replayable++
		e.answer = answer
		e.state = duplicateReady
		e.cached = d.answers.PushBack(e)
	} else {
		d.tombstones++
		e.state = duplicateNoReplay
	}
	heap.Push(&d.expiry, e)
	close(e.ready)
}

func (d *duplicateSuppressor) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	d.entries = nil
	d.expiry = nil
	d.answers.Init()
	d.inFlight, d.waiters, d.replayable, d.tombstones = 0, 0, 0, 0
	d.bytes, d.answerBytes, d.pinnedBytes = 0, 0, 0
}
