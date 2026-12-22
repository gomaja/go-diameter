package dnsdiam

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/peer"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

const (
	defaultTargetPeers                = 2
	maxTargetPeers                    = 64
	defaultMaxConcurrentReconciles    = 16
	maxConcurrentReconciliationsLimit = 256
	refreshEventQueueSize             = 256
)

const (
	transportBitTLS uint8 = 1 << iota
	transportBitDTLS
	transportBitTCP
	transportBitSCTP
)

type bindingKey struct {
	realm string
	app   uint32
}

type bindingRef struct {
	host string
	key  bindingKey
}

type watchConstraints struct {
	requireAuthenticated bool
	mask                 uint8
	order                []Transport
}

func transportBit(t Transport) uint8 {
	switch t {
	case TLS:
		return transportBitTLS
	case DTLS:
		return transportBitDTLS
	case TCP:
		return transportBitTCP
	case SCTP:
		return transportBitSCTP
	default:
		return 0
	}
}

func (p Policy) normalizeConstraints(req Request) (watchConstraints, error) {
	allowed := p.transports()
	transports := req.Transports
	if len(transports) == 0 {
		transports = allowed
	}
	var c watchConstraints
	c.requireAuthenticated = req.RequireAuthenticated
	seen := make(map[Transport]bool, len(transports))

	for _, raw := range transports {
		t, ok := normalizeTransport(raw)
		if !ok || seen[t] {
			return watchConstraints{}, fmt.Errorf("%w: transport %q", ErrInvalid, raw)
		}
		seen[t] = true
		if !slices.Contains(allowed, t) {
			continue
		}
		c.mask |= transportBit(t)
		c.order = append(c.order, t)
	}
	if c.mask == 0 {
		return watchConstraints{}, ErrUnauthorized
	}
	return c, nil
}

func intersectConstraints(base, other watchConstraints) (watchConstraints, bool) {
	mask := base.mask & other.mask
	if mask == 0 {
		return watchConstraints{}, false
	}
	order := make([]Transport, 0, len(base.order))
	for _, t := range base.order {
		if mask&transportBit(t) != 0 {
			order = append(order, t)
		}
	}
	for _, t := range other.order {
		if mask&transportBit(t) != 0 && !slices.Contains(order, t) {
			order = append(order, t)
		}
	}
	return watchConstraints{
		requireAuthenticated: base.requireAuthenticated || other.requireAuthenticated,
		mask:                 mask,
		order:                order,
	}, true
}

func (w watchConstraints) toRequest(key bindingKey) Request {
	return Request{
		Realm:                key.realm,
		ApplicationID:        key.app,
		Transports:           slices.Clone(w.order),
		RequireAuthenticated: w.requireAuthenticated,
	}
}

func bindingMatchesConstraints(b managedBinding, w watchConstraints) bool {
	if w.mask&transportBit(b.candidate.Transport) == 0 {
		return false
	}
	if w.requireAuthenticated && !b.authenticated {
		return false
	}
	return true
}

type managedBinding struct {
	candidate     Candidate
	spec          peer.Discovery
	revision      uint64
	authenticated bool
	gen           uint64
}

type managedHost struct {
	lease    *peer.Lease
	bindings map[bindingKey]managedBinding
	spec     peer.Discovery
}

// All bindings of one managed host share a single frozen endpoint policy.
// Call under the host gate and c.mu.
func (h *managedHost) retained(c Candidate, revision uint64) []peer.Endpoint {
	if h == nil || len(h.bindings) == 0 {
		return nil
	}
	for _, b := range h.bindings {
		if b.revision != revision || b.candidate.Transport != c.Transport || b.candidate.Port != c.Port || b.candidate.Host != c.Host {
			return nil
		}
	}
	return h.spec.Peer.Endpoints
}

type hostMutation struct {
	host          string
	removedOnly   bool
	hadPriorKey   bool
	priorBinding  managedBinding
	priorSiblings map[bindingKey]managedBinding
	installedGen  uint64
}

type refGate struct {
	ch   chan struct{}
	refs int
}

// Controller owns the leases it acquires. Unrelated (realm, application)
// bindings reconcile concurrently up to Policy.MaxConcurrentReconciliations,
// while operations on the same binding serialize per key before consuming a
// global reconciliation slot, and shared-host lease updates serialize per host
// without holding a global lock across DNS or peer acquisition. Strict acyclic
// lock ordering is maintained throughout: keyGates -> concSem -> hostGates -> mu.
// Cancellation rolls back uncommitted additions, refreshes, and replacements
// started by the canceled operation while preserving still-valid prior bindings
// and sibling applications. It never replaces manually configured peer
// ownership. A single host can serve multiple applications in one requested
// realm; sharing one host across different requested realms is rejected
// conservatively.
type Controller struct {
	discoverer *Discoverer
	manager    *peer.Manager
	policy     Policy
	ctx        context.Context
	cancel     context.CancelFunc
	closeOnce  sync.Once
	done       chan struct{}
	activeOps  sync.WaitGroup
	retired    sync.WaitGroup
	concSem    chan struct{}
	refreshCh  chan RefreshEvent

	mu              sync.Mutex
	closed          bool
	owned           map[string]*managedHost
	ownersByKey     map[bindingKey]map[string]struct{}
	deadlines       map[bindingRef]*expiry[bindingRef]
	reapHeap        expiryHeap[bindingRef]
	reapGen         uint64
	inFlightHosts   map[string]map[bindingKey]managedBinding
	publishingHosts map[string]map[bindingKey]managedBinding
	persistent      map[bindingKey]bool
	watchOwners     map[bindingKey]map[uint64]watchConstraints
	nextWatchID     uint64
	nextBindingGen  uint64
	keyGates        map[bindingKey]*refGate
	hostGates       map[string]*refGate
	reapTimer       peer.Timer
	reapAt          time.Time

	testReapBeforeRemove func(host string, key bindingKey)
	testBeforeAcquire    func(host string)
	testOnStaleWithdraw  func(host string)
}

// NewController binds discovery to an already configured Manager. Start the
// Manager before calling Ensure or Watch. The controller snapshots its policy
// and samples dynamic credential revisions on each reconciliation.
func NewController(discoverer *Discoverer, manager *peer.Manager, policy Policy) (*Controller, error) {
	if discoverer == nil || manager == nil || policy.Authorize == nil {
		return nil, ErrInvalid
	}
	policy, err := policy.freeze()
	if err != nil {
		return nil, err
	}
	if policy.TargetPeers < 0 || policy.TargetPeers > maxTargetPeers {
		return nil, fmt.Errorf("%w: TargetPeers out of range", ErrInvalid)
	}
	if policy.MaxConcurrentReconciliations < 0 || policy.MaxConcurrentReconciliations > maxConcurrentReconciliationsLimit {
		return nil, fmt.Errorf("%w: MaxConcurrentReconciliations out of range", ErrInvalid)
	}
	conc := policy.MaxConcurrentReconciliations
	if conc == 0 {
		conc = defaultMaxConcurrentReconciles
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &Controller{
		discoverer:      discoverer,
		manager:         manager,
		policy:          policy,
		ctx:             ctx,
		cancel:          cancel,
		done:            make(chan struct{}),
		concSem:         make(chan struct{}, conc),
		owned:           make(map[string]*managedHost),
		ownersByKey:     make(map[bindingKey]map[string]struct{}),
		deadlines:       make(map[bindingRef]*expiry[bindingRef]),
		inFlightHosts:   make(map[string]map[bindingKey]managedBinding),
		publishingHosts: make(map[string]map[bindingKey]managedBinding),
		persistent:      make(map[bindingKey]bool),
		watchOwners:     make(map[bindingKey]map[uint64]watchConstraints),
		keyGates:        make(map[bindingKey]*refGate),
		hostGates:       make(map[string]*refGate),
	}
	if policy.OnRefresh != nil {
		c.refreshCh = make(chan RefreshEvent, refreshEventQueueSize)
		go c.runRefreshObserver()
	}
	return c, nil
}

func (c *Controller) runRefreshObserver() {
	for ev := range c.refreshCh {
		c.deliverRefresh(ev)
	}
}

func (c *Controller) deliverRefresh(ev RefreshEvent) {
	defer func() { _ = recover() }()
	c.policy.OnRefresh(ev)
}

func (c *Controller) emitRefresh(ev RefreshEvent) {
	if c.refreshCh == nil {
		return
	}
	select {
	case c.refreshCh <- ev:
	default:
	}
}

func (c *Controller) targetPeers() int {
	if c.policy.TargetPeers > 0 {
		return c.policy.TargetPeers
	}
	return defaultTargetPeers
}

func (c *Controller) beginOp() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.ctx.Err() != nil {
		return false
	}
	c.activeOps.Add(1)
	return true
}

func (c *Controller) endOp() {
	c.activeOps.Done()
}

func (c *Controller) acquireSlot(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case c.concSem <- struct{}{}:
		if c.ctx.Err() != nil {
			<-c.concSem
			return context.Canceled
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-c.ctx.Done():
		return context.Canceled
	}
}

func (c *Controller) releaseSlot() { <-c.concSem }

func acquireRefGate[K comparable](mu *sync.Mutex, closed *bool, ctrlCtx context.Context, m map[K]*refGate, key K, ctx context.Context) error {
	if ctx == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	mu.Lock()
	if *closed || ctrlCtx.Err() != nil {
		mu.Unlock()
		return context.Canceled
	}
	g := m[key]
	if g == nil {
		g = &refGate{ch: make(chan struct{}, 1)}
		g.ch <- struct{}{}
		m[key] = g
	}
	g.refs++
	mu.Unlock()

	select {
	case <-g.ch:
	case <-ctx.Done():
		mu.Lock()
		g.refs--
		if g.refs == 0 && m[key] == g {
			delete(m, key)
		}
		mu.Unlock()
		return ctx.Err()
	case <-ctrlCtx.Done():
		mu.Lock()
		g.refs--
		if g.refs == 0 && m[key] == g {
			delete(m, key)
		}
		mu.Unlock()
		return context.Canceled
	}

	mu.Lock()
	if *closed || ctrlCtx.Err() != nil {
		g.refs--
		if g.refs == 0 && m[key] == g {
			delete(m, key)
		}
		g.ch <- struct{}{}
		mu.Unlock()
		return context.Canceled
	}
	mu.Unlock()
	return nil
}

func releaseRefGate[K comparable](mu *sync.Mutex, m map[K]*refGate, key K) {
	mu.Lock()
	if g := m[key]; g != nil {
		g.refs--
		if g.refs == 0 {
			delete(m, key)
		}
		g.ch <- struct{}{}
	}
	mu.Unlock()
}

func (c *Controller) lockKey(ctx context.Context, key bindingKey) error {
	return acquireRefGate(&c.mu, &c.closed, c.ctx, c.keyGates, key, ctx)
}

func (c *Controller) unlockKey(key bindingKey) {
	releaseRefGate(&c.mu, c.keyGates, key)
}

func (c *Controller) lockHost(ctx context.Context, host string) error {
	return acquireRefGate(&c.mu, &c.closed, c.ctx, c.hostGates, host, ctx)
}

func (c *Controller) unlockHost(host string) {
	releaseRefGate(&c.mu, c.hostGates, host)
}

func (c *Controller) operationContext(ctx context.Context) (context.Context, func()) {
	op, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.ctx, cancel)
	return op, func() { stop(); cancel() }
}

func requestKey(request Request) (bindingKey, error) {
	realm, err := absolute(request.Realm, false)
	if err != nil {
		return bindingKey{}, err
	}
	return bindingKey{identityName(realm), request.ApplicationID}, nil
}

func (c *Controller) defaultRequest(realm string, app uint32) Request {
	return Request{Realm: realm, ApplicationID: app, Transports: c.policy.transports()}
}

// collectiveConstraintsLocked folds the transport and authentication
// intersection across all existing watchers for key (plus prospective when
// non-nil). Returns hasAny=false when neither existing nor prospective exist.
func (c *Controller) collectiveConstraintsLocked(key bindingKey, prospective *watchConstraints) (merged watchConstraints, hasAny bool, ok bool) {
	owners := c.watchOwners[key]
	if len(owners) == 0 {
		if prospective == nil {
			return watchConstraints{}, false, true
		}
		return *prospective, true, true
	}
	ids := make([]uint64, 0, len(owners))
	for id := range owners {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for i, id := range ids {
		w := owners[id]
		if i == 0 {
			merged = w
			continue
		}
		var valid bool
		merged, valid = intersectConstraints(merged, w)
		if !valid {
			return watchConstraints{}, true, false
		}
	}
	if prospective != nil {
		var valid bool
		merged, valid = intersectConstraints(merged, *prospective)
		if !valid {
			return watchConstraints{}, true, false
		}
	}
	return merged, true, true
}

func (c *Controller) effectiveRequestLocked(key bindingKey, fallback Request) (Request, error) {
	merged, hasAny, ok := c.collectiveConstraintsLocked(key, nil)
	if !ok {
		return Request{}, ErrConflict
	}
	if !hasAny {
		return fallback, nil
	}
	// Preserve caller's preferred transport ordering within the intersected mask.
	if fallbackNorm, err := c.policy.normalizeConstraints(fallback); err == nil {
		if ordered, valid := intersectConstraints(fallbackNorm, merged); valid {
			merged.order = ordered.order
		}
	}
	return merged.toRequest(key), nil
}

func (c *Controller) bindingSatisfiesWatchersLocked(key bindingKey, b managedBinding) bool {
	merged, hasAny, ok := c.collectiveConstraintsLocked(key, nil)
	if !ok {
		return false
	}
	if !hasAny {
		return true
	}
	return bindingMatchesConstraints(b, merged)
}

func effectiveBindingExpiry(b managedBinding, lease *peer.Lease) time.Time {
	return earlier(b.spec.ExpiresAt, lease.ExpiresAt())
}

// Ensure uses an eligible configured route, including an application-specific
// peer.DefaultRealm route unless RequireExactRoute is set (RFC 6733 §§2.7,
// 5.2, verified erratum 3806), before querying DNS. Acquired leases
// remain until their deadlines or Close. Cancellation during this operation
// rolls back uncommitted changes started by this call while preserving
// pre-existing live bindings owned by active watches or prior Ensure calls.
func (c *Controller) Ensure(ctx context.Context, realm string, app uint32) error {
	if c == nil || ctx == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	request := c.defaultRequest(realm, app)
	key, err := requestKey(request)
	if err != nil {
		return err
	}
	if !c.beginOp() {
		return context.Canceled
	}
	defer c.endOp()

	op, stop := c.operationContext(ctx)
	defer stop()

	// Serialize per-key waiters before acquiring a global reconciliation slot so
	// contention on one slow key cannot starve unrelated realms.
	if err = c.lockKey(op, key); err != nil {
		return err
	}
	defer c.unlockKey(key)

	if err = c.acquireSlot(op); err != nil {
		return err
	}
	defer c.releaseSlot()

	c.reapExpiredWithContext(op, 0)

	c.mu.Lock()
	effReq, reqErr := c.effectiveRequestLocked(key, request)
	wasPersistent := c.persistent[key]
	c.mu.Unlock()
	if reqErr != nil {
		return reqErr
	}

	mutations, err := c.reconcileKey(op, effReq, key, false)
	if op.Err() != nil {
		c.rollbackMutations(key, mutations, wasPersistent)
		return op.Err()
	}
	if err == nil {
		c.mu.Lock()
		if c.ownsLocked(key) {
			c.persistent[key] = true
		}
		c.mu.Unlock()
	}
	return err
}

func (c *Controller) ownsLocked(key bindingKey) bool {
	now := c.discoverer.cfg.Now()
	for name := range c.ownersByKey[key] {
		host := c.owned[name]
		if b, ok := host.bindings[key]; ok && now.Before(effectiveBindingExpiry(b, host.lease)) {
			return true
		}
	}
	return false
}

func (c *Controller) owns(key bindingKey) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ownsLocked(key)
}

func (c *Controller) reconcileKey(ctx context.Context, request Request, key bindingKey, force bool) ([]hostMutation, error) {
	realm := datatype.DiameterIdentity(key.realm)
	if (!force || !c.owns(key)) &&
		(!c.policy.RequireExactRoute || c.manager.HasExactRoute(realm, key.app)) &&
		c.manager.HasRoute(realm, key.app) &&
		(!c.policy.RequireExactRoute || c.manager.HasExactRoute(realm, key.app)) {
		return nil, nil
	}
	constraints, err := c.policy.normalizeConstraints(request)
	if err != nil {
		return nil, err
	}
	request = constraints.toRequest(key)
	// DNS discovery executes completely outside c.mu and host locks.
	candidates, err := c.discoverer.Discover(ctx, request)
	if err != nil {
		if onlyNoService(err) {
			c.removeBinding(key)
		}
		return nil, err
	}
	selected := make(map[string]bool)
	var mutations []hostMutation
	var protocol Transport
	failures := []error{ErrNoService}
	target := c.targetPeers()
	for rank, candidate := range candidates {
		if err = ctx.Err(); err != nil {
			return mutations, err
		}
		if protocol != "" && candidate.Transport != protocol {
			continue
		}
		host := identityName(candidate.Host)
		if candidate.TTL <= 0 || !c.discoverer.cfg.Now().Before(candidate.ExpiresAt) {
			c.removeHostBinding(host, key)
			delete(selected, host)
			failures = append(failures, ErrExpired)
			continue
		}
		if selected[host] {
			continue
		}
		mut, installErr := c.installHost(ctx, key, host, rank, candidate, request.RequireAuthenticated)
		if installErr != nil {
			if errors.Is(installErr, ErrUnauthorized) {
				c.removeHostBinding(host, key)
			}
			failures = append(failures, installErr)
			continue
		}
		mutations = append(mutations, mut)
		selected[host] = true
		protocol = candidate.Transport
		if len(selected) >= target {
			break
		}
	}
	if err = ctx.Err(); err != nil {
		return mutations, err
	}
	if len(selected) == 0 {
		return mutations, errors.Join(failures...)
	}
	// Withdraw hosts that previously served key but were not selected,
	// recording reversible withdrawals so cancellation mid-withdrawal restores
	// still-valid prior bindings alongside rolling back newly selected hosts.
	var staleHosts []string
	c.mu.Lock()
	onStaleWithdraw := c.testOnStaleWithdraw
	for host := range c.ownersByKey[key] {
		if !selected[host] {
			staleHosts = append(staleHosts, host)
		}
	}
	c.mu.Unlock()
	sort.Strings(staleHosts)
	for _, host := range staleHosts {
		if err = ctx.Err(); err != nil {
			return mutations, err
		}
		if prior, removed := c.removeHostBindingReturningPrior(host, key); removed {
			mutations = append(mutations, hostMutation{
				host:         host,
				removedOnly:  true,
				hadPriorKey:  true,
				priorBinding: prior,
			})
			if onStaleWithdraw != nil {
				onStaleWithdraw(host)
			}
		}
	}
	if err = ctx.Err(); err != nil {
		return mutations, err
	}
	return mutations, nil
}

func cloneBindingsMap(src map[bindingKey]managedBinding) map[bindingKey]managedBinding {
	out := make(map[bindingKey]managedBinding, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// beginInFlightHost registers hostKey in inFlightHosts while an acquisition or
// refresh is executing under hostGates[hostKey], and returns a cleanup function
// that restores prior nested inFlightHosts state. Any active publishingHosts
// marker from an enclosing operation (such as a canceled Refresh whose actor
// event is still draining on the FIFO actor queue ahead of resync) is preserved
// until the outermost host operation completes.
func (c *Controller) beginInFlightHost(hostKey string, bindings map[bindingKey]managedBinding) func() {
	c.mu.Lock()
	prevInFlight, hadPrev := c.inFlightHosts[hostKey]
	c.inFlightHosts[hostKey] = cloneBindingsMap(bindings)
	c.mu.Unlock()
	return func() {
		c.mu.Lock()
		if hadPrev {
			c.inFlightHosts[hostKey] = prevInFlight
		} else {
			delete(c.inFlightHosts, hostKey)
			delete(c.publishingHosts, hostKey)
		}
		c.mu.Unlock()
	}
}

// wrapAggregateValidate enforces current watch constraints for every
// contributing binding inside Manager's pre-eligibility Validate gate both
// before and after the underlying validator (including Policy.Authorize) runs.
// When validation succeeds on an active acquisition/refresh, it marks hostKey
// in publishingHosts under c.mu so any concurrent watch tightening waits for
// hostGates[hostKey] before completing registration, eliminating any transient
// publication window for incompatible sibling bindings.
func (c *Controller) wrapAggregateValidate(hostKey string, spec peer.Discovery, bindings map[bindingKey]managedBinding) peer.Discovery {
	snapshot := cloneBindingsMap(bindings)
	inner := spec.Validate
	spec.Validate = func(conn diam.Conn, meta *smpeer.Metadata) (time.Time, error) {
		c.mu.Lock()
		for k, b := range snapshot {
			if !c.bindingSatisfiesWatchersLocked(k, b) {
				c.mu.Unlock()
				return time.Time{}, ErrConflict
			}
		}
		c.mu.Unlock()
		deadline, err := inner(conn, meta)
		if err != nil {
			return time.Time{}, err
		}
		c.mu.Lock()
		for k, b := range snapshot {
			if !c.bindingSatisfiesWatchersLocked(k, b) {
				c.mu.Unlock()
				return time.Time{}, ErrConflict
			}
		}
		if _, inFlight := c.inFlightHosts[hostKey]; inFlight {
			if existing := c.publishingHosts[hostKey]; existing != nil {
				merged := cloneBindingsMap(existing)
				for k, b := range snapshot {
					merged[k] = b
				}
				c.publishingHosts[hostKey] = merged
			} else {
				c.publishingHosts[hostKey] = snapshot
			}
		}
		c.mu.Unlock()
		return deadline, nil
	}
	return spec
}

// installHost serializes shared-host mutations on hostGates[host] without
// holding c.mu during peer.Manager AcquireDiscovered/Refresh/Release calls.
func (c *Controller) installHost(ctx context.Context, key bindingKey, hostKey string, rank int, candidate Candidate, authenticated bool) (hostMutation, error) {
	if err := c.lockHost(ctx, hostKey); err != nil {
		return hostMutation{}, err
	}
	defer c.unlockHost(hostKey)

	revision := c.policy.revision(candidate.Transport)
	c.mu.Lock()
	old := c.owned[hostKey]
	retained := old.retained(candidate, revision)
	c.mu.Unlock()
	spec, prepareErr := c.policy.prepareRevision(candidate, c.discoverer.cfg.Now, revision, retained)
	if prepareErr != nil {
		return hostMutation{}, prepareErr
	}
	// The discoverer has already applied RFC 3958 §2.2.4 and RFC 2782's
	// priority/weight ordering; Manager must preserve that resulting order.
	spec.RouteOrder = map[uint32]uint64{key.app: uint64(rank) + 1}

	c.mu.Lock()
	if c.closed || c.ctx.Err() != nil {
		c.mu.Unlock()
		return hostMutation{}, context.Canceled
	}
	c.nextBindingGen++
	newGen := c.nextBindingGen
	newBinding := managedBinding{
		candidate:     candidate,
		spec:          spec,
		revision:      revision,
		authenticated: authenticated,
		gen:           newGen,
	}
	if !c.bindingSatisfiesWatchersLocked(key, newBinding) {
		c.mu.Unlock()
		return hostMutation{}, ErrConflict
	}
	old = c.owned[hostKey]
	prevBindings := make(map[bindingKey]managedBinding)
	bindings := make(map[bindingKey]managedBinding)
	replacement := false
	hadPriorKey := false
	var priorBinding managedBinding
	if old != nil {
		now := c.discoverer.cfg.Now()
		for existing, binding := range old.bindings {
			if existing.realm != key.realm {
				c.mu.Unlock()
				return hostMutation{}, fmt.Errorf("%w: host %s already serves a different requested realm", peer.ErrDiscoveryOwned, hostKey)
			}
			if now.Before(effectiveBindingExpiry(binding, old.lease)) {
				prevBindings[existing] = binding
				if existing == key || c.bindingSatisfiesWatchersLocked(existing, binding) {
					bindings[existing] = binding
				}
			}
		}
		priorBinding, hadPriorKey = prevBindings[key]
		replacement = retained == nil || !sameEndpoint(spec.Peer, old.spec.Peer) || hadPriorKey && !sameProof(priorBinding.candidate, candidate)
		if !replacement {
			// Preserve Manager's original attempt order on a DNS permutation.
			spec.Peer.Endpoints = slices.Clone(old.spec.Peer.Endpoints)
			newBinding.spec = spec
		}
	}
	beforeAcquire := c.testBeforeAcquire
	c.mu.Unlock()

	bindings[key] = newBinding
	var priorSiblings map[bindingKey]managedBinding
	// Rebind sibling DNS proofs to the new credential revision together.
	for existing, b := range bindings {
		if existing == key || b.revision == revision || b.candidate.Transport != candidate.Transport {
			continue
		}
		if priorSiblings == nil {
			priorSiblings = make(map[bindingKey]managedBinding)
		}
		priorSiblings[existing] = b
		renewed, err := c.policy.prepareRevision(b.candidate, c.discoverer.cfg.Now, revision, spec.Peer.Endpoints)
		if err != nil {
			return hostMutation{}, err
		}
		renewed.RouteOrder = b.spec.RouteOrder
		b.spec, b.revision = renewed, revision
		bindings[existing] = b
	}
	aggregate, err := aggregateBindings(bindings)
	if err != nil {
		return hostMutation{}, err
	}
	aggregate = c.wrapAggregateValidate(hostKey, aggregate, bindings)

	if old != nil {
		defer c.pruneWithdrawn(old)
	}
	defer c.beginInFlightHost(hostKey, bindings)()

	if old != nil && !replacement {
		// Every contributing authorization is checked again on the retained session.
		err = old.lease.Refresh(ctx, aggregate)
		if err == nil {
			// Revalidate every contributing binding against current watchers
			// before committing updated bindings.
			c.mu.Lock()
			if c.closed || c.ctx.Err() != nil {
				c.mu.Unlock()
				return hostMutation{}, context.Canceled
			}
			if !c.bindingSatisfiesWatchersLocked(key, newBinding) {
				c.mu.Unlock()
				c.resyncLeaseLockedHost(hostKey, old, prevBindings)
				return hostMutation{}, ErrConflict
			}
			filtered, dropped := c.filterCompatibleBindingsLocked(bindings)
			if !dropped {
				if cur := c.owned[hostKey]; cur == old {
					c.setHostLocked(hostKey, &managedHost{lease: cur.lease, bindings: bindings, spec: aggregate})
				}
				c.mu.Unlock()
				return hostMutation{host: hostKey, hadPriorKey: hadPriorKey, priorBinding: priorBinding, priorSiblings: priorSiblings, installedGen: newGen}, nil
			}
			c.mu.Unlock()
			if err := c.applyFilteredLeaseLockedHost(hostKey, old.lease, old, filtered); err != nil {
				return hostMutation{}, err
			}
			return hostMutation{host: hostKey, hadPriorKey: hadPriorKey, priorBinding: priorBinding, priorSiblings: priorSiblings, installedGen: newGen}, nil
		}
		if ctx.Err() != nil {
			// Lease.Refresh cancellation may race with actor commit; resynchronize
			// old.lease back to the live prior bindings unambiguously.
			c.resyncLeaseLockedHost(hostKey, old, prevBindings)
			return hostMutation{}, err
		}
		if !errors.Is(err, peer.ErrLeaseExpired) && !errors.Is(err, peer.ErrDiscoveryChanged) {
			return hostMutation{}, err
		}
	}
	if old != nil {
		c.mu.Lock()
		if c.owned[hostKey] == old {
			c.setHostLocked(hostKey, nil)
		}
		c.mu.Unlock()
		if err = old.lease.Release(ctx); err != nil {
			// Ensure the old lease finishes releasing before attempting any
			// restoration of still-valid prior bindings (such as sibling apps
			// sharing hostKey or an unexpired binding canceled mid-replacement).
			if c.ctx.Err() == nil && len(prevBindings) > 0 {
				if relErr := old.lease.Release(c.ctx); relErr != nil {
					c.retireLease(old.lease)
					return hostMutation{}, err
				}
				c.restoreHostBindingsLockedHost(hostKey, prevBindings, true, key)
			} else {
				c.retireLease(old.lease)
			}
			return hostMutation{}, err
		}
	}
	if beforeAcquire != nil {
		beforeAcquire(hostKey)
	}
	lease, err := c.manager.AcquireDiscovered(ctx, aggregate)
	if err != nil {
		if old != nil && len(prevBindings) > 0 && c.ctx.Err() == nil {
			// Restore still-valid sibling bindings and, unless the new proof
			// failed authorization, expiry, or policy conflict, restore key's
			// unexpired prior binding.
			includeKey := !errors.Is(err, ErrUnauthorized) && !errors.Is(err, ErrExpired) && !errors.Is(err, ErrConflict)
			c.restoreHostBindingsLockedHost(hostKey, prevBindings, includeKey, key)
		}
		return hostMutation{}, err
	}
	c.mu.Lock()
	if c.closed || c.ctx.Err() != nil {
		c.mu.Unlock()
		c.retireLease(lease)
		return hostMutation{}, context.Canceled
	}
	if !c.bindingSatisfiesWatchersLocked(key, newBinding) {
		c.mu.Unlock()
		c.retireLease(lease)
		return hostMutation{}, ErrConflict
	}
	filtered, dropped := c.filterCompatibleBindingsLocked(bindings)
	if !dropped {
		c.setHostLocked(hostKey, &managedHost{lease: lease, bindings: bindings, spec: aggregate})
		c.mu.Unlock()
		return hostMutation{host: hostKey, hadPriorKey: hadPriorKey, priorBinding: priorBinding, priorSiblings: priorSiblings, installedGen: newGen}, nil
	}
	c.mu.Unlock()
	// One or more sibling bindings became incompatible with a newly registered
	// watch during AcquireDiscovered; synchronously strip them before publishing.
	if err := c.applyFilteredLeaseLockedHost(hostKey, lease, nil, filtered); err != nil {
		return hostMutation{}, err
	}
	return hostMutation{host: hostKey, hadPriorKey: hadPriorKey, priorBinding: priorBinding, priorSiblings: priorSiblings, installedGen: newGen}, nil
}

func (c *Controller) filterCompatibleBindingsLocked(bindings map[bindingKey]managedBinding) (map[bindingKey]managedBinding, bool) {
	filtered := make(map[bindingKey]managedBinding, len(bindings))
	dropped := false
	for k, b := range bindings {
		if c.bindingSatisfiesWatchersLocked(k, b) {
			filtered[k] = b
		} else {
			dropped = true
		}
	}
	return filtered, dropped
}

func (c *Controller) applyFilteredLeaseLockedHost(hostKey string, lease *peer.Lease, existing *managedHost, filtered map[bindingKey]managedBinding) error {
	if len(filtered) == 0 {
		c.mu.Lock()
		if existing != nil && c.owned[hostKey] == existing {
			c.setHostLocked(hostKey, nil)
		}
		c.mu.Unlock()
		c.retireLease(lease)
		return ErrConflict
	}
	spec, err := aggregateBindings(filtered)
	if err == nil {
		spec = c.wrapAggregateValidate(hostKey, spec, filtered)
		endInFlight := c.beginInFlightHost(hostKey, filtered)
		err = lease.Refresh(c.ctx, spec)
		endInFlight()
	}
	if err != nil {
		c.mu.Lock()
		if existing != nil && c.owned[hostKey] == existing {
			c.setHostLocked(hostKey, nil)
		}
		c.mu.Unlock()
		c.retireLease(lease)
		return err
	}
	c.mu.Lock()
	if c.closed || c.ctx.Err() != nil {
		c.mu.Unlock()
		c.retireLease(lease)
		return context.Canceled
	}
	c.setHostLocked(hostKey, &managedHost{lease: lease, bindings: filtered, spec: spec})
	c.mu.Unlock()
	return nil
}

func (c *Controller) resyncLeaseLockedHost(hostKey string, owned *managedHost, priorBindings map[bindingKey]managedBinding) {
	if owned == nil || c.ctx.Err() != nil {
		return
	}
	now := c.discoverer.cfg.Now()
	c.mu.Lock()
	if c.closed || c.ctx.Err() != nil || c.owned[hostKey] != owned {
		c.mu.Unlock()
		return
	}
	valid := make(map[bindingKey]managedBinding, len(priorBindings))
	for k, b := range priorBindings {
		if now.Before(b.spec.ExpiresAt) && c.bindingSatisfiesWatchersLocked(k, b) {
			valid[k] = b
		}
	}
	c.mu.Unlock()
	if len(valid) == 0 {
		c.mu.Lock()
		if c.owned[hostKey] == owned {
			c.setHostLocked(hostKey, nil)
		}
		c.mu.Unlock()
		c.retireLease(owned.lease)
		return
	}
	spec, err := aggregateBindings(valid)
	if err == nil {
		spec = c.wrapAggregateValidate(hostKey, spec, valid)
		endInFlight := c.beginInFlightHost(hostKey, valid)
		err = owned.lease.Refresh(c.ctx, spec)
		endInFlight()
	}
	if err != nil {
		c.mu.Lock()
		if c.owned[hostKey] == owned {
			c.setHostLocked(hostKey, nil)
		}
		c.mu.Unlock()
		c.retireLease(owned.lease)
		return
	}
	c.mu.Lock()
	if cur := c.owned[hostKey]; cur == owned {
		c.setHostLocked(hostKey, &managedHost{lease: cur.lease, bindings: valid, spec: spec})
	}
	c.mu.Unlock()
}

// restoreHostBindingsLockedHost re-acquires a lease for the subset of
// priorBindings that remain unexpired and compatible with current watch
// constraints. Caller must hold hostGates[hostKey].
func (c *Controller) restoreHostBindingsLockedHost(hostKey string, priorBindings map[bindingKey]managedBinding, includeKey bool, key bindingKey) {
	if len(priorBindings) == 0 || c.ctx.Err() != nil {
		return
	}
	now := c.discoverer.cfg.Now()
	c.mu.Lock()
	if c.closed || c.ctx.Err() != nil || c.owned[hostKey] != nil {
		c.mu.Unlock()
		return
	}
	filtered := make(map[bindingKey]managedBinding, len(priorBindings))
	for k, b := range priorBindings {
		if k == key && !includeKey {
			continue
		}
		if !now.Before(b.spec.ExpiresAt) {
			continue
		}
		if !c.bindingSatisfiesWatchersLocked(k, b) {
			continue
		}
		filtered[k] = b
	}
	c.mu.Unlock()
	if len(filtered) == 0 {
		return
	}
	// If credentials rotated before restoration, rebind surviving bindings to
	// the live revision with shared fresh endpoints so re-acquisition does not
	// fail the stale-revision check in prepareRevision.
	var sharedEndpoints []peer.Endpoint
	var sharedTransport Transport
	var liveRev uint64
	rebind := false
	for _, b := range filtered {
		if r := c.policy.revision(b.candidate.Transport); r != b.revision {
			rebind = true
			liveRev = r
			sharedTransport = b.candidate.Transport
			break
		}
	}
	if rebind {
		for k, b := range filtered {
			if b.candidate.Transport != sharedTransport || b.revision == liveRev {
				continue
			}
			renewed, err := c.policy.prepareRevision(b.candidate, c.discoverer.cfg.Now, liveRev, sharedEndpoints)
			if err != nil {
				return
			}
			if sharedEndpoints == nil {
				sharedEndpoints = renewed.Peer.Endpoints
			}
			renewed.RouteOrder = b.spec.RouteOrder
			renewed.ExpiresAt = b.spec.ExpiresAt
			b.spec, b.revision = renewed, liveRev
			filtered[k] = b
		}
	}
	aggregate, err := aggregateBindings(filtered)
	if err != nil {
		return
	}
	aggregate = c.wrapAggregateValidate(hostKey, aggregate, filtered)
	defer c.beginInFlightHost(hostKey, filtered)()
	lease, err := c.manager.AcquireDiscovered(c.ctx, aggregate)
	if err != nil {
		return
	}
	c.mu.Lock()
	if c.closed || c.ctx.Err() != nil || c.owned[hostKey] != nil {
		c.mu.Unlock()
		c.retireLease(lease)
		return
	}
	compat, dropped := c.filterCompatibleBindingsLocked(filtered)
	if !dropped {
		c.setHostLocked(hostKey, &managedHost{lease: lease, bindings: filtered, spec: aggregate})
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	_ = c.applyFilteredLeaseLockedHost(hostKey, lease, nil, compat)
}

// Only an entirely definitive absence withdraws existing authorization. A joined
// lookup, limit, cancellation or malformed-response error leaves the old deadline.
func onlyNoService(err error) bool {
	if err == ErrNoService {
		return true
	}
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		children := e.Unwrap()
		if len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !onlyNoService(child) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		return onlyNoService(e.Unwrap())
	default:
		return false
	}
}

func sameProof(a, b Candidate) bool {
	return a.Realm == b.Realm && a.ApplicationID == b.ApplicationID && a.Host == b.Host && a.Transport == b.Transport && a.Port == b.Port && equalAddressSets(a.Addresses, b.Addresses) && slices.Equal(a.Names, b.Names)
}

func equalAddressSets(a, b []netip.Addr) bool {
	set := func(addresses []netip.Addr) map[netip.Addr]bool {
		result := make(map[netip.Addr]bool, len(addresses))
		for _, address := range addresses {
			result[address.Unmap()] = true
		}
		return result
	}
	x, y := set(a), set(b)
	if len(x) != len(y) {
		return false
	}
	for address := range x {
		if !y[address] {
			return false
		}
	}
	return true
}

// Each candidate has at most one multihomed bootstrap and one attempt per
// distinct literal. EqualPolicy checks the entire normalized address (including
// the local bind), credentials, protection, transport and SCTP options.
func endpointKey(ep diam.Endpoint) string {
	a := ep.Address()
	if len(a.RemoteAddrs) == 1 {
		return a.RemoteAddrs[0].String()
	}
	return a.Host
}

func sameEndpoint(a, b peer.PeerConfig) bool {
	if a.Host != b.Host || a.NoAutoReconnect != b.NoAutoReconnect || len(a.Endpoints) != len(b.Endpoints) {
		return false
	}
	byHost := make(map[string]diam.Endpoint, len(a.Endpoints))
	for _, ep := range a.Endpoints {
		byHost[endpointKey(ep.Endpoint)] = ep.Endpoint
	}
	for _, ep := range b.Endpoints {
		key := endpointKey(ep.Endpoint)
		if !ep.Endpoint.EqualPolicy(byHost[key]) {
			return false
		}
		delete(byHost, key)
	}
	return true
}

func aggregateBindings(bindings map[bindingKey]managedBinding) (peer.Discovery, error) {
	keys := make([]bindingKey, 0, len(bindings))
	for key := range bindings {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].realm != keys[j].realm {
			return keys[i].realm < keys[j].realm
		}
		return keys[i].app < keys[j].app
	})
	if len(keys) == 0 {
		return peer.Discovery{}, ErrNoService
	}
	spec := bindings[keys[0]].spec
	spec.Peer.Endpoints = slices.Clone(spec.Peer.Endpoints)
	spec.ApplicationIDs = nil
	spec.RouteOrder = make(map[uint32]uint64, len(keys))
	validators := make([]func(diam.Conn, *smpeer.Metadata) (time.Time, error), 0, len(keys))
	for _, key := range keys {
		binding := bindings[key]
		if binding.revision != bindings[keys[0]].revision || binding.spec.Realm != spec.Realm || !sameEndpoint(binding.spec.Peer, spec.Peer) {
			return peer.Discovery{}, fmt.Errorf("%w: incompatible shared peer bindings", ErrInvalid)
		}
		spec.ExpiresAt = earlier(spec.ExpiresAt, binding.spec.ExpiresAt)
		spec.ApplicationIDs = append(spec.ApplicationIDs, key.app)
		spec.RouteOrder[key.app] = binding.spec.RouteOrder[key.app]
		validators = append(validators, binding.spec.Validate)
	}
	spec.Validate = func(conn diam.Conn, meta *smpeer.Metadata) (time.Time, error) {
		var deadline time.Time
		for _, validate := range validators {
			capAt, err := validate(conn, meta.Clone())
			if err != nil {
				return time.Time{}, err
			}
			deadline = earlier(deadline, capAt)
		}
		return deadline, nil
	}
	return spec, nil
}

type watchCycleResult struct {
	err       error
	canceled  error
	expiry    time.Time
	nextRetry time.Time
}

// Watch refreshes owned routes before expiry with jitter. Failed refresh never
// extends a lease. Concurrent watches for the same (realm, application) share
// one binding only when the collective intersection of all active security and
// transport constraints is non-empty (enforcing the strictest
// RequireAuthenticated and intersected transports); incompatible concurrent
// watches fail immediately with ErrConflict. Tightening constraints withdraws
// incompatible controller-owned bindings synchronously before discovery starts.
// Canceling a watch releases bindings not retained by Ensure or another watch;
// Close cancels all watches and releases every owned lease.
func (c *Controller) Watch(ctx context.Context, request Request) error {
	if c == nil || ctx == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	key, err := requestKey(request)
	if err != nil {
		return err
	}
	constraints, err := c.policy.normalizeConstraints(request)
	if err != nil {
		return err
	}
	request = constraints.toRequest(key)
	if !c.beginOp() {
		return context.Canceled
	}
	defer c.endOp()

	// Fast fail-closed collective conflict check without waiting for a busy key
	// gate: rejects pairwise and multi-way transport conflicts immediately.
	c.mu.Lock()
	if c.closed || c.ctx.Err() != nil {
		c.mu.Unlock()
		return context.Canceled
	}
	if _, _, ok := c.collectiveConstraintsLocked(key, &constraints); !ok {
		c.mu.Unlock()
		return ErrConflict
	}
	c.mu.Unlock()

	var ownerID uint64
	registered := false
	defer func() {
		if registered {
			c.removeWatcher(key, ownerID)
		}
	}()

	first := true
	for {
		res := c.runWatchCycle(ctx, key, request, first, constraints, &ownerID, &registered)

		if c.refreshCh != nil {
			eventErr := res.err
			if res.canceled != nil {
				eventErr = res.canceled
			}
			c.emitRefresh(RefreshEvent{
				Realm:         key.realm,
				ApplicationID: key.app,
				Err:           eventErr,
				ExpiresAt:     res.expiry,
				NextRetry:     res.nextRetry,
			})
		}

		if res.canceled != nil {
			return res.canceled
		}
		if res.err != nil && first {
			return res.err
		}
		first = false

		if err := c.waitUntil(ctx, res.nextRetry); err != nil {
			return err
		}
	}
}

// runWatchCycle executes one watch registration/reconciliation cycle with
// deferred release of all gates and semaphore slots so panics from injected
// resolvers or callbacks never leak locks or self-deadlock cleanup.
func (c *Controller) runWatchCycle(ctx context.Context, key bindingKey, request Request, first bool, constraints watchConstraints, ownerID *uint64, registered *bool) watchCycleResult {
	op, stop := c.operationContext(ctx)
	defer stop()

	if err := c.lockKey(op, key); err != nil {
		return watchCycleResult{canceled: err}
	}
	defer c.unlockKey(key)

	if first {
		var incompatible []string
		for {
			c.mu.Lock()
			if c.closed || c.ctx.Err() != nil {
				c.mu.Unlock()
				return watchCycleResult{canceled: context.Canceled}
			}
			effConstraints, _, ok := c.collectiveConstraintsLocked(key, &constraints)
			if !ok {
				c.mu.Unlock()
				return watchCycleResult{err: ErrConflict}
			}
			// If any host has already passed Validate with an incompatible
			// binding for key and is mid-publication inside peer.Manager,
			// serialize on its hostGate and strip key BEFORE completing watch
			// registration so no incompatible route becomes eligible after
			// registration.
			var publishing []string
			for host, pub := range c.publishingHosts {
				if b, exists := pub[key]; exists && !bindingMatchesConstraints(b, effConstraints) {
					publishing = append(publishing, host)
				}
			}
			if len(publishing) > 0 {
				c.mu.Unlock()
				sort.Strings(publishing)
				for _, host := range publishing {
					c.removeHostBinding(host, key)
				}
				if err := op.Err(); err != nil {
					return watchCycleResult{canceled: err}
				}
				continue
			}

			c.nextWatchID++
			id := c.nextWatchID
			owners := c.watchOwners[key]
			if owners == nil {
				owners = make(map[uint64]watchConstraints)
				c.watchOwners[key] = owners
			}
			owners[id] = constraints
			if len(owners) == 1 {
				c.updateWatchDeadlinesLocked(key)
			}
			*ownerID = id
			*registered = true

			// Identify existing or in-flight controller-owned bindings on key that
			// violate the tightened effective policy so they are synchronously
			// withdrawn (serializing on hostGates[host]) before discovery starts.
			incompatSet := make(map[string]bool)
			for host := range c.ownersByKey[key] {
				if !bindingMatchesConstraints(c.owned[host].bindings[key], effConstraints) {
					incompatSet[host] = true
				}
			}
			for host, pending := range c.inFlightHosts {
				if b, exists := pending[key]; exists && !bindingMatchesConstraints(b, effConstraints) {
					incompatSet[host] = true
				}
			}
			incompatible = make([]string, 0, len(incompatSet))
			for host := range incompatSet {
				incompatible = append(incompatible, host)
			}
			c.mu.Unlock()
			break
		}

		sort.Strings(incompatible)
		for _, host := range incompatible {
			c.removeHostBinding(host, key)
		}
		if err := op.Err(); err != nil {
			return watchCycleResult{canceled: err}
		}
	}

	if err := c.acquireSlot(op); err != nil {
		return watchCycleResult{canceled: err}
	}
	defer c.releaseSlot()

	c.reapExpiredWithContext(op, 0)
	c.mu.Lock()
	effReq, reqErr := c.effectiveRequestLocked(key, request)
	wasPersistent := c.persistent[key]
	c.mu.Unlock()

	var (
		mutations []hostMutation
		err       error
	)
	if reqErr != nil {
		err = reqErr
	} else {
		mutations, err = c.reconcileKey(op, effReq, key, true)
	}
	canceled := op.Err()
	if canceled != nil {
		c.rollbackMutations(key, mutations, wasPersistent)
	}
	expiry := c.earliestExpiry(key)
	delay := c.refreshDelayForExpiry(expiry, err != nil)

	var nextRetry time.Time
	if canceled == nil && (err == nil || !first) {
		nextRetry = c.discoverer.cfg.Now().Add(delay)
	}
	return watchCycleResult{
		err:       err,
		canceled:  canceled,
		expiry:    expiry,
		nextRetry: nextRetry,
	}
}

func (c *Controller) waitUntil(ctx context.Context, deadline time.Time) error {
	wait := max(deadline.Sub(c.discoverer.cfg.Now()), 0)
	if wait == 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.ctx.Done():
			return context.Canceled
		default:
			return nil
		}
	}
	if c.policy.Clock != nil {
		ch := make(chan struct{})
		timer := c.policy.Clock.AfterFunc(wait, func() { close(ch) })
		select {
		case <-ch:
			return nil
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-c.ctx.Done():
			timer.Stop()
			return context.Canceled
		}
	}
	timer := time.NewTimer(wait)
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		timer.Stop()
		return ctx.Err()
	case <-c.ctx.Done():
		timer.Stop()
		return context.Canceled
	}
}

func (c *Controller) earliestExpiry(key bindingKey) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	var expiry time.Time
	for name := range c.ownersByKey[key] {
		owned := c.owned[name]
		if b, ok := owned.bindings[key]; ok {
			expiry = earlier(expiry, effectiveBindingExpiry(b, owned.lease))
		}
	}
	return expiry
}

func (c *Controller) refreshDelayLocked(key bindingKey, failed bool) time.Duration {
	return c.refreshDelayForExpiry(c.earliestExpiry(key), failed)
}

func (c *Controller) refreshDelayForExpiry(expiry time.Time, failed bool) time.Duration {
	if expiry.IsZero() {
		return time.Second
	}
	remaining := expiry.Sub(c.discoverer.cfg.Now())
	if remaining <= 0 {
		return 100 * time.Millisecond
	}
	jitter := c.discoverer.randIntn(21)
	if jitter < 0 || jitter > 20 {
		jitter = 10
	}
	factor := 60 + jitter
	if failed {
		factor = 20
	}
	delay := remaining / 100 * time.Duration(factor)
	if delay < time.Millisecond {
		delay = time.Millisecond
	}
	return delay
}

func (c *Controller) removeWatcher(key bindingKey, ownerID uint64) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if owners := c.watchOwners[key]; owners != nil {
		delete(owners, ownerID)
		if len(owners) == 0 {
			delete(c.watchOwners, key)
			c.updateWatchDeadlinesLocked(key)
		}
	}
	remainingWatchers := len(c.watchOwners[key])
	persistent := c.persistent[key]
	if remainingWatchers == 0 && persistent && !c.ownsLocked(key) {
		delete(c.persistent, key)
		persistent = false
	}
	c.mu.Unlock()

	if remainingWatchers == 0 && !persistent {
		if err := c.lockKey(context.Background(), key); err != nil {
			return
		}
		defer c.unlockKey(key)
		c.mu.Lock()
		stillUnowned := !c.closed && len(c.watchOwners[key]) == 0 && !c.persistent[key]
		c.mu.Unlock()
		if stillUnowned {
			c.removeBinding(key)
		}
	}
}

func (c *Controller) rollbackMutations(key bindingKey, mutations []hostMutation, wasPersistent bool) {
	if len(mutations) == 0 || c.ctx.Err() != nil {
		return
	}
	// Restore withdrawn hosts first, then roll back newly installed/refreshed
	// hosts (sorted deterministically by host within each phase) so prior live
	// bindings and persistent Ensure ownership are never dropped transiently
	// due to hostname ordering.
	restores := make([]hostMutation, 0, len(mutations))
	reverts := make([]hostMutation, 0, len(mutations))
	for _, m := range mutations {
		if m.removedOnly {
			restores = append(restores, m)
		} else {
			reverts = append(reverts, m)
		}
	}
	sort.Slice(restores, func(i, j int) bool { return restores[i].host < restores[j].host })
	sort.Slice(reverts, func(i, j int) bool { return reverts[i].host < reverts[j].host })
	for _, m := range restores {
		c.rollbackHostMutation(key, m)
	}
	for _, m := range reverts {
		c.rollbackHostMutation(key, m)
	}
	c.mu.Lock()
	if !c.closed {
		if wasPersistent && c.ownsLocked(key) {
			c.persistent[key] = true
		} else if !c.ownsLocked(key) {
			delete(c.persistent, key)
		}
	}
	c.mu.Unlock()
}

func (c *Controller) rollbackHostMutation(key bindingKey, m hostMutation) {
	if err := c.lockHost(c.ctx, m.host); err != nil {
		return
	}
	defer c.unlockHost(m.host)

	now := c.discoverer.cfg.Now()
	if m.removedOnly {
		c.mu.Lock()
		if c.closed || c.ctx.Err() != nil {
			c.mu.Unlock()
			return
		}
		if !m.hadPriorKey || !now.Before(m.priorBinding.spec.ExpiresAt) || !c.bindingSatisfiesWatchersLocked(key, m.priorBinding) {
			c.mu.Unlock()
			return
		}
		owned := c.owned[m.host]
		if owned == nil {
			c.mu.Unlock()
			c.restoreHostBindingsLockedHost(m.host, map[bindingKey]managedBinding{key: m.priorBinding}, true, key)
			return
		}
		if _, already := owned.bindings[key]; already {
			c.mu.Unlock()
			return
		}
		restored := cloneBindingsMap(owned.bindings)
		prior := m.priorBinding
		var targetRev uint64
		var siblingTransport Transport
		var hasSibling bool
		for _, b := range owned.bindings {
			targetRev = b.revision
			siblingTransport = b.candidate.Transport
			hasSibling = true
			break
		}
		ownedEndpoints := slices.Clone(owned.spec.Peer.Endpoints)
		sameEp := owned.retained(prior.candidate, prior.revision) != nil && sameEndpoint(prior.spec.Peer, owned.spec.Peer)
		c.mu.Unlock()
		if hasSibling && prior.revision != targetRev && prior.candidate.Transport == siblingTransport {
			if renewed, err := c.policy.prepareRevision(prior.candidate, c.discoverer.cfg.Now, targetRev, ownedEndpoints); err == nil {
				renewed.RouteOrder = prior.spec.RouteOrder
				prior.spec, prior.revision = renewed, targetRev
				sameEp = sameEndpoint(prior.spec.Peer, owned.spec.Peer)
			}
		}
		restored[key] = prior
		if sameEp {
			if spec, err := aggregateBindings(restored); err == nil {
				spec = c.wrapAggregateValidate(m.host, spec, restored)
				endInFlight := c.beginInFlightHost(m.host, restored)
				err = owned.lease.Refresh(c.ctx, spec)
				endInFlight()
				if err == nil {
					c.mu.Lock()
					if curHost := c.owned[m.host]; curHost == owned {
						c.setHostLocked(m.host, &managedHost{lease: curHost.lease, bindings: restored, spec: spec})
					}
					c.mu.Unlock()
					return
				}
			}
		}
		if _, err := aggregateBindings(restored); err != nil {
			return
		}
		c.mu.Lock()
		if c.owned[m.host] == owned {
			c.setHostLocked(m.host, nil)
			defer c.pruneWithdrawn(owned)
		}
		c.mu.Unlock()
		if err := owned.lease.Release(c.ctx); err != nil {
			c.retireLease(owned.lease)
			return
		}
		c.restoreHostBindingsLockedHost(m.host, restored, true, key)
		return
	}

	c.mu.Lock()
	owned := c.owned[m.host]
	if owned == nil {
		c.mu.Unlock()
		return
	}
	cur, ok := owned.bindings[key]
	if !ok || cur.gen != m.installedGen {
		c.mu.Unlock()
		return
	}
	canRestorePrior := m.hadPriorKey &&
		now.Before(m.priorBinding.spec.ExpiresAt) &&
		c.bindingSatisfiesWatchersLocked(key, m.priorBinding)
	if !canRestorePrior {
		c.removeHostBindingWithLock(m.host, key, owned)
		return
	}
	restored := make(map[bindingKey]managedBinding, len(owned.bindings))
	liveRev := c.policy.revision(m.priorBinding.candidate.Transport)
	keepCurrentRev := m.priorBinding.revision != cur.revision &&
		m.priorBinding.candidate.Transport == cur.candidate.Transport &&
		liveRev == cur.revision
	var independentSibling *managedBinding
	for k, b := range owned.bindings {
		if k == key {
			restored[k] = m.priorBinding
			continue
		}
		if !keepCurrentRev {
			if prior, ok := m.priorSiblings[k]; ok && b.gen == prior.gen {
				restored[k] = prior
				continue
			}
		}
		restored[k] = b
		if independentSibling == nil {
			copyB := b
			independentSibling = &copyB
		}
	}
	ownedEndpoints := slices.Clone(owned.spec.Peer.Endpoints)
	sameEp := m.priorBinding.revision == cur.revision && sameEndpoint(m.priorBinding.spec.Peer, owned.spec.Peer)
	c.mu.Unlock()

	// Align restored bindings to the live credential revision when credentials
	// have already rotated (or when another sibling independently moved to a
	// newer revision), preserving each binding's prior DNS proof and expiry.
	if keepCurrentRev || independentSibling != nil {
		targetRev := cur.revision
		targetTransport := cur.candidate.Transport
		if !keepCurrentRev {
			targetRev = independentSibling.revision
			targetTransport = independentSibling.candidate.Transport
		}
		for k, b := range restored {
			if b.revision == targetRev || b.candidate.Transport != targetTransport {
				continue
			}
			var retain []peer.Endpoint
			if targetRev == cur.revision {
				retain = ownedEndpoints
			}
			renewed, err := c.policy.prepareRevision(b.candidate, c.discoverer.cfg.Now, targetRev, retain)
			if err != nil {
				continue
			}
			renewed.RouteOrder = b.spec.RouteOrder
			renewed.ExpiresAt = b.spec.ExpiresAt
			b.spec, b.revision = renewed, targetRev
			restored[k] = b
		}
		sameEp = targetRev == cur.revision && sameEndpoint(restored[key].spec.Peer, owned.spec.Peer)
	}

	if sameEp {
		if spec, err := aggregateBindings(restored); err == nil {
			spec = c.wrapAggregateValidate(m.host, spec, restored)
			endInFlight := c.beginInFlightHost(m.host, restored)
			err = owned.lease.Refresh(c.ctx, spec)
			endInFlight()
			if err == nil {
				c.mu.Lock()
				if curHost := c.owned[m.host]; curHost == owned {
					c.setHostLocked(m.host, &managedHost{lease: curHost.lease, bindings: restored, spec: spec})
				}
				c.mu.Unlock()
				return
			}
		}
	}
	if _, err := aggregateBindings(restored); err != nil {
		return
	}
	// Endpoint or profile changed during replacement: release replacement
	// lease and re-acquire prior unexpired bindings (including siblings).
	c.mu.Lock()
	if c.owned[m.host] == owned {
		c.setHostLocked(m.host, nil)
		defer c.pruneWithdrawn(owned)
	}
	c.mu.Unlock()
	if err := owned.lease.Release(c.ctx); err != nil {
		c.retireLease(owned.lease)
		return
	}
	c.restoreHostBindingsLockedHost(m.host, restored, true, key)
}

func (c *Controller) removeBinding(key bindingKey) {
	c.mu.Lock()
	hosts := make([]string, 0, len(c.ownersByKey[key]))
	for host := range c.ownersByKey[key] {
		hosts = append(hosts, host)
	}
	c.mu.Unlock()
	sort.Strings(hosts)
	for _, host := range hosts {
		c.removeHostBinding(host, key)
	}
}

func (c *Controller) removeHostBinding(host string, key bindingKey) {
	_, _ = c.removeHostBindingReturningPrior(host, key)
}

func (c *Controller) removeHostBindingReturningPrior(host string, key bindingKey) (managedBinding, bool) {
	if err := c.lockHost(context.Background(), host); err != nil {
		return managedBinding{}, false
	}
	defer c.unlockHost(host)

	c.mu.Lock()
	owned := c.owned[host]
	if owned == nil {
		c.mu.Unlock()
		return managedBinding{}, false
	}
	prior, ok := owned.bindings[key]
	if !ok {
		c.mu.Unlock()
		return managedBinding{}, false
	}
	c.removeHostBindingWithLock(host, key, owned)
	return prior, true
}

// removeHostBindingWithLock removes key from owned (caller holds hostGates[host]
// AND c.mu; this method always unlocks c.mu before returning).
func (c *Controller) removeHostBindingWithLock(host string, key bindingKey, owned *managedHost) {
	remaining := make(map[bindingKey]managedBinding, len(owned.bindings)-1)
	for k, b := range owned.bindings {
		if k != key {
			remaining[k] = b
		}
	}
	if len(remaining) == 0 {
		c.setHostLocked(host, nil)
		if !c.ownsLocked(key) {
			delete(c.persistent, key)
		}
		c.mu.Unlock()
		c.retireLease(owned.lease)
		return
	}
	c.mu.Unlock()

	spec, err := aggregateBindings(remaining)
	if err == nil {
		spec = c.wrapAggregateValidate(host, spec, remaining)
		endInFlight := c.beginInFlightHost(host, remaining)
		err = owned.lease.Refresh(c.ctx, spec)
		endInFlight()
	}
	if err != nil {
		c.mu.Lock()
		if c.owned[host] == owned {
			c.setHostLocked(host, nil)
		}
		for k := range owned.bindings {
			if !c.ownsLocked(k) {
				delete(c.persistent, k)
			}
		}
		c.mu.Unlock()
		c.retireLease(owned.lease)
		return
	}
	c.mu.Lock()
	if cur := c.owned[host]; cur == owned {
		c.setHostLocked(host, &managedHost{lease: cur.lease, bindings: remaining, spec: spec})
	}
	if !c.ownsLocked(key) {
		delete(c.persistent, key)
	}
	c.mu.Unlock()
}

func (c *Controller) removeExpiredHostBinding(ctx context.Context, host string, key bindingKey, gen uint64) {
	if err := c.lockHost(ctx, host); err != nil {
		return
	}
	defer c.unlockHost(host)

	c.mu.Lock()
	owned := c.owned[host]
	if owned == nil {
		c.mu.Unlock()
		return
	}
	b, ok := owned.bindings[key]
	if !ok || b.gen != gen || len(c.watchOwners[key]) > 0 {
		c.mu.Unlock()
		return
	}
	if c.discoverer.cfg.Now().Before(effectiveBindingExpiry(b, owned.lease)) {
		c.mu.Unlock()
		return
	}
	c.removeHostBindingWithLock(host, key, owned)
}

// A replacement can temporarily remove the only host serving an application.
// Wait until restoration has finished before dropping its Ensure marker.
func (c *Controller) pruneWithdrawn(old *managedHost) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key := range old.bindings {
		if len(c.ownersByKey[key]) == 0 {
			delete(c.persistent, key)
		}
	}
}

// Publish ownership and both indexes together, including on rollback. A
// lease refresh can change the effective deadline of every sibling binding.
func (c *Controller) setHostLocked(host string, next *managedHost) {
	if old := c.owned[host]; old != nil {
		for key := range old.bindings {
			if next != nil {
				if _, kept := next.bindings[key]; kept {
					continue
				}
			}
			delete(c.ownersByKey[key], host)
			if len(c.ownersByKey[key]) == 0 {
				delete(c.ownersByKey, key)
			}
			c.removeDeadlineLocked(bindingRef{host, key})
		}
	}
	if next == nil {
		delete(c.owned, host)
	} else {
		c.owned[host] = next
		for key := range next.bindings {
			if c.ownersByKey[key] == nil {
				c.ownersByKey[key] = make(map[string]struct{})
			}
			c.ownersByKey[key][host] = struct{}{}
			c.updateDeadlineLocked(bindingRef{host, key})
		}
	}
	c.scheduleReapLocked()
}

func (c *Controller) removeDeadlineLocked(ref bindingRef) {
	if e := c.deadlines[ref]; e != nil {
		c.reapHeap.remove(e)
		delete(c.deadlines, ref)
	}
}

func (c *Controller) updateDeadlineLocked(ref bindingRef) {
	if len(c.watchOwners[ref.key]) != 0 {
		c.removeDeadlineLocked(ref)
		return
	}
	h := c.owned[ref.host]
	b := h.bindings[ref.key]
	at := effectiveBindingExpiry(b, h.lease)
	if e := c.deadlines[ref]; e != nil {
		e.expires, e.sequence = at, b.gen
		heap.Fix(&c.reapHeap, e.index)
		return
	}
	e := &expiry[bindingRef]{key: ref, expires: at, sequence: b.gen}
	c.deadlines[ref] = e
	heap.Push(&c.reapHeap, e)
}

func (c *Controller) updateWatchDeadlinesLocked(key bindingKey) {
	for host := range c.ownersByKey[key] {
		c.updateDeadlineLocked(bindingRef{host, key})
	}
	c.scheduleReapLocked()
}

// scheduleReapLocked arms a single controller reaper timer for the earliest
// Ensure-only (unwatched) effective binding deadline so expired object graphs
// are reclaimed even when no further Ensure or Watch calls occur.
func (c *Controller) scheduleReapLocked() {
	if c.closed || c.ctx.Err() != nil {
		return
	}
	if len(c.reapHeap) == 0 {
		if c.reapTimer != nil {
			c.reapTimer.Stop()
			c.reapTimer = nil
			c.reapAt = time.Time{}
		}
		return
	}
	earliest := c.reapHeap[0].expires
	if c.reapTimer != nil && c.reapAt.Equal(earliest) {
		return
	}
	if c.reapTimer != nil {
		c.reapTimer.Stop()
	}
	delay := max(earliest.Sub(c.discoverer.cfg.Now()), time.Millisecond)
	c.reapAt = earliest
	c.reapGen++
	gen := c.reapGen
	onFire := func() {
		if !c.beginOp() {
			return
		}
		defer c.endOp()
		c.reapExpiredWithContext(c.ctx, gen)
	}
	if c.policy.Clock != nil {
		c.reapTimer = c.policy.Clock.AfterFunc(delay, onFire)
	} else {
		c.reapTimer = time.AfterFunc(delay, onFire)
	}
}

// Generation zero denotes an opportunistic sweep by Ensure or Watch. A
// stopped timer may already be running when its replacement is installed.
func (c *Controller) reapExpiredWithContext(ctx context.Context, gen uint64) {
	c.mu.Lock()
	if c.closed || gen != 0 && (c.reapTimer == nil || gen != c.reapGen) {
		c.mu.Unlock()
		return
	}
	if gen != 0 {
		c.reapTimer = nil
		c.reapAt = time.Time{}
	}
	beforeRemove := c.testReapBeforeRemove
	now := c.discoverer.cfg.Now()
	var expired []*expiry[bindingRef]
	for c.reapHeap.due(now) {
		e := heap.Pop(&c.reapHeap).(*expiry[bindingRef])
		delete(c.deadlines, e.key)
		expired = append(expired, e)
	}
	c.scheduleReapLocked()
	c.mu.Unlock()
	if len(expired) == 0 {
		return
	}

	for _, e := range expired {
		if ctx.Err() != nil {
			break
		}
		ref := e.key
		if beforeRemove != nil {
			beforeRemove(ref.host, ref.key)
		}
		c.removeExpiredHostBinding(ctx, ref.host, ref.key, e.sequence)
	}
	// Cancellation while waiting for a host gate or a lease extension can
	// leave a popped binding alive. Restore only those still missing.
	c.mu.Lock()
	for _, e := range expired {
		ref := e.key
		if _, ok := c.ownersByKey[ref.key][ref.host]; ok && c.deadlines[ref] == nil {
			c.updateDeadlineLocked(ref)
		}
	}
	c.scheduleReapLocked()
	c.mu.Unlock()
}

// Revoke synchronously, then join bounded shutdown independently of a caller's
// canceled context. Close serializes admission before waiting for these workers.
func (c *Controller) retireLease(lease *peer.Lease) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = lease.Release(ctx)
	c.retired.Add(1)
	go func() { defer c.retired.Done(); _ = lease.Release(context.Background()) }()
}

// Close cancels in-flight work and joins all owned lease shutdowns. A canceled
// waiting context does not cancel cleanup; another Close can wait for completion.
func (c *Controller) Close(ctx context.Context) error {
	if c == nil {
		return nil
	}
	if ctx == nil {
		return ErrInvalid
	}
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		if c.reapTimer != nil {
			c.reapTimer.Stop()
			c.reapTimer = nil
			c.reapAt = time.Time{}
		}
		c.mu.Unlock()
		c.cancel()
		go func() {
			c.activeOps.Wait()
			if c.refreshCh != nil {
				close(c.refreshCh)
			}
			c.mu.Lock()
			for host, owned := range c.owned {
				delete(c.owned, host)
				c.retireLease(owned.lease)
			}
			clear(c.ownersByKey)
			clear(c.deadlines)
			c.reapHeap = nil
			clear(c.inFlightHosts)
			clear(c.publishingHosts)
			clear(c.persistent)
			clear(c.watchOwners)
			c.mu.Unlock()
			c.retired.Wait()
			close(c.done)
		}()
	})
	select {
	case <-c.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
