package peer

import (
	"errors"
	"fmt"
	"slices"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
)

const relayApplication uint32 = 0xffffffff

// PolicyReason describes an exclusion from application routing.
type PolicyReason uint8

const (
	PolicyReasonNone PolicyReason = iota
	PolicyReasonRealmMismatch
	PolicyReasonNoAllowedApplication
	PolicyReasonPredicateRejected
	PolicyReasonUnauthorized
)

func (r PolicyReason) String() string {
	names := [...]string{"none", "realm_mismatch", "no_allowed_application", "predicate_rejected", "unauthorized"}
	if int(r) >= len(names) {
		return "unknown"
	}
	return names[r]
}

// IneligibleReason explains why the peer cannot receive new requests.
type IneligibleReason uint8

const (
	IneligibleNone IneligibleReason = iota
	IneligibleNotOpen
	IneligibleWatchdog
	IneligibleRecovering
	IneligibleRealmMismatch
	IneligibleNoAllowedApplication
	IneligiblePredicateRejected
	IneligibleSecurityExpired
	IneligibleLeaseExpired
	IneligibleRetiring
	IneligibleStopping
)

func (r IneligibleReason) String() string {
	names := [...]string{"none", "not_open", "watchdog", "recovering", "realm_mismatch",
		"no_allowed_application", "predicate_rejected", "security_expired", "lease_expired", "retiring", "stopping"}
	if int(r) >= len(names) {
		return "unknown"
	}
	return names[r]
}

// AdmissionInfo is a private copy of the peer's authenticated capabilities
// and effective applications before the predicate's decision.
type AdmissionInfo struct {
	Host, Realm              datatype.DiameterIdentity
	Generation, ConnectionID uint64
	Transport                diam.Transport
	Security                 diam.SecurityState
	AdvertisedApplications   []uint32
	NegotiatedApplications   []uint32
	EffectiveApplications    []uint32
	RemoteRelay, Dynamic     bool
}

// AdmissionDecision excludes application traffic only when Exclude is true.
// Reason is ignored on success. A zero or unknown rejection reason becomes
// PolicyReasonPredicateRejected.
type AdmissionDecision struct {
	Exclude bool
	Reason  PolicyReason
}

// AdmissionPredicate runs synchronously on the peer actor after capability
// commitment, once per generation and policy revision. Return promptly and
// avoid calls that wait for this actor. A panic excludes the peer from routing.
type AdmissionPredicate func(AdmissionInfo) AdmissionDecision

func (cfg *PeerConfig) normalizePolicy() error {
	if cfg.AllowedRealms != nil && len(cfg.AllowedRealms) == 0 {
		return errors.New("peer: empty AllowedRealms")
	}
	cfg.AllowedRealms = slices.Clone(cfg.AllowedRealms)
	for i, realm := range cfg.AllowedRealms {
		if !realm.Valid() {
			return fmt.Errorf("peer: invalid allowed realm %q", realm)
		}
		cfg.AllowedRealms[i] = datatype.DiameterIdentity(identity(realm))
	}
	slices.Sort(cfg.AllowedRealms)
	cfg.AllowedRealms = slices.Compact(cfg.AllowedRealms)
	if cfg.AllowedApplications != nil && len(cfg.AllowedApplications) == 0 {
		return errors.New("peer: empty AllowedApplications")
	}
	for _, app := range cfg.AllowedApplications {
		if app == 0 || app == relayApplication {
			return fmt.Errorf("peer: invalid allowed application %d", app)
		}
	}
	cfg.AllowedApplications = sortedApplications(cfg.AllowedApplications)
	return nil
}

func sortedApplications(ids []uint32) []uint32 {
	out := slices.Clone(ids)
	slices.Sort(out)
	return slices.Compact(out)
}

func (p PeerSnapshot) clone() PeerSnapshot {
	p.Applications = slices.Clone(p.Applications)
	p.AdvertisedApplications = slices.Clone(p.AdvertisedApplications)
	p.NegotiatedApplications = slices.Clone(p.NegotiatedApplications)
	p.EffectiveApplications = slices.Clone(p.EffectiveApplications)
	return p
}

type predicateResult struct {
	gen, policyRev uint64
	decision       AdmissionDecision
	diagnostic     bool
}

func (a *actor) decide(fn AdmissionPredicate, p *PeerSnapshot) (decision AdmissionDecision, diagnostic bool) {
	defer func() {
		if recover() != nil {
			decision = AdmissionDecision{Exclude: true, Reason: PolicyReasonPredicateRejected}
			a.m.logger().Warn("peer: admission predicate panicked", "connection_id", p.ConnectionID, "generation", p.Generation)
			diagnostic = true
		}
	}()
	decision = fn(AdmissionInfo{
		Host: p.Host, Realm: p.Realm, Generation: p.Generation, ConnectionID: p.ConnectionID,
		Transport: p.Transport, Security: p.Security, RemoteRelay: p.RemoteRelay, Dynamic: p.Dynamic,
		AdvertisedApplications: slices.Clone(p.AdvertisedApplications),
		NegotiatedApplications: slices.Clone(p.NegotiatedApplications),
		EffectiveApplications:  slices.Clone(p.EffectiveApplications),
	})
	if !decision.Exclude {
		return AdmissionDecision{}, false
	}
	if decision.Reason == PolicyReasonNone || decision.Reason > PolicyReasonUnauthorized {
		decision.Reason = PolicyReasonPredicateRejected
		a.m.logger().Warn("peer: admission predicate returned an invalid exclusion reason", "connection_id", p.ConnectionID)
		diagnostic = true
	}
	return decision, diagnostic
}

// RFC 6733 §§2.4, 5.3. The common set accounts for a relay at either
// endpoint. Only two relays can negotiate an unbounded set. A finite policy
// or discovery scope then supplies the concrete IDs to intersect.
func (a *actor) evaluatePolicy(p *PeerSnapshot, d *discoveryState) *actorRoutingState {
	rs := &actorRoutingState{session: a.active, gen: p.Generation}
	cfg := &a.cfg
	var scope []uint32
	if d != nil {
		cfg, scope, rs.policyRev = &d.spec.Peer, d.spec.ApplicationIDs, d.policyRev
	}
	allowed := cfg.AllowedApplications
	rs.restrictInbound = allowed != nil || cfg.AllowedRealms != nil || cfg.Admission != nil
	if !p.Authenticated {
		return rs
	}
	_, localRelay := a.m.localApps[relayApplication]
	bothRelay := localRelay && p.RemoteRelay
	rs.effectiveRelay = bothRelay && allowed == nil && d == nil
	candidates := p.NegotiatedApplications
	if bothRelay && allowed != nil {
		candidates = allowed
	} else if bothRelay && d != nil {
		candidates = scope
	}
	for _, id := range candidates {
		if id == 0 || id == relayApplication || !withinScope(allowed, id) || !withinScope(scope, id) {
			continue
		}
		p.EffectiveApplications = append(p.EffectiveApplications, id)
	}
	switch {
	case cfg.AllowedRealms != nil && !slices.Contains(cfg.AllowedRealms, datatype.DiameterIdentity(identity(p.Realm))):
		p.PolicyReason, p.IneligibleReason = PolicyReasonRealmMismatch, IneligibleRealmMismatch
	case allowed != nil && len(p.EffectiveApplications) == 0 && !rs.effectiveRelay:
		p.PolicyReason, p.IneligibleReason = PolicyReasonNoAllowedApplication, IneligibleNoAllowedApplication
	case cfg.Admission != nil:
		if a.predicate == nil || a.predicate.gen != rs.gen || a.predicate.policyRev != rs.policyRev {
			decision, diagnostic := a.decide(cfg.Admission, p)
			a.predicate = &predicateResult{gen: rs.gen, policyRev: rs.policyRev, decision: decision, diagnostic: diagnostic}
		}
		if decision := a.predicate.decision; decision.Exclude {
			p.PolicyReason, p.IneligibleReason = decision.Reason, IneligiblePredicateRejected
		}
	}
	p.PolicyExcluded = p.PolicyReason != PolicyReasonNone
	rs.policyExcluded = p.PolicyExcluded
	if p.PolicyExcluded {
		p.EffectiveApplications = nil
		rs.effectiveRelay = false
		return rs
	}
	rs.effectiveApps = make(map[uint32]struct{}, len(p.EffectiveApplications))
	for _, app := range p.EffectiveApplications {
		rs.effectiveApps[app] = struct{}{}
	}
	return rs
}

func withinScope(ids []uint32, id uint32) bool {
	if ids == nil {
		return true
	}
	_, found := slices.BinarySearch(ids, id)
	return found
}

func (rs *actorRoutingState) allows(app uint32) bool {
	_, ok := rs.effectiveApps[app]
	return !rs.policyExcluded && (ok || rs.effectiveRelay)
}

// Inbound requests historically require local support only. Explicit peer
// policy also limits dispatch and duplicate replay to the effective set.
// Watchdog eligibility governs new outbound routing, never correlated answers
// or base protocol traffic (RFC 6733 §§6.1, 6.2, Verified Erratum 4887).
func (a *actor) inboundAllowed(s *session, app uint32) bool {
	if app == 0 {
		return true
	}
	rs := a.routing.Load()
	if d := a.discovery.Load(); d != nil {
		if d.revoked || !slices.Contains(d.spec.ApplicationIDs, app) || rs != nil && rs.policyRev != d.policyRev {
			return false
		}
	}
	if rs == nil {
		return a.cfg.Admission == nil && a.cfg.AllowedApplications == nil && a.cfg.AllowedRealms == nil
	}
	return !rs.restrictInbound || rs.session == s && rs.gen == s.gen && rs.allows(app)
}
