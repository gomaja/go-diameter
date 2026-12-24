package dnsdiam

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gomaja/go-diameter/diam/datatype"
)

// Config selects a resolver and bounds the S-NAPTR search. A nil
// AllowDelegation permits only names within the requested realm; an explicit
// exception still requires certificate naming and role authorization.
type Config struct {
	Resolver                            Resolver
	Now                                 func() time.Time
	RandIntn                            func(int) int
	MaxQueries, MaxDepth, MaxCandidates int
	AllowDelegation                     func(realm, name string) bool
	// AllowPartialOnLimit preserves already-discovered higher-priority candidates
	// when a later branch exhausts MaxQueries or MaxCandidates, returning those
	// candidates alongside ErrLimit instead of discarding them. Cycles, recursion
	// depth limits, excessive DNS responses, and resolver saturation remain
	// fail-closed. Applies to direct Discover callers; DialContext and Controller
	// require error-free discovery.
	AllowPartialOnLimit bool
}

// Discoverer performs independent protocol searches (RFC 3958 §2.2.5). The
// supplied resolver and clock must be concurrency-safe. RNG calls are serialized.
type Discoverer struct {
	cfg      Config
	randomMu sync.Mutex
}

func (d *Discoverer) randIntn(n int) int {
	d.randomMu.Lock()
	defer d.randomMu.Unlock()
	return d.cfg.RandIntn(n)
}

// New creates a discoverer. Resolver is explicit so test and application DNS
// traffic share the same configured resolution boundary.
func New(cfg Config) (*Discoverer, error) {
	if cfg.Resolver == nil {
		return nil, ErrInvalid
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.RandIntn == nil {
		cfg.RandIntn = rand.IntN
	}
	if cfg.MaxQueries == 0 {
		cfg.MaxQueries = 64
	}
	if cfg.MaxDepth == 0 {
		cfg.MaxDepth = 16
	}
	if cfg.MaxCandidates == 0 {
		cfg.MaxCandidates = 128
	}
	if cfg.MaxQueries < 1 || cfg.MaxQueries > 4096 || cfg.MaxDepth < 1 || cfg.MaxDepth > 128 || cfg.MaxCandidates < 1 || cfg.MaxCandidates > 1024 {
		return nil, ErrInvalid
	}
	return &Discoverer{cfg: cfg}, nil
}

// Discover returns ordered attempts without caching DNS data. TTL zero
// candidates may be inspected but cannot authorize a managed lease.
func (d *Discoverer) Discover(ctx context.Context, request Request) ([]Candidate, error) {
	if d == nil || ctx == nil {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	realm, err := absolute(request.Realm, false)
	if err != nil {
		return nil, err
	}
	request.Realm = identityName(realm)
	transports := slices.Clone(request.Transports)
	if len(transports) == 0 {
		transports = []Transport{TLS}
	}
	seen := make(map[Transport]bool)
	for i, transport := range transports {
		norm, ok := normalizeTransport(transport)
		if !ok || seen[norm] {
			return nil, fmt.Errorf("%w: transport %q", ErrInvalid, transport)
		}
		transports[i] = norm
		seen[norm] = true
	}
	s := search{d: d, ctx: ctx, request: request, realm: realm}
	root, err := s.lookup(realm, TypeNAPTR, false)
	if err != nil {
		return nil, err
	}
	var candidates []Candidate
	var failures []error
	for _, transport := range transports {
		var found []Candidate
		if len(root.records) == 0 {
			label := "_diameter._tcp."
			switch transport {
			case TLS:
				label = "_diameters._tcp."
			case SCTP:
				label = "_diameter._sctp."
			case DTLS:
				label = "_diameters._sctp."
			}
			found, err = s.resolveSRV(label+realm, transport, root.expires, root.names, NAPTR{})
		} else {
			found, err = s.walk(realm, root, transport, root.expires, root.names, make(map[string]bool), 0)
		}
		if errors.Is(err, ErrLimit) {
			if d.cfg.AllowPartialOnLimit && isBudgetLimit(err) {
				candidates = append(candidates, found...)
				if len(candidates) > d.cfg.MaxCandidates {
					candidates = candidates[:d.cfg.MaxCandidates]
				}
				if len(candidates) > 0 {
					return candidates, err
				}
			}
			return nil, err
		}
		if err != nil {
			failures = append(failures, err)
		}
		candidates = append(candidates, found...)
		if len(candidates) > d.cfg.MaxCandidates {
			if d.cfg.AllowPartialOnLimit {
				return candidates[:d.cfg.MaxCandidates], budgetLimitError{}
			}
			return nil, ErrLimit
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if len(candidates) == 0 {
		return nil, errors.Join(append([]error{ErrNoService}, failures...)...)
	}
	return candidates, nil
}

// legacyDTLSTag is the DTLS/SCTP S-NAPTR protocol tag used in RFC 6733 §5.2
// prose, accepted as a compatibility alias for the IANA-registered
// diameter.dtls.sctp tag (RFC 6733 §11.6).
const legacyDTLSTag Transport = "diameter.dtls"

func normalizeTransport(t Transport) (Transport, bool) {
	if t == legacyDTLSTag {
		t = DTLS
	}
	return t, t == TLS || t == DTLS || t == TCP || t == SCTP
}

// absolute rejects escaped and non-ASCII labels; callers provide IDNA A-labels.
// Service owner names may contain underscores, host and realm identities may not.
func absolute(name string, service bool) (string, error) {
	if !service {
		if !datatype.DiameterIdentity(name).Valid() {
			return "", ErrInvalid
		}
		return dnsNameKey(name), nil
	}
	// RFC 6733 §5.2, as updated by RFC 8553 §2.2: service owner
	// labels may contain underscores and are not Diameter identities.
	owner := strings.TrimSuffix(name, ".")
	if len(owner) == 0 || len(owner) > 253 {
		return "", ErrInvalid
	}
	for label := range strings.SplitSeq(owner, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrInvalid
		}
		for i := range len(label) {
			c := label[i]
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' {
				continue
			}
			return "", ErrInvalid
		}
	}
	return dnsNameKey(name), nil
}
func identityName(name string) string { return strings.TrimSuffix(strings.ToLower(name), ".") }
func earlier(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}
func ttlDeadline(received time.Time, ttl uint32) time.Time {
	// RFC 2181 §8: a wire TTL with its high bit set is zero, not a huge lease.
	if ttl&0x80000000 != 0 {
		ttl = 0
	}
	return received.Add(time.Duration(ttl) * time.Second)
}
func appendNames(names []string, values ...string) []string {
	next := make([]string, len(names), len(names)+len(values))
	copy(next, names)
	for _, value := range values {
		name := identityName(value)
		if !slices.Contains(next, name) {
			next = append(next, name)
		}
	}
	return next
}

type search struct {
	d       *Discoverer
	ctx     context.Context
	request Request
	realm   string
	queries int
}
type lookupResult struct {
	glue     []Record
	received time.Time
	records  []Record
	expires  time.Time
	names    []string
}

type budgetLimitError struct{}

func (budgetLimitError) Error() string { return ErrLimit.Error() }
func (budgetLimitError) Unwrap() error { return ErrLimit }

func isBudgetLimit(err error) bool {
	var b budgetLimitError
	return errors.As(err, &b)
}

func (s *search) query(name string, typ RRType) (Answer, error) {
	if err := s.ctx.Err(); err != nil {
		return Answer{}, err
	}
	if s.queries >= s.d.cfg.MaxQueries {
		return Answer{}, budgetLimitError{}
	}
	s.queries++
	a, err := s.d.cfg.Resolver.Lookup(s.ctx, name, typ)
	if err != nil {
		return Answer{}, errors.Join(ErrDNS, err)
	}
	if err := s.ctx.Err(); err != nil {
		return Answer{}, err
	}
	if a.RCode != RCodeSuccess && a.RCode != RCodeNameError {
		return Answer{}, fmt.Errorf("%w: response code %d", ErrDNS, a.RCode)
	}
	if s.request.RequireAuthenticated && !a.Authenticated {
		return Answer{}, ErrUnauthorized
	}
	if len(a.Records) > maxDNSRecords {
		return Answer{}, ErrLimit
	}
	if len(a.Records) > 0 && (a.ReceivedAt.IsZero() || a.ReceivedAt.After(s.d.cfg.Now())) {
		return Answer{}, fmt.Errorf("%w: missing receipt time", ErrInvalid)
	}
	return a, nil
}
func (s *search) lookup(name string, typ RRType, noAlias bool) (lookupResult, error) {
	name, err := absolute(name, true)
	if err != nil {
		return lookupResult{}, err
	}
	result := lookupResult{}
	seen := make(map[string]bool)
	var a Answer
	inline := false
	for len(seen) < s.d.cfg.MaxDepth {
		if seen[name] {
			return lookupResult{}, ErrLimit
		}
		seen[name] = true
		result.names = appendNames(result.names, name)
		if !inline {
			a, err = s.query(name, typ)
			if err != nil {
				return lookupResult{}, err
			}
		}
		var cn *Record
		for _, r := range a.Records {
			hint := typ == TypeSRV && (r.Type == TypeA || r.Type == TypeAAAA)
			owner, err := absolute(r.Name, true)
			if err != nil {
				if hint {
					continue // An unusable hint must not discard the SRV answer.
				}
				return lookupResult{}, err
			}
			// RFC 2782, Usage rules. Additional data is not covered by
			// the AD bit (RFC 4035 §3.2.3). Only use same-realm hints
			// when authenticated addresses are not required.
			if hint && !s.request.RequireAuthenticated &&
				(owner == s.realm || strings.HasSuffix(owner, "."+s.realm)) {
				r.Name = owner
				result.glue = append(result.glue, r)
				result.received = a.ReceivedAt
			}
			if owner != name {
				continue
			}
			switch r.Type {
			case TypeCNAME:
				if noAlias {
					return lookupResult{}, fmt.Errorf("%w: SRV target is an alias", ErrInvalid)
				}
				if cn != nil {
					return lookupResult{}, fmt.Errorf("%w: multiple CNAMEs", ErrInvalid)
				}
				copyRecord := r
				cn = &copyRecord
				result.expires = earlier(result.expires, ttlDeadline(a.ReceivedAt, r.TTL))
			case typ:
				result.records = append(result.records, r)
				result.expires = earlier(result.expires, ttlDeadline(a.ReceivedAt, r.TTL))
			}
		}
		if cn != nil && len(result.records) > 0 {
			return lookupResult{}, fmt.Errorf("%w: CNAME coexists with data", ErrInvalid)
		}
		var alias string
		if cn != nil {
			alias, err = absolute(cn.CNAME, true)
			if err != nil {
				return lookupResult{}, err
			}
			if !s.permitted(alias) {
				return lookupResult{}, ErrUnauthorized
			}
			if seen[alias] {
				return lookupResult{}, ErrLimit
			}
			// RFC 1034 §4.3.2 step 3a. Consume an included chain before
			// sending another query, with the same per-owner checks.
			inline = slices.ContainsFunc(a.Records, func(rr Record) bool {
				return (rr.Type == typ || rr.Type == TypeCNAME) && dnsNameKey(rr.Name) == alias
			})
			if inline || a.RCode != RCodeNameError {
				result.glue = nil
				name = alias
				continue
			}
			result.names = appendNames(result.names, alias)
		}

		// A zero negative TTL forbids caching the absence, not using it for
		// this search (RFC 8767 §4, RFC 2308 §5).
		if len(result.records) == 0 && a.NegativeExpiresAt.After(a.ReceivedAt) {
			result.expires = earlier(result.expires, a.NegativeExpiresAt)
		}
		if a.RCode == RCodeNameError && len(result.records) > 0 {
			return lookupResult{}, ErrInvalid
		}
		return result, nil
	}
	return lookupResult{}, ErrLimit
}

type service struct {
	extended  bool
	app       uint32
	protocols []Transport
	diameter  bool
}

func parseService(text string) (service, error) {
	if len(text) > 255 {
		return service{}, ErrInvalid
	}
	// RFC 6408 §3 limits the case-insensitive ABNF to ASCII.
	for i := range len(text) {
		if text[i] >= 128 {
			return service{}, ErrInvalid
		}
	}
	text = strings.ToLower(text)
	// Compatibility spellings only (RFC 6408 §§4–5). Keep transport
	// selection explicit and never let these override an application tag.
	switch text {
	case "aaa+d2t":
		text = "aaa:diameter.tcp"
	case "aaa+d2s":
		text = "aaa:diameter.sctp"
	case "aaas+d2t":
		text = "aaa:diameter.tls.tcp"
	case "aaas+d2s":
		text = "aaa:diameter.dtls.sctp"
	}
	fields := strings.Split(text, ":")
	parsed := service{}
	if fields[0] == "aaa" {
		parsed.diameter = true
	} else if id, ok := strings.CutPrefix(fields[0], "aaa+ap"); ok {
		if id == "" || len(id) > 10 || len(id) > 1 && id[0] == '0' {
			return service{}, ErrInvalid
		}
		for _, c := range []byte(id) {
			if c < '0' || c > '9' {
				return service{}, ErrInvalid
			}
		}
		value, err := strconv.ParseUint(id, 10, 32)
		if err != nil {
			return service{}, ErrInvalid
		}
		parsed = service{diameter: true, extended: true, app: uint32(value)}
	} else {
		return parsed, nil
	}
	for _, tag := range fields[1:] {
		// RFC 3958 §6.5 Verified Erratum 2106; RFC 6408 §3.
		if len(tag) == 0 || len(tag) > 32 || tag[0] < 'a' || tag[0] > 'z' {
			return service{}, ErrInvalid
		}
		for _, c := range []byte(tag) {
			if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.' {
				continue
			}
			return service{}, ErrInvalid
		}
		t := Transport(tag)
		if t == legacyDTLSTag {
			t = DTLS
		}
		parsed.protocols = append(parsed.protocols, t)
	}
	return parsed, nil
}
func (s *search) permitted(name string) bool {
	n := identityName(name)
	realm := identityName(s.realm)
	return n == realm || strings.HasSuffix(n, "."+realm) || s.d.cfg.AllowDelegation != nil && s.d.cfg.AllowDelegation(realm, n)
}
func (s *search) walk(name string, data lookupResult, transport Transport, expiry time.Time, names []string, path map[string]bool, depth int) ([]Candidate, error) {
	if depth >= s.d.cfg.MaxDepth || path[name] {
		return nil, ErrLimit
	}
	path[name] = true
	defer delete(path, name)
	records := slices.Clone(data.records)
	slices.SortStableFunc(records, func(a, b Record) int {
		if a.NAPTR == nil || b.NAPTR == nil {
			return 0
		}
		if a.NAPTR.Order != b.NAPTR.Order {
			return int(a.NAPTR.Order) - int(b.NAPTR.Order)
		}
		return int(a.NAPTR.Preference) - int(b.NAPTR.Preference)
	})
	parsed := make([]service, len(records))
	extended := false
	for i, r := range records {
		if r.NAPTR == nil {
			return nil, ErrInvalid
		}
		service, err := parseService(r.NAPTR.Service)
		if err != nil {
			return nil, err
		}
		parsed[i] = service
		extended = extended || service.extended
	}
	var result []Candidate
	var failures []error
	for i, r := range records {
		service := parsed[i]
		n := r.NAPTR
		if !service.diameter || extended && !service.extended || service.extended && service.app != s.request.ApplicationID {
			continue
		}
		if len(service.protocols) > 0 && !slices.Contains(service.protocols, transport) {
			continue
		}
		// RFC 3403 §4.1 forbids both fields together. S-NAPTR
		// uses only the replacement form (RFC 6408 §5).
		if n.Regexp != "" {
			failures = append(failures, ErrInvalid)
			continue
		}
		flag := strings.ToLower(n.Flags)
		if flag != "" && flag != "s" && flag != "a" {
			continue
		}
		target, err := absolute(n.Replacement, flag != "a")
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if !s.permitted(target) {
			failures = append(failures, ErrUnauthorized)
			continue
		}
		nextNames := appendNames(names, target)
		var candidates []Candidate
		switch flag {
		case "s":
			candidates, err = s.resolveSRV(target, transport, expiry, nextNames, *n)
		case "a":
			candidates, err = s.resolveHost(target, transport, defaultPort(transport), expiry, nextNames, *n, SRV{}, nil)
		default:
			var next lookupResult
			next, err = s.lookup(target, TypeNAPTR, false)
			if err == nil {
				candidates, err = s.walk(target, next, transport, earlier(expiry, next.expires), appendNames(nextNames, next.names...), path, depth+1)
			}
		}
		if errors.Is(err, ErrLimit) {
			if s.d.cfg.AllowPartialOnLimit && isBudgetLimit(err) {
				result = append(result, candidates...)
				if len(result) > s.d.cfg.MaxCandidates {
					result = result[:s.d.cfg.MaxCandidates]
				}
				return result, err
			}
			return nil, err
		}
		if err != nil {
			failures = append(failures, err)
		}
		result = append(result, candidates...)
		if len(result) > s.d.cfg.MaxCandidates {
			if s.d.cfg.AllowPartialOnLimit {
				return result[:s.d.cfg.MaxCandidates], budgetLimitError{}
			}
			return nil, ErrLimit
		}
	}
	if len(result) == 0 {
		return nil, errors.Join(append([]error{ErrNoService}, failures...)...)
	}
	return result, nil
}

// RFC 6733 §2.1, Verified Erratum 3997.
func defaultPort(transport Transport) uint16 {
	if transport == TLS || transport == DTLS {
		return 5868
	}
	return 3868
}
func (s *search) resolveSRV(name string, transport Transport, expiry time.Time, names []string, n NAPTR) ([]Candidate, error) {
	data, err := s.lookup(name, TypeSRV, false)
	if err != nil {
		return nil, err
	}
	if len(data.records) == 0 {
		return nil, ErrNoService
	}
	expiry = earlier(expiry, data.expires)
	names = appendNames(names, data.names...)
	ordered, err := s.orderSRV(data.records)
	if err != nil {
		return nil, err
	}
	var result []Candidate
	var failures []error
	for _, r := range ordered {
		v := r.SRV
		target, err := absolute(v.Target, false)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if !s.permitted(target) {
			failures = append(failures, ErrUnauthorized)
			continue
		}
		if v.Port == 0 {
			failures = append(failures, fmt.Errorf("%w: zero SRV port", ErrInvalid))
			continue
		}
		candidates, err := s.resolveHost(target, transport, v.Port, expiry, appendNames(names, target), n, *v, &data)
		if errors.Is(err, ErrLimit) {
			if s.d.cfg.AllowPartialOnLimit && isBudgetLimit(err) {
				result = append(result, candidates...)
				if len(result) > s.d.cfg.MaxCandidates {
					result = result[:s.d.cfg.MaxCandidates]
				}
				return result, err
			}
			return nil, err
		}
		if err != nil {
			failures = append(failures, err)
		}
		result = append(result, candidates...)
		if len(result) > s.d.cfg.MaxCandidates {
			if s.d.cfg.AllowPartialOnLimit {
				return result[:s.d.cfg.MaxCandidates], budgetLimitError{}
			}
			return nil, ErrLimit
		}
	}
	if len(result) == 0 {
		return nil, errors.Join(append([]error{ErrNoService}, failures...)...)
	}
	return result, nil
}
func (s *search) orderSRV(records []Record) ([]Record, error) {
	// At most 1024 uint16 weights, so even the inclusive upper bound
	// fits in a 32-bit int. Enforce the limit before summing or copying.
	if len(records) > maxDNSRecords {
		return nil, ErrLimit
	}
	for _, r := range records {
		if r.SRV == nil {
			return nil, ErrInvalid
		}
		// RFC 2782, Target. Do not query or admit a partial group
		// before noticing an explicit service withdrawal.
		if r.SRV.Target == "." {
			return nil, ErrNoService
		}
	}
	records = slices.Clone(records)
	// RFC 2782, Priority and Weight. Removing a selected record leaves
	// all remaining zero weights at the front of their priority group.
	slices.SortStableFunc(records, func(a, b Record) int {
		if a.SRV.Priority != b.SRV.Priority {
			return int(a.SRV.Priority) - int(b.SRV.Priority)
		}
		if a.SRV.Weight == 0 || b.SRV.Weight == 0 {
			return int(a.SRV.Weight) - int(b.SRV.Weight)
		}
		return 0
	})
	for rest := records; len(rest) > 0; {
		end, total := 0, 0
		for end < len(rest) && rest[end].SRV.Priority == rest[0].SRV.Priority {
			total += int(rest[end].SRV.Weight)
			end++
		}
		group := rest[:end]
		rest = rest[end:]
		for len(group) > 0 {
			draw := s.d.randIntn(total + 1)
			if draw < 0 || draw > total {
				return nil, ErrInvalid
			}
			for i, r := range group {
				draw -= int(r.SRV.Weight)
				if draw <= 0 {
					total -= int(r.SRV.Weight)
					copy(group[1:i+1], group[:i])
					group[0] = r
					break
				}
			}
			group = group[1:]
		}
	}
	return records, nil
}
func (s *search) resolveHost(host string, transport Transport, port uint16, expiry time.Time, names []string, n NAPTR, srv SRV, source *lookupResult) ([]Candidate, error) {
	var addresses []netip.Addr
	var failures []error
	for _, typ := range []RRType{TypeA, TypeAAAA} {
		var data lookupResult
		if source != nil {
			for _, rr := range source.glue {
				if rr.Type == typ && rr.Name == host {
					data.records = append(data.records, rr)
					data.expires = earlier(data.expires, ttlDeadline(source.received, rr.TTL))
				}
			}
		}
		var err error
		if len(data.records) == 0 {
			data, err = s.lookup(host, typ, source != nil)
		}
		if err != nil {
			if errors.Is(err, ErrInvalid) || errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrLimit) {
				return nil, err
			}
			failures = append(failures, err)
			continue
		}
		if len(data.records) == 0 {
			continue
		}
		expiry = earlier(expiry, data.expires)
		names = appendNames(names, data.names...)
		for _, r := range data.records {
			if !r.Address.IsValid() || typ == TypeA && !r.Address.Is4() || typ == TypeAAAA && !r.Address.Is6() {
				return nil, ErrInvalid
			}
			if !slices.Contains(addresses, r.Address) {
				addresses = append(addresses, r.Address)
			}
		}
	}
	if len(addresses) == 0 {
		return nil, errors.Join(append([]error{ErrNoService}, failures...)...)
	}
	if expiry.IsZero() {
		return nil, ErrInvalid
	}
	ttl := max(0, expiry.Sub(s.d.cfg.Now()))
	return []Candidate{{Realm: s.request.Realm, ApplicationID: s.request.ApplicationID, Transport: transport, Host: identityName(host), Port: port, Addresses: addresses, Names: names, Order: n.Order, Preference: n.Preference, Priority: srv.Priority, Weight: srv.Weight, TTL: ttl, ExpiresAt: expiry}}, nil
}
