package dnsdiam

import (
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/peer"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

// prepare binds one immutable DNS proof to the permitted transport. The
// connection supplies fresh evidence on each attempt, including reconnects.
func (p Policy) prepare(c Candidate, now func() time.Time) (peer.Discovery, error) {
	t, ok := normalizeTransport(c.Transport)
	if !ok {
		return peer.Discovery{}, ErrUnsupportedTransport
	}
	c.Transport = t
	if !slices.Contains(p.transports(), t) {
		return peer.Discovery{}, ErrUnauthorized
	}
	return p.prepareRevision(c, now, p.revision(t), nil)
}

func (p Policy) prepareRevision(c Candidate, now func() time.Time, revision uint64, retained []peer.Endpoint) (peer.Discovery, error) {
	if now == nil || p.Authorize == nil || c.Host == "" || c.Realm == "" || c.Port == 0 || len(c.Addresses) == 0 || c.ExpiresAt.IsZero() {
		return peer.Discovery{}, fmt.Errorf("%w: candidate, port, clock and role policy required", ErrInvalid)
	}
	c = cloneCandidate(c)
	spec := peer.Discovery{Peer: peer.PeerConfig{Host: datatype.DiameterIdentity(c.Host)}, Realm: datatype.DiameterIdentity(c.Realm), ApplicationIDs: []uint32{c.ApplicationID}, ExpiresAt: c.ExpiresAt}
	if p.AllowRealm != nil {
		spec.AllowRealm = func(expected, actual datatype.DiameterIdentity) bool {
			return p.AllowRealm(identityName(string(expected)), identityName(string(actual)))
		}
	}

	addrs, err := orderAndValidateAddresses(c.Addresses, p.OrderAddresses)
	if err != nil {
		return peer.Discovery{}, err
	}
	addrs = slices.DeleteFunc(addrs, func(ip netip.Addr) bool {
		return p.Family == diam.IPv4Only && !ip.Is4() || p.Family == diam.IPv6Only && !ip.Is6()
	})
	if len(addrs) == 0 {
		return peer.Discovery{}, ErrNoService
	}
	// Opaque callback configurations acquire a new identity on every root
	// constructor call. Reuse an immutable endpoint only within this frozen
	// controller profile, revision, transport, host, port and address set.
	previous := make(map[string]diam.Endpoint, len(retained))
	for _, e := range retained {
		previous[endpointKey(e.Endpoint)] = e.Endpoint
	}
	add := func(ips []netip.Addr) error {
		if len(previous) != 0 {
			key := ""
			if len(ips) == 1 {
				key = ips[0].String()
			}
			if old, ok := previous[key]; ok && old.Address().Port == c.Port && (len(ips) == 1 || equalAddressSets(ips, old.Address().RemoteAddrs)) {
				spec.Peer.Endpoints = append(spec.Peer.Endpoints, peer.Endpoint{Endpoint: old})
				return nil
			}
		}
		ep, err := p.endpoint(c.Transport, c.Host, c.Port, ips)
		if err == nil {
			spec.Peer.Endpoints = append(spec.Peer.Endpoints, peer.Endpoint{Endpoint: ep})
		}
		return err
	}
	// RFC 9260 §11.1.1: bootstrap the association with the full address
	// set and a single port before trying the ordered individual literals.
	if (c.Transport == DTLS || c.Transport == SCTP) && p.SCTPMultihome && len(addrs) > 1 {
		if err := add(addrs); err != nil {
			return peer.Discovery{}, err
		}
	}
	for i := range addrs {
		if err := add(addrs[i : i+1]); err != nil {
			return peer.Discovery{}, err
		}
	}
	// All endpoints of this candidate share a transport and security policy.
	ep := spec.Peer.Endpoints[0].Endpoint
	spec.Validate = func(conn diam.Conn, meta *smpeer.Metadata) (time.Time, error) {
		if conn == nil || meta == nil || conn.Closed() {
			return time.Time{}, fmt.Errorf("%w: connection or metadata unavailable", ErrUnauthorized)
		}
		actualHost, hostErr := absolute(string(meta.OriginHost), false)
		actualRealmName, realmErr := absolute(string(meta.OriginRealm), false)
		if hostErr != nil || realmErr != nil || identityName(actualHost) != identityName(c.Host) {
			return time.Time{}, fmt.Errorf("%w: Origin-Host mismatch", ErrUnauthorized)
		}
		actualRealm := identityName(actualRealmName)
		if actualRealm != identityName(c.Realm) && (p.AllowRealm == nil || !p.AllowRealm(c.Realm, actualRealm)) {
			return time.Time{}, fmt.Errorf("%w: Origin-Realm mismatch", ErrUnauthorized)
		}
		supported := c.ApplicationID == 0
		for _, app := range meta.Applications {
			if app == c.ApplicationID || app == ^uint32(0) {
				supported = true
			}
		}
		if !supported {
			return time.Time{}, fmt.Errorf("%w: application mismatch", ErrUnauthorized)
		}

		tc, ok := diam.ConnAs[diam.TransportConn](conn)
		if !ok || tc.Transport() != ep.Transport() {
			return time.Time{}, fmt.Errorf("%w: transport mismatch", ErrUnauthorized)
		}
		lifecycle, tracked := diam.ConnAs[diam.ConnLifecycle](conn)
		var generation uint64
		if tracked {
			generation = lifecycle.Generation()
			if lifecycle.RetirementReason() != 0 {
				return time.Time{}, ErrUnauthorized
			}
		}
		state := tc.Security()
		expires, err := securityDeadline(ep, state, c)
		if err != nil {
			return time.Time{}, err
		}
		if !now().Before(expires) {
			return time.Time{}, ErrExpired
		}
		if p.revision(c.Transport) != revision || conn.Closed() {
			return time.Time{}, ErrUnauthorized
		}
		if err := p.Authorize(cloneCandidate(c), conn, meta.Clone()); err != nil {
			return time.Time{}, fmt.Errorf("%w: %w", ErrUnauthorized, err)
		}
		if p.AuthorizationExpiry != nil {
			expires = earlier(expires, p.AuthorizationExpiry(cloneCandidate(c), conn, meta.Clone()))
		}
		if conn.Closed() || tc.Security().RestartGeneration != state.RestartGeneration ||
			tracked && (lifecycle.Generation() != generation || lifecycle.RetirementReason() != 0) ||
			p.revision(c.Transport) != revision {
			return time.Time{}, fmt.Errorf("%w: connection or credentials changed during authorization", ErrUnauthorized)
		}
		if !now().Before(expires) {
			return time.Time{}, ErrExpired
		}
		return expires, nil
	}
	return spec, nil
}

func cloneCandidate(c Candidate) Candidate {
	c.Names = slices.Clone(c.Names)
	c.Addresses = slices.Clone(c.Addresses)
	return c
}

// RFC 6733 §§5.2, 13.1–13.2: authenticate the candidate, NAPTR owner
// and replacement, and SRV owner and target on the same connection.
// The transport verifies the local credential and peer paths at handshake.
func securityDeadline(ep diam.Endpoint, s diam.SecurityState, c Candidate) (time.Time, error) {
	expires := earlier(c.ExpiresAt, s.ValidUntil)
	if !ep.Transport().IsSecure() {
		if s.Kind != diam.SecurityStatePlaintext(ep.Protection()).Kind {
			return time.Time{}, ErrUnauthorized
		}
		return expires, nil
	}
	kind := diam.SecurityTLS
	if ep.Transport() == diam.DTLSOverSCTP {
		kind = diam.SecurityDTLS
		if s.RestartGeneration != 0 || !s.SCTPAuthActive || s.SCTPAuth != diam.AuthVerified {
			return time.Time{}, ErrUnauthorized
		}
	}
	if s.Kind != kind || !s.HandshakeComplete || s.Resumed || !s.PeerVerified || !s.MutualAuth ||
		!s.LocalCertPresented || s.LocalNotAfter.IsZero() || s.PeerNotAfter.IsZero() || s.ValidUntil.IsZero() {
		return time.Time{}, fmt.Errorf("%w: mutual authentication required", ErrUnauthorized)
	}
	for _, name := range append(slices.Clip(c.Names), c.Host) {
		if err := s.VerifyPeerName(identityName(name)); err != nil {
			return time.Time{}, fmt.Errorf("%w: discovery certificate name %s: %w", ErrUnauthorized, name, err)
		}
	}
	return earlier(expires, earlier(s.LocalNotAfter, s.PeerNotAfter)), nil
}

func orderAndValidateAddresses(raw []netip.Addr, orderFn func([]netip.Addr) []netip.Addr) ([]netip.Addr, error) {
	allowed := make(map[netip.Addr]bool, len(raw))
	clean := make([]netip.Addr, 0, len(raw))
	for _, ip := range raw {
		if !ip.IsValid() || ip.Zone() != "" {
			return nil, fmt.Errorf("%w: invalid address", ErrInvalid)
		}
		u := ip.Unmap()
		if u.IsUnspecified() || u.IsMulticast() {
			return nil, fmt.Errorf("%w: unusable remote address %s", ErrInvalid, u)
		}
		if !allowed[u] {
			allowed[u] = true
			clean = append(clean, u)
		}
	}
	if len(clean) == 0 {
		return nil, fmt.Errorf("%w: empty address set", ErrInvalid)
	}
	if orderFn == nil {
		return clean, nil
	}
	ordered := orderFn(append([]netip.Addr(nil), clean...))
	if len(ordered) == 0 {
		return nil, fmt.Errorf("%w: OrderAddresses returned empty slice", ErrInvalid)
	}
	seen := make(map[netip.Addr]bool, len(ordered))
	out := make([]netip.Addr, 0, len(ordered))
	for _, ip := range ordered {
		if !ip.IsValid() || ip.Zone() != "" {
			return nil, fmt.Errorf("%w: OrderAddresses returned invalid address", ErrInvalid)
		}
		u := ip.Unmap()
		if !allowed[u] {
			return nil, fmt.Errorf("%w: OrderAddresses returned unauthorized address", ErrInvalid)
		}
		if !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	return out, nil
}
