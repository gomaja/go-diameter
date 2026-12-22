package peer

import (
	"errors"
	"fmt"
	"slices"

	"github.com/gomaja/go-diameter/diam/datatype"
)

// DefaultRealm marks an application's default route (RFC 6733 §2.7,
// Verified Erratum 3806). Its ordered peers are considered only when no
// static or discovered entry matches the destination realm and application.
// It is a configuration marker, never a Destination-Realm AVP value.
const DefaultRealm datatype.DiameterIdentity = "*"

// Route maps a Destination-Realm or DefaultRealm and an exact header
// Application-Id to ordered peers. An exact route with no peers reserves
// that key against default fallback until SetRoutes omits the entry.
type Route struct {
	Realm         datatype.DiameterIdentity
	ApplicationID uint32
	PeerHosts     []datatype.DiameterIdentity
}

type routeKey struct {
	realm string
	app   uint32
}
type routeTable struct{ entries map[routeKey][]string }

// SetRoutes validates a complete replacement and publishes it as one snapshot.
// RFC 6733 §2.7, Verified Erratum 3806: route entries name peers present in
// the peer table. Specific realms match exactly after DNS ASCII case folding.
func (m *Manager) SetRoutes(routes []Route) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closing {
		return errors.New("peer: manager closed")
	}
	next := &routeTable{entries: make(map[routeKey][]string, len(routes))}
	for _, r := range routes {
		realm := identity(r.Realm)
		if r.Realm == DefaultRealm {
			realm = ""
		} else if !r.Realm.Valid() {
			return fmt.Errorf("peer: invalid route realm %q", r.Realm)
		}
		key := routeKey{realm: realm, app: r.ApplicationID}
		if _, exists := next.entries[key]; exists {
			return fmt.Errorf("peer: duplicate route for %s/%d", r.Realm, r.ApplicationID)
		}
		if realm == "" && len(r.PeerHosts) == 0 {
			return fmt.Errorf("peer: route %s/%d has no peers", r.Realm, r.ApplicationID)
		}
		seen := make(map[string]bool, len(r.PeerHosts))
		var peers []string
		for _, host := range r.PeerHosts {
			name := identity(host)
			if name == "" || seen[name] {
				return fmt.Errorf("peer: empty or duplicate route peer %q", host)
			}
			if a := m.peers[name]; a == nil {
				return fmt.Errorf("peer: unknown route peer %q: %w", host, ErrPeerNotFound)
			} else if a.retiring.Load() {
				return fmt.Errorf("%w: %s", ErrPeerRemoving, host)
			}
			seen[name] = true
			peers = append(peers, name)
		}
		next.entries[key] = peers
	}
	m.routes.Store(next)
	return nil
}

// without preserves the published snapshot and the order of the surviving
// peers (RFC 6733 §2.7, Verified Erratum 3806).
func (t *routeTable) without(host string) *routeTable {
	next := &routeTable{entries: make(map[routeKey][]string, len(t.entries))}
	for key, peers := range t.entries {
		if i := slices.Index(peers, host); i >= 0 {
			peers = slices.Delete(slices.Clone(peers), i, i+1)
		}
		if len(peers) > 0 {
			next.entries[key] = peers
		} else if key.realm != "" {
			next.entries[key] = nil
		}
	}
	return next
}

// HasExactRoute reports a static reservation or tracked discovery entry,
// regardless of current peer eligibility. Expired entries shadow the default
// until withdrawn by the discovery actor.
func (m *Manager) HasExactRoute(realm datatype.DiameterIdentity, appID uint32) bool {
	if realm == "" || realm == DefaultRealm {
		return false
	}
	key := routeKey{identity(realm), appID}
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.routes.Load().entries[key]
	return ok || len(m.dynamicRoutes[key]) != 0
}
