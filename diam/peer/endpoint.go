package peer

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/internal/transport"
	"github.com/gomaja/go-sctp"
)

func validateEndpointTLS(e Endpoint) error {
	if e.TLSConfig != nil && transport.IsSCTPNetwork(e.Network) {
		return diam.ErrTLSOverSCTPUnsupported
	}
	return nil
}

// Static and discovered peers validate and snapshot endpoints identically.
func cloneEndpoint(e Endpoint) (Endpoint, error) {
	if err := validateEndpoint(e); err != nil {
		return Endpoint{}, err
	}
	if e.TLSConfig != nil {
		e.TLSConfig = e.TLSConfig.Clone()
	}
	return e, nil
}

func validateEndpoint(e Endpoint) error {
	if err := validateEndpointTLS(e); err != nil {
		return err
	}
	if e.Endpoint.Valid() {
		if e.Address != "" || e.Network != "" || e.LocalAddr != "" || e.TLSConfig != nil || e.SCTPPartialReliability {
			return errors.New("peer: typed endpoint cannot be combined with legacy fields")
		}
		return nil
	}
	if e.Address == "" {
		return errors.New("peer: empty endpoint address")
	}
	switch e.Network {
	case "", "tcp", "tcp4", "tcp6", "sctp", "sctp4", "sctp6":
	default:
		return fmt.Errorf("peer: unsupported network %q", e.Network)
	}
	if _, err := endpointLocalAddr(e); err != nil {
		return fmt.Errorf("peer: invalid local address %q: %w", e.LocalAddr, err)
	}
	return nil
}

func endpointLocalAddr(e Endpoint) (net.Addr, error) {
	if e.LocalAddr == "" {
		return nil, nil
	}
	isSCTP := strings.HasPrefix(e.Network, "sctp")
	if strings.HasSuffix(e.LocalAddr, ":") {
		e.LocalAddr += "0"
	}
	parts := strings.Split(e.LocalAddr, "/")
	if !isSCTP && len(parts) != 1 {
		return nil, errors.New("TCP requires a single local address")
	}

	// RFC 9260 §§11.1.1, 6.4: multihomed addresses share one local port.
	// Check every literal before ResolveAddr so registration never uses DNS.
	last := len(parts) - 1
	host, service, err := net.SplitHostPort(parts[last])
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(service, 10, 16)
	if err != nil {
		return nil, err
	}

	var ip netip.Addr
	seen := make(map[netip.Addr]bool)
	for i, part := range parts {
		literal := host
		if i < last {
			// Earlier elements must be bare hosts, with brackets around IPv6.
			literal, _, err = net.SplitHostPort(part + ":0")
			if err != nil {
				return nil, err
			}
		}
		if len(parts) == 1 && strings.HasPrefix(part, ":") {
			break
		}
		ip, err = netip.ParseAddr(literal)
		if err != nil {
			return nil, err
		}
		zone := ip.Zone()
		ip = ip.Unmap()
		if zone != "" && (!ip.Is6() || !ip.IsLinkLocalUnicast() || strings.ContainsAny(zone, " \t\r\n%")) {
			return nil, errors.New("invalid link-local IPv6 zone")
		}
		if strings.HasSuffix(e.Network, "4") && !ip.Is4() || strings.HasSuffix(e.Network, "6") && !ip.Is6() {
			return nil, fmt.Errorf("%s is incompatible with %s", ip, e.Network)
		}
		if len(parts) > 1 {
			if ip.IsUnspecified() || seen[ip] {
				return nil, fmt.Errorf("wildcard or duplicate address %s in local list", ip)
			}
			seen[ip] = true
		}
	}
	if isSCTP {
		return sctp.ResolveAddr(e.Network, e.LocalAddr)
	}
	if !ip.IsValid() {
		return &net.TCPAddr{Port: int(port)}, nil
	}
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(port))), nil
}

// A peer's strongest configured authentication requirement also applies to
// fallback candidates and inbound connections competing in an election.
type securityLevel uint8

const (
	plainTransport securityLevel = iota
	externalIPsecTransport
	secureTransport
	mutualTransport
)

func (e Endpoint) securityLevel() securityLevel {
	if e.Endpoint.RequiresMutualX509() {
		return mutualTransport
	}
	if e.TLSConfig != nil || e.Endpoint.Transport().IsSecure() {
		return secureTransport
	}
	if e.Endpoint.Valid() && e.Endpoint.Protection() == diam.ExternalIPsec {
		return externalIPsecTransport
	}
	return plainTransport
}

func securityFloor(endpoints []Endpoint) securityLevel {
	var floor securityLevel
	for _, e := range endpoints {
		floor = max(floor, e.securityLevel())
	}
	return floor
}

func (floor securityLevel) allows(s diam.SecurityState) bool {
	switch floor {
	case plainTransport:
		return true
	case externalIPsecTransport:
		return s.Kind == diam.SecurityExternalIPsec || s.SupportsInbandSecurityID(1)
	case secureTransport:
		return s.SupportsInbandSecurityID(1)
	case mutualTransport:
		return s.SupportsInbandSecurityID(1) && s.MutualAuth && s.PeerVerified
	default:
		return false
	}
}

// Keep the verified protection of a live leg on retries, even when the
// originating actor is removed before the next route lookup.
func sessionFloor(s diam.SecurityState) securityLevel {
	switch {
	case mutualTransport.allows(s):
		return mutualTransport
	case secureTransport.allows(s):
		return secureTransport
	case s.Kind == diam.SecurityExternalIPsec:
		return externalIPsecTransport
	default:
		return plainTransport
	}
}
