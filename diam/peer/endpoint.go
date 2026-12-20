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
