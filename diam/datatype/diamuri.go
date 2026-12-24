// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package datatype

import (
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

// DiameterURI data type.
type DiameterURI OctetString

// ParsedDiameterURI holds the components of a DiameterURI as defined in RFC 6733 §4.3.1
// (with Verified Erratum 3997 setting the default secure port to 5868).
type ParsedDiameterURI struct {
	Secure    bool   // true for "aaas://" scheme, false for "aaa://"
	FQDN      string // hostname (or bracketed IPv6 literal without brackets)
	Port      uint16 // default 3868 (aaa) or 5868 (aaas)
	Transport string // "tcp", "sctp", or "udp"; default "tcp"
	Protocol  string // "diameter", "radius", or "tacacs+"; default "diameter"
}

// Parse parses the DiameterURI per RFC 6733 §4.3.1 ABNF (Verified Erratum 3997):
//
//	"aaa://" FQDN [ ":" port ] [ ";transport=" transport ] [ ";protocol=" protocol ]
//	"aaas://" FQDN [ ":" port ] [ ";transport=" transport ] [ ";protocol=" protocol ]
//
// As an operational extension, bracketed IPv6 literals ([addr] or [addr]:port)
// are also accepted in the host component. Parameters must appear in ABNF order
// with valid transport ("tcp", "sctp", "udp") and protocol ("diameter", "radius",
// "tacacs+") values, and the entire input must be consumed.
func (s DiameterURI) Parse() (*ParsedDiameterURI, error) {
	raw := string(s)
	p := &ParsedDiameterURI{Transport: "tcp", Protocol: "diameter"}
	switch {
	case len(raw) > 7 && strings.EqualFold(raw[:7], "aaas://"):
		p.Secure = true
		p.Port = 5868
		raw = raw[7:]
	case len(raw) > 6 && strings.EqualFold(raw[:6], "aaa://"):
		p.Port = 3868
		raw = raw[6:]
	default:
		return nil, fmt.Errorf("diamuri: invalid scheme in %q", string(s))
	}

	authority, params, hasParams := strings.Cut(raw, ";")
	if hasParams {
		if err := parseDiameterURIParams(params, string(s), p); err != nil {
			return nil, err
		}
	}
	if err := parseDiameterURIAuthority(authority, string(s), p); err != nil {
		return nil, err
	}
	// RFC 6733 §4.3.1: UDP transport applies only to RADIUS and TACACS+,
	// never to Diameter (which requires TCP or SCTP per §2.1).
	if p.Protocol == "diameter" && p.Transport == "udp" {
		return nil, fmt.Errorf("diamuri: udp transport is not permitted for diameter protocol in %q", string(s))
	}
	return p, nil
}

func parseDiameterURIParams(params, full string, p *ParsedDiameterURI) error {
	// RFC 6733 §4.3.1 and RFC 5234 §2.3 use case-insensitive ASCII
	// literals. Unicode case folding can turn non-ASCII text into a match.
	for i := range len(params) {
		if params[i] >= 128 {
			return fmt.Errorf("diamuri: non-ASCII parameter in %q", full)
		}
	}
	seenTransport := false
	seenProtocol := false
	for rest := params; ; {
		part, more, hasMore := strings.Cut(rest, ";")
		key, val, ok := strings.Cut(part, "=")
		if !ok || val == "" {
			return fmt.Errorf("diamuri: malformed parameter %q in %q", part, full)
		}
		switch {
		case strings.EqualFold(key, "transport"):
			if seenTransport || seenProtocol {
				return fmt.Errorf("diamuri: unexpected transport parameter in %q", full)
			}
			v := strings.ToLower(val)
			switch v {
			case "tcp", "sctp", "udp":
				p.Transport = v
			default:
				return fmt.Errorf("diamuri: unsupported transport %q in %q", val, full)
			}
			seenTransport = true
		case strings.EqualFold(key, "protocol"):
			if seenProtocol {
				return fmt.Errorf("diamuri: duplicate protocol parameter in %q", full)
			}
			v := strings.ToLower(val)
			switch v {
			case "diameter", "radius", "tacacs+":
				p.Protocol = v
			default:
				return fmt.Errorf("diamuri: unsupported protocol %q in %q", val, full)
			}
			seenProtocol = true
		default:
			return fmt.Errorf("diamuri: unsupported parameter %q in %q", key, full)
		}
		if !hasMore {
			return nil
		}
		rest = more
	}
}

func parseDiameterURIAuthority(authority, full string, p *ParsedDiameterURI) error {
	if authority == "" {
		return fmt.Errorf("diamuri: missing FQDN in %q", full)
	}
	var portStr string
	var hasPort bool
	if authority[0] == '[' {
		end := strings.IndexByte(authority, ']')
		if end <= 1 {
			return fmt.Errorf("diamuri: invalid bracketed host in %q", full)
		}
		host := authority[1:end]
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is6() || ip.Zone() != "" {
			return fmt.Errorf("diamuri: invalid IPv6 host %q in %q", host, full)
		}
		p.FQDN = host
		rest := authority[end+1:]
		if rest != "" {
			if rest[0] != ':' {
				return fmt.Errorf("diamuri: unexpected trailing characters %q in %q", rest, full)
			}
			portStr = rest[1:]
			hasPort = true
		}
	} else {
		host := authority
		if i := strings.IndexByte(authority, ':'); i >= 0 {
			host = authority[:i]
			portStr = authority[i+1:]
			hasPort = true
		}
		if !DiameterIdentity(host).Valid() {
			return fmt.Errorf("diamuri: invalid FQDN %q in %q", host, full)
		}
		p.FQDN = host
	}
	if hasPort {
		if portStr == "" || strings.ContainsFunc(portStr, func(r rune) bool { return r < '0' || r > '9' }) {
			return fmt.Errorf("diamuri: invalid port %q in %q", portStr, full)
		}
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || port == 0 {
			return fmt.Errorf("diamuri: invalid port %q in %q", portStr, full)
		}
		p.Port = uint16(port)
	}
	return nil
}

// DecodeDiameterURI decodes a DiameterURI from byte array.
func DecodeDiameterURI(b []byte) (Type, error) {
	return DiameterURI(b), nil
}

// Serialize implements the Type interface.
func (s DiameterURI) Serialize() []byte {
	return OctetString(s).Serialize()
}

// SerializeTo implements SerializerTo.
func (s DiameterURI) SerializeTo(b []byte) (int, error) {
	if len(b) < len(s) {
		return 0, io.ErrShortBuffer
	}
	return copy(b, s), nil
}

// Len implements the Type interface.
func (s DiameterURI) Len() int {
	return len(s)
}

// Padding implements the Type interface.
func (s DiameterURI) Padding() int {
	l := len(s)
	return pad4(l) - l
}

// Type implements the Type interface.
func (s DiameterURI) Type() TypeID {
	return DiameterURIType
}

// String implements the Type interface.
func (s DiameterURI) String() string {
	return fmt.Sprintf("DiameterURI{%s},Padding:%d", string(s), s.Padding())
}
