package datatype

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestDiameterURIRejectsUnicodeParameterFolding(t *testing.T) {
	for _, raw := range []string{"aaa://peer;tranſport=sctp", "aaa://peer;protocol=dİameter"} {
		if _, err := DiameterURI(raw).Parse(); err == nil {
			t.Errorf("accepted non-ASCII parameter in %q", raw)
		}
	}
}

func FuzzDiameterURICanonical(f *testing.F) {
	for _, raw := range []string{
		"AAA://Peer.Example.NET.", "aaas://[2001:0DB8::1]:5868;transport=SCTP",
		"aaa://a;transport=udp;protocol=radius", "aaa://peer;tranſport=tcp",
		"aaas://a..", "aaa://[::1%lo]", "aaa://host:65536",
	} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 1024 {
			return
		}
		p, err := DiameterURI(raw).Parse()
		if err != nil {
			return
		}
		for i := range len(raw) {
			if raw[i] >= 128 {
				t.Fatal("non-ASCII DiameterURI")
			}
		}
		host := strings.TrimSuffix(strings.ToLower(p.FQDN), ".")
		if strings.Contains(host, ":") {
			ip, err := netip.ParseAddr(host)
			if err != nil || !ip.Is6() || ip.Zone() != "" {
				t.Fatal("invalid IPv6 literal")
			}
			p.FQDN = ip.String()
			host = "[" + p.FQDN + "]"
		} else {
			if !DiameterIdentity(host).Valid() {
				t.Fatal("invalid canonical DiameterIdentity")
			}
			p.FQDN = host
		}
		scheme := "aaa"
		if p.Secure {
			scheme = "aaas"
		}
		canonical := fmt.Sprintf("%s://%s:%d;transport=%s;protocol=%s", scheme, host, p.Port, p.Transport, p.Protocol)
		again, err := DiameterURI(canonical).Parse()
		if err != nil || *p != *again {
			t.Fatalf("canonical %q did not round-trip: %v", canonical, err)
		}
	})
}
