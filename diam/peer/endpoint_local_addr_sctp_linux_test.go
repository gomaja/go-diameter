//go:build linux

package peer

import (
	"errors"
	"net/netip"
	"slices"
	"syscall"
	"testing"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-sctp"
)

func TestEndpointLocalAddrSCTP(t *testing.T) {
	for _, tc := range []struct{ name, local string }{
		{"single", "127.0.0.1:0"},
		{"fixed", "127.0.0.1:0"},
		{"multihomed", "127.0.0.1/127.0.0.2:0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := diam.MultistreamListen("sctp4", "127.0.0.1:0")
			if errors.Is(err, syscall.EPROTONOSUPPORT) || errors.Is(err, syscall.EAFNOSUPPORT) {
				t.Skipf("SCTP unavailable: %v", err)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = l.Close() }()
			if tc.name == "fixed" {
				reserve, err := diam.MultistreamListen("sctp4", tc.local)
				if err != nil {
					t.Fatal(err)
				}
				tc.local = reserve.Addr().String()
				if err := reserve.Close(); err != nil {
					t.Fatal(err)
				}
			}
			want, err := sctp.ResolveAddr("sctp4", tc.local)
			if err != nil {
				t.Fatal(err)
			}
			m := localBindManager(t, nil)
			c := acceptLocalBind(t, m, l, Endpoint{Network: "sctp4", Address: l.Addr().String(), LocalAddr: tc.local})
			cer := read(t, c)
			if cer.Header.CommandCode != diam.CapabilitiesExchange || cer.Header.CommandFlags&diam.RequestFlag == 0 {
				t.Fatalf("expected CER: %v", cer.Header)
			}
			m.mu.RLock()
			var assoc *diam.SCTPConn
			for conn := range m.sessions {
				assoc, _ = conn.Connection().(*diam.SCTPConn)
			}
			m.mu.RUnlock()
			if assoc == nil {
				t.Fatal("missing dialed SCTP association")
			}
			bound, err := assoc.LocalAddrs()
			if err != nil {
				t.Fatal(err)
			}
			if bound.Port == 0 || want.Port != 0 && bound.Port != want.Port || c.RemoteAddr().(*sctp.Addr).Port != bound.Port {
				t.Fatalf("bind %v, association %v, observed source %v", want, bound, c.RemoteAddr())
			}
			// RFC 6733 §5.3.5: advertise every possible SCTP source address.
			avps, err := cer.FindAVPs(avp.HostIPAddress, 0)
			if err != nil {
				t.Fatal(err)
			}
			var advertised []netip.Addr
			for _, a := range avps {
				ip, ok := a.Data.(datatype.Address).IP()
				if !ok {
					t.Fatalf("invalid Host-IP-Address %v", a)
				}
				advertised = append(advertised, ip.Unmap())
			}
			for label, ips := range map[string][]netip.Addr{"association": bound.IPs, "CER": advertised} {
				if len(ips) != len(want.IPs) {
					t.Fatalf("%s addresses %v, want %v", label, ips, want.IPs)
				}
				for _, ip := range want.IPs {
					if !slices.Contains(ips, ip) {
						t.Errorf("%s addresses %v missing %v", label, ips, ip)
					}
				}
			}
		})
	}
}
