package dnsdiam

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	dns "codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"
)

func TestDiscoveryServiceAliasesAndOrder(t *testing.T) {
	for tag, want := range map[string]Transport{
		"AAA+D2T": TCP, "AaA+D2s": SCTP, "aaas+D2T": TLS, "AAAS+D2S": DTLS,
		"aaa:diameter.tcp": TCP, "aaa:diameter.sctp": SCTP,
		"aaa:diameter.tls.tcp": TLS, "aaa:diameter.dtls.sctp": DTLS,
	} {
		t.Run(tag, func(t *testing.T) {
			f := &fakeResolver{answers: basicAnswers()}
			key := lookupKey{"example.net.", TypeNAPTR}
			records := []Record{
				nap(key.name, tag, "A", "Peer.Example.NET", 60),
				nap(key.name, tag, "a", "peer.example.net.", 60),
				nap(key.name, tag, "A", "PEER.example.net.", 60),
			}
			records[0].NAPTR.Order = 20
			records[1].NAPTR.Preference = 10
			f.answers[key] = answer(records...)
			d := testDiscoverer(t, f, nil, nil)
			req := Request{Realm: "Example.Net.", ApplicationID: 4, Transports: []Transport{TLS, DTLS, TCP, SCTP}}
			got, err := d.Discover(t.Context(), req)
			if err != nil || len(got) != 3 || got[0].Preference != 0 || got[1].Preference != 10 || got[2].Order != 20 {
				t.Fatalf("order = %+v, %v", got, err)
			}
			for _, c := range got {
				if c.Transport != want || c.Host != "peer.example.net" || c.Port != defaultPort(want) {
					t.Fatalf("unexpected candidate %+v", c)
				}
			}
			f.answers[key] = answer(records[0], nap(key.name, "aaa+ap9", "a", "peer.example.net.", 60))
			if _, err := d.Discover(t.Context(), req); !errors.Is(err, ErrNoService) {
				t.Fatalf("ignored application restriction: %v", err)
			}
		})
	}
}

func TestDiscoveryRejectsNonASCIIService(t *testing.T) {
	f := &fakeResolver{answers: basicAnswers()}
	f.answers[lookupKey{"example.net.", TypeNAPTR}] = answer(nap("example.net.", "aaa:dİameter.tls.tcp", "a", "peer.example.net.", 60))
	if _, err := testDiscoverer(t, f, nil, nil).Discover(t.Context(), Request{Realm: "example.net"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("non-ASCII service: %v", err)
	}
}

func TestDiscoveryInlineCNAME(t *testing.T) {
	f := &fakeResolver{answers: basicAnswers()}
	key := lookupKey{"example.net.", TypeNAPTR}
	alias := Record{Name: key.name, Type: TypeCNAME, TTL: 3, CNAME: "DNS.Example.Net."}
	f.answers[key] = answer(nap("dns.example.net.", "aaa", "a", "peer.example.net.", 60), alias)
	d := testDiscoverer(t, f, nil, nil)
	got, err := d.Discover(t.Context(), Request{Realm: key.name})
	if err != nil || len(got) != 1 || got[0].TTL != 3*time.Second || len(f.queries) != 3 || !slices.Contains(got[0].Names, "dns.example.net") {
		t.Fatalf("inline answer %+v, queries %v, %v", got, f.queries, err)
	}
	f.answers[key] = answer(alias, Record{Name: alias.CNAME, Type: TypeCNAME, TTL: 10, CNAME: key.name})
	if _, err := d.Discover(t.Context(), Request{Realm: key.name}); !errors.Is(err, ErrLimit) {
		t.Fatalf("inline cycle: %v", err)
	}
}

func TestDiscoverySRVAdditional(t *testing.T) {
	for _, authenticated := range []bool{false, true} {
		var queries atomic.Int32
		addr := authoritative(t, func(q *dns.Msg, _ string) *dns.Msg {
			queries.Add(1)
			r := reply(q)
			r.AuthenticatedData = true
			h := dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 60}
			switch dns.RRToType(q.Question[0]) {
			case dns.TypeSRV:
				r.Answer = []dns.RR{&dns.SRV{Hdr: h, SRV: rdata.SRV{Port: 5868, Target: "Peer.Example.Net."}}}
				h.Name, h.TTL = "peer.example.net.", 4
				r.Extra = []dns.RR{&dns.AAAA{Hdr: h, AAAA: rdata.AAAA{Addr: netip.MustParseAddr("2001:db8::1")}}}
				h.Name = "other.example.net."
				r.Extra = append(r.Extra, &dns.A{Hdr: h, A: rdata.A{Addr: netip.MustParseAddr("192.0.2.99")}})
			case dns.TypeA:
				r.Answer = []dns.RR{&dns.A{Hdr: h, A: rdata.A{Addr: netip.MustParseAddr("192.0.2.1")}}}
			case dns.TypeAAAA:
				r.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: rdata.AAAA{Addr: netip.MustParseAddr("2001:db8::2")}}}
			}
			return r
		})
		now := func() time.Time { return epoch }
		d, err := New(Config{Now: now, Resolver: adapter(t, addr, DNSConfig{TrustAD: authenticated, Now: now})})
		if err != nil {
			t.Fatal(err)
		}
		got, err := d.Discover(t.Context(), Request{Realm: "example.net", RequireAuthenticated: authenticated})
		want, ttl, count := "2001:db8::1", 4*time.Second, int32(3)
		if authenticated {
			want, ttl, count = "2001:db8::2", time.Minute, 4
		}
		if err != nil || len(got) != 1 || got[0].TTL != ttl || queries.Load() != count ||
			!slices.Equal(got[0].Addresses, []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr(want)}) {
			t.Fatalf("authenticated=%t: %+v, queries=%d, %v", authenticated, got, queries.Load(), err)
		}
	}
}

func TestResolverZeroSOAOverridesPositiveTTL(t *testing.T) {
	r := &dnsResolver{now: func() time.Time { return epoch }}
	for _, ttl := range []uint32{0, 1 << 31} {
		m := &dns.Msg{}
		m.Authoritative = true
		for _, v := range []uint32{60, ttl, 120} {
			m.Ns = append(m.Ns, &dns.SOA{Hdr: dns.Header{Name: "example.net.", Class: dns.ClassINET, TTL: v}, SOA: rdata.SOA{Minttl: 30}})
		}
		a, err := r.convert(m, TypeA)
		if err != nil || a.NegativeExpiresAt.After(epoch) {
			t.Fatalf("cached mixed TTLs until %v: %v", a.NegativeExpiresAt, err)
		}
	}
}

func TestTLSReferenceRootDot(t *testing.T) {
	_, client := fixtureTLS(t, []string{"peer.example.net"})
	p := Policy{TLS: clientProfile(client), Authorize: authorizeFixture}
	p.TLS.X509.ReferenceName = "PEER.Example.NET."
	frozen, err := p.freeze()
	if err != nil {
		t.Fatal(err)
	}
	ips := []netip.Addr{netip.MustParseAddr("2001:db8::1")}
	ep, err := frozen.endpoint(TLS, "peer.example.net", 5868, ips)
	if err != nil || ep.Address().ReferenceName != "peer.example.net" || ep.Address().Host != "2001:db8::1" {
		t.Fatalf("endpoint %v, %v", ep.Address(), err)
	}
	if _, err := frozen.endpoint(TLS, "other.example.net", 5868, ips); err == nil {
		t.Fatal("accepted conflicting TLS reference")
	}
}

func TestResolverCanceledLastWaiterReleasesSlot(t *testing.T) {
	started := make(chan struct{}, 1)
	addr := authoritative(t, func(*dns.Msg, string) *dns.Msg { started <- struct{}{}; return nil })
	r := adapter(t, addr, DNSConfig{MaxInFlight: 1}).(*dnsResolver)
	for range 10 {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { _, err := r.Lookup(ctx, "peer.example.net", TypeA); done <- err }()
		select {
		case <-started:
		case <-time.After(time.Second):
			cancel()
			t.Fatal("exchange did not start")
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("lookup returned %v", err)
		}
		r.mu.Lock()
		n := len(r.inFlight) + len(r.failCache)
		r.mu.Unlock()
		if n != 0 {
			t.Fatalf("%d slots retained", n)
		}
	}
}

func TestSRVWeightBoundaryAndWithdrawal(t *testing.T) {
	records := make([]Record, maxDNSRecords)
	for i := range records {
		records[i] = srv("_diameter._tcp.example.net.", "peer.example.net.", 3868, 0, 65535, 60)
	}
	draws := 0
	d := testDiscoverer(t, &fakeResolver{}, nil, func(n int) int {
		if n != (len(records)-draws)*65535+1 {
			t.Fatalf("draw %d bound %d", draws, n)
		}
		draws++
		return n - 1
	})
	s := search{d: d}
	got, err := s.orderSRV(records)
	if err != nil || len(got) != len(records) || got[0].SRV != records[len(records)-1].SRV {
		t.Fatalf("maximum weights: %v", err)
	}
	if _, err := s.orderSRV(append(records, records[0])); !errors.Is(err, ErrLimit) {
		t.Fatalf("oversized group: %v", err)
	}
	records[len(records)-1].SRV.Target = "."
	if _, err := s.orderSRV(records); !errors.Is(err, ErrNoService) {
		t.Fatalf("withdrawn group: %v", err)
	}
}

func TestControllerCloseJoinsCoalescedLookups(t *testing.T) {
	addr := authoritative(t, func(*dns.Msg, string) *dns.Msg { return nil })
	r := adapter(t, addr, DNSConfig{Timeout: 10 * time.Second}).(*dnsResolver)
	d, err := New(Config{Resolver: r})
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewController(d, controllerManager(t, time.Now, nil, nil), Policy{External: developmentProtection(), Authorize: authorizeFixture})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	const callers = 8
	done := make(chan error, callers)
	for i := range callers {
		go func() { done <- c.Watch(t.Context(), Request{Realm: "example.net", ApplicationID: uint32(i + 1)}) }()
	}
	controllerAwait(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		f := r.inFlight[dnsKey{"example.net.", TypeNAPTR}]
		return f != nil && f.waiters == callers
	})
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	for range callers {
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("watch: %v", err)
			}
		case <-ctx.Done():
			t.Fatal("watch did not exit")
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.inFlight)+len(r.failCache)+len(c.keyGates)+len(c.hostGates)+len(c.concSem) != 0 {
		t.Fatal("controller or resolver retained work after shutdown")
	}
}

// Absence that may not be cached still permits the SRV fallback, whose records
// carry their own lifetimes (RFC 6733 §5.2 step 3, RFC 8767 §4).
func TestDiscoveryZeroNegativeTTLKeepsSRVLifetime(t *testing.T) {
	f := &fakeResolver{answers: map[lookupKey]Answer{
		{"example.net.", TypeNAPTR}:              {ReceivedAt: epoch, NegativeExpiresAt: epoch},
		{"_diameter._tcp.example.net.", TypeSRV}: answer(srv("_diameter._tcp.example.net.", "peer.example.net.", 3868, 0, 0, 300)),
		{"peer.example.net.", TypeA}:             answer(address("peer.example.net.", "192.0.2.1", 300)),
	}}
	got, err := testDiscoverer(t, f, nil, nil).Discover(t.Context(), Request{Realm: "example.net", Transports: []Transport{TCP}})
	if err != nil || len(got) != 1 || got[0].TTL != 5*time.Minute {
		t.Fatalf("candidates %+v, %v", got, err)
	}
}

// Additional data only saves a lookup, so an unusable hint must not remove the
// SRV answer (RFC 2782, Usage rules).
func TestDiscoverySRVUnusableHint(t *testing.T) {
	f := &fakeResolver{answers: map[lookupKey]Answer{
		{"_diameter._tcp.example.net.", TypeSRV}: answer(
			srv("_diameter._tcp.example.net.", "peer.example.net.", 3868, 0, 0, 300),
			address("bad-.example.net.", "192.0.2.9", 300)),
		{"peer.example.net.", TypeA}: answer(address("peer.example.net.", "192.0.2.1", 300)),
	}}
	got, err := testDiscoverer(t, f, nil, nil).Discover(t.Context(), Request{Realm: "example.net", Transports: []Transport{TCP}})
	if err != nil || len(got) != 1 || got[0].Host != "peer.example.net" {
		t.Fatalf("candidates %+v, %v", got, err)
	}
}
