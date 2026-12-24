package dnsdiam

import (
	"testing"
	"time"
)

func BenchmarkDiscover(b *testing.B) {
	f := &fakeResolver{answers: basicAnswers()}
	d, err := New(Config{Resolver: f, Now: func() time.Time { return epoch }})
	if err != nil {
		b.Fatal(err)
	}
	req := Request{Realm: "Example.NET.", ApplicationID: 4}
	for b.Loop() {
		f.queries = f.queries[:0]
		if candidates, err := d.Discover(b.Context(), req); err != nil || len(candidates) != 1 {
			b.Fatalf("discovery returned %d candidates, %v", len(candidates), err)
		}
	}
}

func BenchmarkOrderSRV(b *testing.B) {
	d, err := New(Config{Resolver: &fakeResolver{}, RandIntn: func(n int) int { return n / 2 }})
	if err != nil {
		b.Fatal(err)
	}
	s := search{d: d}
	records := make([]Record, 64)
	for i := range records {
		records[i] = srv("_diameters._tcp.example.net.", "peer.example.net.", 5868, uint16(i%2), uint16(i%5), 60)
	}
	for b.Loop() {
		if _, err := s.orderSRV(records); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkNegativeHit(b *testing.B) {
	resolver, err := NewResolver(DNSConfig{Servers: []string{"127.0.0.1"}, Now: func() time.Time { return epoch }})
	if err != nil {
		b.Fatal(err)
	}
	r := resolver.(*dnsResolver)
	key := dnsKey{"peer.example.net.", TypeAAAA}
	r.putNegCacheLocked(key, Answer{ReceivedAt: epoch}, epoch.Add(time.Minute))
	for b.Loop() {
		if _, err := r.Lookup(b.Context(), key.name, key.rrtype); err != nil {
			b.Fatal(err)
		}
	}
}
