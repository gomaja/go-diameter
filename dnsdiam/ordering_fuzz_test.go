package dnsdiam

import (
	"encoding/binary"
	"fmt"
	"testing"
	"time"
)

func FuzzNAPTRSRV(f *testing.F) {
	f.Add("AAA+D2T", "S", "", "_diameter._tcp.example.net.", []byte{0, 0, 0, 0, 0, 0, 255, 255})
	f.Add("aaa+ap4:diameter.tls.tcp", "s", "!x!y!", ".", []byte{1, 0, 1, 0})
	f.Add("AAAS+D2S", "A", "", "peer.example.net.", []byte{0, 1, 0, 1, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, tag, flag, regexp, replacement string, weights []byte) {
		if len(tag)+len(flag)+len(regexp)+len(replacement) > 1024 || len(weights) > 512 {
			return
		}
		fake := &fakeResolver{answers: basicAnswers()}
		rr := nap("example.net.", tag, flag, replacement, 60)
		rr.NAPTR.Regexp = regexp
		fake.answers[lookupKey{rr.Name, TypeNAPTR}] = answer(rr)
		d := testDiscoverer(t, fake, nil, func(n int) int { return n - 1 })
		got, err := d.Discover(t.Context(), Request{Realm: "example.net", ApplicationID: 4, Transports: []Transport{TCP, SCTP, TLS, DTLS}})
		if len(got) > 0 && (err != nil || regexp != "" || replacement == ".") {
			t.Fatalf("unexpected NAPTR result %+v, %v", got, err)
		}

		records := make([]Record, len(weights)/4)
		remaining := make(map[*SRV]bool, len(records))
		for i := range records {
			buf := weights[4*i:]
			records[i] = srv("_diameters._tcp.example.net.", "peer.example.net.", 5868, binary.BigEndian.Uint16(buf), binary.BigEndian.Uint16(buf[2:]), 60)
			remaining[records[i].SRV] = true
		}
		s := search{d: d}
		ordered, err := s.orderSRV(records)
		if err != nil || len(ordered) != len(records) {
			t.Fatalf("ordering: %v", err)
		}
		for i, r := range ordered {
			if !remaining[r.SRV] || i > 0 && r.SRV.Priority < ordered[i-1].SRV.Priority {
				t.Fatal("invalid SRV permutation")
			}
			// A draw at the inclusive upper bound must pick a positive
			// weight if there is one left in this priority group.
			if r.SRV.Weight == 0 {
				for other := range remaining {
					if other.Priority == r.SRV.Priority && other.Weight > 0 {
						t.Fatal("zero weight selected on positive upper bound")
					}
				}
			}
			delete(remaining, r.SRV)
		}
	})
}

func FuzzResolverExpiryHeap(f *testing.F) {
	f.Add([]byte{0, 4, 8, 12, 16, 20, 1, 5, 2, 3, 255})
	f.Add([]byte{0, 64, 128, 192, 3, 7, 5, 4, 1, 2})
	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) > 512 {
			return
		}
		now := epoch
		resolver, err := NewResolver(DNSConfig{Servers: []string{"127.0.0.1"}, Now: func() time.Time { return now }, MaxCacheEntries: 4})
		if err != nil {
			t.Fatal(err)
		}
		r := resolver.(*dnsResolver)
		for _, op := range ops {
			k := dnsKey{fmt.Sprintf("%d.example.net.", (op>>2)&7), TypeA}
			exp := now.Add(time.Duration(1+op>>5) * time.Second)
			switch op & 3 {
			case 0:
				r.putNegCacheLocked(k, Answer{NegativeExpiresAt: exp}, exp)
			case 1:
				r.putFailLocked(k, ErrDNS, exp)
			case 2:
				if e := r.cache[k]; e != nil {
					r.removeNegativeLocked(e)
				}
			case 3:
				now = exp
				r.expireFailuresLocked(now)
			}
			if len(r.cache) != r.lru.Len() || len(r.cache) != len(r.negExpiryHeap) || len(r.failCache) != len(r.failExpiryHeap) ||
				len(r.cache) > r.maxCache || len(r.failCache) > r.maxCache {
				t.Fatal("cache size or heap membership diverged")
			}
			for _, h := range []expiryHeap[dnsKey]{r.negExpiryHeap, r.failExpiryHeap} {
				for i, e := range h {
					if e.index != i || i > 0 && h.Less(i, (i-1)/2) {
						t.Fatal("invalid heap index or order")
					}
				}
			}
			for _, e := range r.negExpiryHeap {
				elem := r.cache[e.key]
				if elem == nil || &elem.Value.(*dnsCacheEntry).expiry != e || r.failCache[e.key] != nil {
					t.Fatal("stale negative entry")
				}
			}
			for _, e := range r.failExpiryHeap {
				if failure := r.failCache[e.key]; failure == nil || &failure.expiry != e || !e.expires.After(now) {
					t.Fatal("stale failure entry")
				}
			}
		}
	})
}
