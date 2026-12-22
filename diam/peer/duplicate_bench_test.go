package peer

import (
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
)

// Keep the cache near its target occupancy. Recycle a batch at a time
// outside the timed region so each iteration measures one operation.
func BenchmarkDuplicate(b *testing.B) {
	for _, n := range []int{16384, 100000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			for _, op := range []string{"Stats", "Admission", "Completion", "Expiry"} {
				b.Run(op, func(b *testing.B) { benchmarkDuplicate(b, n, op) })
			}
		})
	}
}

func benchmarkDuplicate(b *testing.B, n int, op string) {
	now := time.Now()
	d := &duplicateSuppressor{
		cfg:     DuplicateSuppressionConfig{MaxEntries: n, TTL: time.Minute},
		entries: make(map[duplicateKey]*duplicateEntry, n),
		expiry:  make(expiryHeap, 0, n),
	}
	m := &Manager{duplicates: d}
	newLeader := func(id uint32) *duplicateEntry {
		e := &duplicateEntry{key: duplicateKey{duplicateClient, id}, heapIdx: -1, ready: make(chan struct{})}
		d.insert(e)
		return e
	}
	for id := range uint32(n) {
		d.complete(newLeader(id), nil, now)
	}
	b.ReportAllocs()
	if op == "Stats" {
		for b.Loop() {
			m.Stats()
		}
		return
	}

	var header diam.Header
	const batch = 1024
	var slots [batch]*duplicateEntry
	i := batch
	for b.Loop() {
		if i == batch {
			b.StopTimer()
			for j, e := range slots {
				switch op {
				case "Admission":
					if e != nil {
						d.complete(e, nil, now)
					}
					slots[j] = d.expiry[0]
					d.removeExpired(slots[j])
				case "Completion":
					// Reuse the newest leaf to isolate heap publication.
					last := d.expiry[len(d.expiry)-1]
					d.removeExpired(last)
					slots[j] = newLeader(last.key.end)
				case "Expiry":
					if e != nil {
						d.complete(newLeader(e.key.end), nil, now)
					}
				}
			}
			i = 0
			b.StartTimer()
		}
		switch op {
		case "Admission":
			d.mu.Lock()
			slots[i], _ = d.lookupOrInsert(slots[i].key, duplicateScope{}, &header, [sha256.Size]byte{}, d.logicalNow(now))
			d.mu.Unlock()
		case "Completion":
			d.complete(slots[i], nil, now)
		case "Expiry":
			d.mu.Lock()
			slots[i] = d.expiry[0]
			d.removeExpired(slots[i])
			d.mu.Unlock()
		}
		i++
	}
}
