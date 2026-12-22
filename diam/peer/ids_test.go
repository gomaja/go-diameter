package peer

import (
	"sync"
	"testing"

	"github.com/gomaja/go-diameter/diam"
)

func TestEndToEndAllocatorPrefixCounterWrap(t *testing.T) {
	a := diam.NewEndToEndAllocatorFromState(0xabcffffd)
	for _, want := range []uint32{0xabcffffe, 0xabcfffff, 0xabd00000} {
		if got := a.Next(); got != want {
			t.Fatalf("got %08x want %08x", got, want)
		}
	}
}

func TestEndToEndAllocatorConcurrentUnique(t *testing.T) {
	a, _, _ := outboundTestManager(t)
	b, _, _ := outboundTestManager(t)
	managers := []*Manager{a, b}
	const workers, count = 16, 4096
	ids := make(chan uint32, workers*count)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			for range count {
				id, err := managers[i%len(managers)].nextEndToEndID(t.Context(), 0, nil, nil)
				if err != nil {
					t.Error(err)
					return
				}
				ids <- id
			}
		})
	}
	wg.Wait()
	close(ids)
	seen := make(map[uint32]bool)
	for id := range ids {
		if seen[id] {
			t.Fatalf("duplicate %08x", id)
		}
		seen[id] = true
	}
	if len(seen) != workers*count {
		t.Fatalf("got %d IDs", len(seen))
	}
}
