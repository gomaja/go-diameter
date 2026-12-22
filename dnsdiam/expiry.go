package dnsdiam

import (
	"container/heap"
	"time"
)

// Each live entry owns one indexed deadline. Refreshes and early removals
// never leave stale keys in the heap.
type expiry[K comparable] struct {
	key      K
	expires  time.Time
	sequence uint64
	index    int
}

type expiryHeap[K comparable] []*expiry[K]

func (h expiryHeap[K]) Len() int { return len(h) }
func (h expiryHeap[K]) Less(i, j int) bool {
	if h[i].expires.Equal(h[j].expires) {
		return h[i].sequence < h[j].sequence
	}
	return h[i].expires.Before(h[j].expires)
}
func (h expiryHeap[K]) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}
func (h *expiryHeap[K]) Push(x any) {
	e := x.(*expiry[K])
	e.index = len(*h)
	*h = append(*h, e)
}
func (h *expiryHeap[K]) Pop() any {
	last := len(*h) - 1
	e := (*h)[last]
	(*h)[last] = nil
	*h = (*h)[:last]
	e.index = -1
	return e
}

func (h *expiryHeap[K]) remove(e *expiry[K]) { heap.Remove(h, e.index) }

func (h expiryHeap[K]) due(now time.Time) bool {
	return len(h) != 0 && !now.Before(h[0].expires)
}
