package diam_test

import (
	"bytes"
	"errors"
	"math"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/dict"
)

func TestHopByHopAllocatorReserveReleaseAndInUse(t *testing.T) {
	alloc := diam.NewHopByHopAllocatorWithSeed(math.MaxUint32 - 1)
	live := map[uint32]bool{math.MaxUint32: true}
	inUse := func(id uint32) bool { return live[id] }

	id1, err := alloc.Reserve(inUse)
	if err != nil || id1 != math.MaxUint32-1 {
		t.Fatalf("first Reserve = (%#x, %v), want (%#x, nil)", id1, err, uint32(math.MaxUint32-1))
	}
	// Should skip math.MaxUint32 (reported inUse) and wrap cleanly to 0.
	id2, err := alloc.Reserve(inUse)
	if err != nil || id2 != 0 {
		t.Fatalf("second Reserve = (%#x, %v), want (0, nil)", id2, err)
	}
	id3, err := alloc.Reserve(inUse)
	if err != nil || id3 != 1 {
		t.Fatalf("third Reserve = (%#x, %v), want (1, nil)", id3, err)
	}
	if alloc.Len() != 3 {
		t.Fatalf("Len() = %d, want 3", alloc.Len())
	}
	alloc.Release(id2)
	if alloc.Len() != 2 {
		t.Fatalf("Len() after Release = %d, want 2", alloc.Len())
	}
	// Release is idempotent.
	alloc.Release(id2)
	if alloc.Len() != 2 {
		t.Fatalf("Len() after duplicate Release = %d, want 2", alloc.Len())
	}
}

func TestHopByHopAllocatorExhausted(t *testing.T) {
	alloc := diam.NewHopByHopAllocatorWithSeed(42)
	_, err := alloc.Reserve(func(uint32) bool { return true })
	if !errors.Is(err, diam.ErrHopByHopExhausted) {
		t.Fatalf("Reserve(all inUse) = %v, want ErrHopByHopExhausted", err)
	}
}

func TestHopByHopAllocatorConcurrentUniqueness(t *testing.T) {
	alloc := diam.NewHopByHopAllocator()
	const goroutines = 16
	const perGoroutine = 256
	seen := make(chan uint32, goroutines*perGoroutine)
	var wg sync.WaitGroup
	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range perGoroutine {
				id, err := alloc.Reserve(nil)
				if err != nil {
					t.Errorf("Reserve failed: %v", err)
					return
				}
				seen <- id
			}
		}()
	}
	wg.Wait()
	close(seen)
	unique := make(map[uint32]struct{}, goroutines*perGoroutine)
	for id := range seen {
		if _, dup := unique[id]; dup {
			t.Fatalf("duplicate Hop-by-Hop ID %#x allocated concurrently", id)
		}
		unique[id] = struct{}{}
		alloc.Release(id)
	}
	if alloc.Len() != 0 {
		t.Fatalf("Len() after releasing all = %d, want 0", alloc.Len())
	}
}

func TestEndToEndAllocatorRFC6733FormatAndRollover(t *testing.T) {
	ts := time.Unix(0x12345678, 0)
	// Start right below the 20-bit low-counter rollover boundary.
	alloc := diam.NewEndToEndAllocatorAt(ts, 0x000ffffe)
	wantHigh := uint32(ts.Unix()&0xfff) << 20
	id1 := alloc.Next()
	if id1 != (wantHigh | 0x000fffff) {
		t.Fatalf("id1 = %#08x, want %#08x", id1, wantHigh|0x000fffff)
	}
	id2 := alloc.Next()
	wantNextHigh := ((uint32(ts.Unix()) + 1) & 0xfff) << 20
	if id2 != wantNextHigh {
		t.Fatalf("id2 = %#08x, want %#08x", id2, wantNextHigh)
	}
	// Concurrent NextEndToEndID produces unique values without races.
	const total = 1024
	ids := make(chan uint32, total)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range total / 8 {
				ids <- diam.NextEndToEndID()
			}
		}()
	}
	wg.Wait()
	close(ids)
	seen := make(map[uint32]struct{}, total)
	for id := range ids {
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate End-to-End ID %#08x", id)
		}
		seen[id] = struct{}{}
	}
	// NewMessage with endtoend == 0 uses NextEndToEndID.
	m1 := diam.NewMessage(diam.DeviceWatchdog, diam.RequestFlag, 0, 1, 0, dict.Default)
	m2 := diam.NewMessage(diam.DeviceWatchdog, diam.RequestFlag, 0, 2, 0, dict.Default)
	if m1.Header.EndToEndID == m2.Header.EndToEndID {
		t.Fatalf("NewMessage reused EndToEndID %#08x", m1.Header.EndToEndID)
	}
}

func TestEndToEndAllocatorRestartCarryAndDurableState(t *testing.T) {
	// Demonstrate the RFC 6733 §3 timestamp/random carry boundary: when the
	// random low 20-bit seed starts at 0xfffff, carry enters the 12-bit
	// timestamp field on the first increment and can overlap a subsequent
	// restart seeded at 0 in the next second.
	procA := diam.NewEndToEndAllocatorAt(time.Unix(100, 0), 0xfffff)
	a1 := procA.Next() // (101 << 20) | 0 = 105906176
	a2 := procA.Next() // (101 << 20) | 1 = 105906177
	procBUnpersisted := diam.NewEndToEndAllocatorAt(time.Unix(101, 0), 0)
	b1 := procBUnpersisted.Next() // (101 << 20) | 1 = 105906177 (collision without persistence)
	if a1 != 105906176 || a2 != 105906177 || b1 != a2 {
		t.Fatalf("carry overlap regression mismatch: a1=%d a2=%d b1=%d", a1, a2, b1)
	}

	// Resuming from a State() watermark durably persisted ahead of external
	// wire visibility preserves strict monotonic uniqueness across restarts.
	saved := procA.State()
	procBDurable := diam.NewEndToEndAllocatorFromState(saved)
	d1 := procBDurable.Next()
	if d1 != a2+1 {
		t.Fatalf("durable resumed ID = %d, want %d", d1, a2+1)
	}
}

func TestPendingRequestsAtomicHopByHopUniqueness(t *testing.T) {
	p := &diam.PendingRequests{}

	// 1. Reserve a control Hop-by-Hop ID; verify HasHopByHop reports busy and
	//    subsequent ReserveHopByHop skips it.
	ctrlHop, err := p.ReserveControlHopByHop()
	if err != nil {
		t.Fatal(err)
	}
	if !p.HasHopByHop(ctrlHop) {
		t.Fatalf("HasHopByHop(%#x) = false after ReserveControlHopByHop", ctrlHop)
	}
	appHop, err := p.ReserveHopByHop()
	if err != nil {
		t.Fatal(err)
	}
	if appHop == ctrlHop {
		t.Fatalf("ReserveHopByHop collided with active control Hop-by-Hop %#x", ctrlHop)
	}
	p.ReleaseHopByHop(appHop)
	p.ReleaseControlHopByHop(ctrlHop)
	if p.HasHopByHop(ctrlHop) {
		t.Fatalf("HasHopByHop(%#x) still true after ReleaseControlHopByHop", ctrlHop)
	}
}

func TestServerRejectsDuplicateHopByHopAcrossActiveControl(t *testing.T) {
	// Verify wire-level enforcement: while a control request owns Hop-by-Hop H
	// (either reserved via ReserveControlHopByHop or in-flight via PrepareWrite),
	// an application write with the same H and different command/End-to-End ID
	// is atomically rejected with ErrDuplicateHopByHop (Delivery == NotSent)
	// without closing the connection, while exact-tuple retransmission succeeds.
	srv := &diam.Server{
		Handler: diam.HandlerFunc(func(diam.Conn, *diam.Message) {}),
		Dict:    dict.Default,
	}
	clientPipe, serverPipe := net.Pipe()
	defer func() { _ = clientPipe.Close(); _ = serverPipe.Close() }()
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		buf := make([]byte, 4096)
		for {
			if _, err := serverPipe.Read(buf); err != nil {
				return
			}
		}
	}()
	c, err := srv.NewConn(clientPipe)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	tracker, ok := diam.ConnAs[interface{ PendingRequests() *diam.PendingRequests }](c)
	if !ok {
		t.Fatal("native conn missing PendingRequests")
	}
	pr := tracker.PendingRequests()
	ctrlHop, err := pr.ReserveControlHopByHop()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.ReleaseControlHopByHop(ctrlHop)

	// Uncoordinated application request reusing ctrlHop (both unprepared AND
	// prepared via PrepareWrite) must fail with ErrDuplicateHopByHop and must
	// not overwrite or bypass the active control lease.
	appReq := diam.NewMessage(999, diam.RequestFlag, 4, ctrlHop, 0x5555, dict.Default)
	_, err = appReq.WriteTo(c)
	if !errors.Is(err, diam.ErrDuplicateHopByHop) {
		t.Fatalf("colliding app write err = %v, want ErrDuplicateHopByHop", err)
	}
	var we *diam.WriteError
	if !errors.As(err, &we) || we.Delivery != diam.NotSent {
		t.Fatalf("colliding app write error = %#v, want WriteError{Delivery: NotSent}", err)
	}
	if c.Closed() {
		t.Fatal("ErrDuplicateHopByHop closed healthy connection")
	}

	// Prepared application request reusing ctrlHop must also be rejected.
	appTicket := pr.PrepareWrite(appReq.Header)
	_, err = appReq.WriteTo(c)
	appTicket.Release()
	if !errors.Is(err, diam.ErrDuplicateHopByHop) {
		t.Fatalf("prepared colliding app write err = %v, want ErrDuplicateHopByHop", err)
	}

	// Custom-connection BeginWrite must also refuse colliding writes against an
	// unbound control lease.
	var appWire bytes.Buffer
	if _, err := appReq.WriteTo(&appWire); err != nil {
		t.Fatal(err)
	}
	pr.BeginWrite(appWire.Bytes())(true)
	if pr.HasPending() {
		t.Fatal("BeginWrite registered pending ownership for app request colliding with control lease")
	}

	// Unprepared AND prepared base DPR colliding with the active control lease
	// must also be rejected with ErrDuplicateHopByHop (RFC 6733 §3).
	collidingDPR := diam.NewMessage(diam.DisconnectPeer, diam.RequestFlag, 0, ctrlHop, 0x6666, dict.Default)
	if _, err := collidingDPR.WriteTo(c); !errors.Is(err, diam.ErrDuplicateHopByHop) {
		t.Fatalf("unprepared colliding DPR write err = %v, want ErrDuplicateHopByHop", err)
	}
	dprAppTicket := pr.PrepareWrite(collidingDPR.Header)
	_, err = collidingDPR.WriteTo(c)
	dprAppTicket.Release()
	if !errors.Is(err, diam.ErrDuplicateHopByHop) {
		t.Fatalf("prepared colliding DPR write err = %v, want ErrDuplicateHopByHop", err)
	}

	// Control request with matching PrepareControlWrite succeeds, AND exact-tuple
	// retransmission succeeds, while another colliding control or app write still fails.
	dwr := diam.NewMessage(diam.DeviceWatchdog, diam.RequestFlag, 0, ctrlHop, 0x1111, dict.Default)
	ticket := pr.PrepareControlWrite(dwr.Header)
	defer ticket.Release()
	if _, err := dwr.WriteTo(c); err != nil {
		t.Fatalf("prepared DWR write failed: %v", err)
	}
	if _, err := dwr.WriteTo(c); err != nil {
		t.Fatalf("exact-tuple DWR retransmission failed: %v", err)
	}
	// Prepared control DPR reusing DWR's bound Hop-by-Hop must fail.
	dprCtrlTicket := pr.PrepareControlWrite(collidingDPR.Header)
	_, err = collidingDPR.WriteTo(c)
	dprCtrlTicket.Release()
	if !errors.Is(err, diam.ErrDuplicateHopByHop) {
		t.Fatalf("PrepareControlWrite colliding DPR write err = %v, want ErrDuplicateHopByHop", err)
	}
	otherDWR := diam.NewMessage(diam.DeviceWatchdog, diam.RequestFlag, 0, ctrlHop, 0x2222, dict.Default)
	otherTicket := pr.PrepareControlWrite(otherDWR.Header)
	_, err = otherDWR.WriteTo(c)
	otherTicket.Release()
	if !errors.Is(err, diam.ErrDuplicateHopByHop) {
		t.Fatalf("colliding second PrepareControlWrite err = %v, want ErrDuplicateHopByHop", err)
	}
	if _, err := appReq.WriteTo(c); !errors.Is(err, diam.ErrDuplicateHopByHop) {
		t.Fatalf("colliding app write while DWR pending = %v, want ErrDuplicateHopByHop", err)
	}
	// Matching DWA frees the Hop-by-Hop ID so appReq now succeeds.
	dwa := dwr.Answer(diam.Success)
	if !pr.MatchAnswer(dwa, true) {
		t.Fatal("MatchAnswer did not consume DWR")
	}
	ticket.Release()
	pr.ReleaseControlHopByHop(ctrlHop)

	// Two distinct prepared application requests sharing a Hop-by-Hop ID:
	// the second PrepareWrite must not overwrite the first reservation.
	appA := diam.NewMessage(999, diam.RequestFlag, 4, ctrlHop, 0x7777, dict.Default)
	appB := diam.NewMessage(998, diam.RequestFlag, 4, ctrlHop, 0x8888, dict.Default)
	ticketA := pr.PrepareWrite(appA.Header)
	ticketB := pr.PrepareWrite(appB.Header)
	var wireB bytes.Buffer
	if _, err := appB.WriteTo(&wireB); err != nil {
		t.Fatal(err)
	}
	pr.BeginWrite(wireB.Bytes())(true)
	if pr.HasPending() {
		t.Fatal("BeginWrite registered pending ownership colliding with PrepareWrite reservation")
	}
	if _, err := appB.WriteTo(c); !errors.Is(err, diam.ErrDuplicateHopByHop) {
		t.Fatalf("second prepared app write err = %v, want ErrDuplicateHopByHop", err)
	}
	ticketB.Release()
	if _, err := appA.WriteTo(c); err != nil {
		t.Fatalf("first prepared app write failed after colliding second PrepareWrite: %v", err)
	}
	ticketA.Release()
	if !pr.MatchAnswer(appA.Answer(diam.Success), true) {
		t.Fatal("MatchAnswer did not consume appA")
	}

	// While an application request is pending and Closing is latched:
	// 1. A DPR colliding with the pending app's Hop-by-Hop is rejected.
	// 2. A legitimate DPR with its own ReserveControlHopByHop + PrepareControlWrite
	//    succeeds during Closing without populating PendingRequests.HasPending().
	inFlightApp := diam.NewMessage(999, diam.RequestFlag, 4, ctrlHop, 0x9999, dict.Default)
	if _, err := inFlightApp.WriteTo(c); err != nil {
		t.Fatalf("in-flight app write failed: %v", err)
	}
	pr.CloseAdmission()
	dprOnPendingHop := diam.NewMessage(diam.DisconnectPeer, diam.RequestFlag, 0, ctrlHop, 0xaaaa, dict.Default)
	if _, err := dprOnPendingHop.WriteTo(c); !errors.Is(err, diam.ErrDuplicateHopByHop) {
		t.Fatalf("DPR colliding with pending app during Closing err = %v, want ErrDuplicateHopByHop", err)
	}
	if !pr.MatchAnswer(inFlightApp.Answer(diam.Success), true) {
		t.Fatal("MatchAnswer did not consume inFlightApp")
	}
	if pr.HasPending() {
		t.Fatal("expected HasPending() == false after consuming inFlightApp")
	}
	dprHop, err := pr.ReserveControlHopByHop()
	if err != nil {
		t.Fatalf("ReserveControlHopByHop for DPR: %v", err)
	}
	defer pr.ReleaseControlHopByHop(dprHop)
	legitDPR := diam.NewMessage(diam.DisconnectPeer, diam.RequestFlag, 0, dprHop, 0xbbbb, dict.Default)
	legitTicket := pr.PrepareControlWrite(legitDPR.Header)
	if _, err := legitDPR.WriteTo(c); err != nil {
		legitTicket.Release()
		t.Fatalf("legitimate prepared DPR during Closing failed: %v", err)
	}
	legitTicket.Release()
	if pr.HasPending() {
		t.Fatal("DPR write unexpectedly populated PendingRequests.HasPending()")
	}
}
