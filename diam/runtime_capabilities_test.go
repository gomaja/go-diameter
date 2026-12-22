package diam

import (
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func pendingCapabilities(t *testing.T) *conn {
	t.Helper()
	s := &Server{Runtime: testRuntime(t, ServerLimits{MaxUnauthenticated: 1, MaxAbortWorkers: 1}, Timeouts{Capabilities: time.Second}), Handler: &generationHandler{}}
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = remote.Close() })
	c := s.newConn(local)
	c.accepted = true
	a, err := s.reserve(t.Context())
	if err != nil || !c.attach(a) {
		t.Fatalf("reserve/attach: %v", err)
	}
	t.Cleanup(func() { _ = c.owner.close() })
	c.startCapabilities()
	checkCapabilitiesCounts(t, s, 1)
	return c
}

func checkCapabilitiesCounts(t *testing.T, s *Server, want int64) {
	t.Helper()
	if got, awaiting := s.Runtime.Stats().Unauthenticated, s.Stats().AwaitingCapabilities; got != want || awaiting != want {
		t.Fatalf("unauthenticated=%d awaiting=%d, want both %d", got, awaiting, want)
	}
}

func TestCommitCapabilitiesUntracked(t *testing.T) {
	local, remote := net.Pipe()
	defer func() { _ = remote.Close() }()
	c := new(Server).newConn(local)
	defer c.writer.Close()
	if err := CommitCapabilities(c.writer); err != nil {
		t.Fatal(err)
	}
}

func TestCommitCapabilities(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := pendingCapabilities(t)
		for range 2 {
			if err := CommitCapabilities(c.writer); err != nil {
				t.Fatal(err)
			}
			checkCapabilitiesCounts(t, c.server, 0)
		}
		// Simulate a callback already dispatched when Timer.Stop ran.
		c.expireCapabilities()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if c.writer.Closed() {
			t.Fatal("admitted generation aborted")
		}
		c.writer.Close()
		if err := CommitCapabilities(c.writer); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("closed commit: %v", err)
		}
		checkCapabilitiesCounts(t, c.server, 0)
	})
	synctest.Test(t, func(t *testing.T) {
		c := pendingCapabilities(t)
		// Exercise the gap between the timeout decision and transport abort.
		block := make(chan struct{})
		c.server.Runtime.AbortPool().Submit(func() { <-block })
		time.Sleep(2 * time.Second)
		synctest.Wait()
		err := CommitCapabilities(c.writer)
		closed := c.writer.Closed()
		close(block)
		if !errors.Is(err, ErrCapabilitiesExpired) || closed {
			t.Fatalf("before abort: err=%v closed=%v", err, closed)
		}
		checkCapabilitiesCounts(t, c.server, 0)
		synctest.Wait()
		if !c.writer.Closed() {
			t.Fatal("timeout did not abort")
		}
		if err := CommitCapabilities(c.writer); !errors.Is(err, ErrCapabilitiesExpired) {
			t.Fatalf("expired commit: %v", err)
		}
		checkCapabilitiesCounts(t, c.server, 0)
	})
	synctest.Test(t, func(t *testing.T) {
		c := pendingCapabilities(t)
		c.writer.Close()
		c.expireCapabilities()
		if err := CommitCapabilities(c.writer); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("released commit: %v", err)
		}
		checkCapabilitiesCounts(t, c.server, 0)
	})
}

func TestCommitCapabilitiesRestart(t *testing.T) {
	for _, admitted := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			old := pendingCapabilities(t)
			if admitted {
				if err := CommitCapabilities(old.writer); err != nil {
					t.Fatal(err)
				}
				checkCapabilitiesCounts(t, old.server, 0)
			}
			next := old.renew(SCTPAssociationRestart, &TransportRestartError{})
			if next == nil {
				t.Fatal("restart failed")
			}
			if err := CommitCapabilities(old.writer); !errors.Is(err, ErrConnectionRetired) {
				t.Fatalf("retired commit: %v", err)
			}
			old.expireCapabilities()
			_ = old.abort()
			synctest.Wait()
			checkCapabilitiesCounts(t, old.server, 1)
			if err := CommitCapabilities(next.writer); err != nil {
				t.Fatal(err)
			}
			checkCapabilitiesCounts(t, old.server, 0)
		})
	}
}

func TestClassifyCapabilitiesExpired(t *testing.T) {
	if got := ClassifyReason(ErrCapabilitiesExpired); got != ReasonTimeout {
		t.Fatalf("ClassifyReason(ErrCapabilitiesExpired) = %v, want %v", got, ReasonTimeout)
	}
}
