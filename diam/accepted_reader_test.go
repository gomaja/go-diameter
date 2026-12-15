package diam

import (
	"fmt"
	"io"
	"net"
	"testing"
	"testing/synctest"

	"github.com/gomaja/go-diameter/diam/internal/transport"
)

func TestAcceptedReaderDefersReadAheadAndLatchesTerminalEOF(t *testing.T) {
	for _, nextGeneration := range []bool{false, true} {
		for _, duringRead := range []bool{false, true} {
			t.Run(fmt.Sprintf("nextGeneration=%t/duringRead=%t", nextGeneration, duringRead), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					local, peer := net.Pipe()
					defer func() { _ = local.Close(); _ = peer.Close() }()
					var c *conn
					calls := 0
					var public <-chan struct{}
					raw := signalReadTransport{Conn: local, read: func(p []byte) (int, error) {
						calls++
						if c.owner.sr.reading.Load() {
							t.Error("accepted source read entered dialed read bookkeeping")
						}
						if calls == 1 {
							if duringRead {
								public = c.writer.CloseNotify()
							}
							p[0] = 'x'
							return 1, nil
						}
						return 0, io.EOF
					}}
					c = (&Server{}).newConn(raw)
					c.accepted = true
					if nextGeneration {
						c = c.owner.newGeneration(c)
						c.owner.current = c
					}
					defer close(c.owner.done)
					private, ok := transport.ReadDone(c.writer)
					if !ok {
						t.Fatal("native read notification unavailable")
					}
					r := c.owner.sr
					if n, err := r.Read(make([]byte, 1)); n != 1 || err != nil {
						t.Fatalf("first direct read = %d, %v", n, err)
					}
					if !duringRead {
						public = c.writer.CloseNotify()
					}
					synctest.Wait()
					// Calling CloseNotify on an accepted byte stream does not
					// eagerly spawn read-ahead before the next Read call.
					if calls != 1 || r.switchPending.Load() {
						t.Fatalf("public registration activated accepted read-ahead: calls=%d pending=%t", calls, r.switchPending.Load())
					}
					select {
					case <-public:
						t.Error("public notification fired before EOF")
					case <-private:
						t.Error("private notification fired before EOF")
					default:
					}
					// Next Read switches to the ordered monitor and reports EOF.
					if _, err := r.Read(make([]byte, 1)); err != io.EOF {
						t.Fatalf("monitored read = %v", err)
					}
					synctest.Wait()
					if calls != 2 {
						t.Errorf("source reads = %d, want 2", calls)
					}
					select {
					case <-public:
					default:
						t.Error("public subscriber missed monitored EOF")
					}
				})
			})
		}
	}
}

func TestAcceptedDirectEOFLatchesCloseNotifyWithoutNextRead(t *testing.T) {
	for _, registerDuringRead := range []bool{false, true} {
		t.Run(fmt.Sprintf("duringRead=%t", registerDuringRead), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				local, peer := net.Pipe()
				defer func() { _ = local.Close(); _ = peer.Close() }()
				var c *conn
				var public <-chan struct{}
				raw := signalReadTransport{Conn: local, read: func([]byte) (int, error) {
					if registerDuringRead {
						public = c.writer.CloseNotify()
					}
					return 0, io.EOF
				}}
				c = (&Server{}).newConn(raw)
				c.accepted = true
				defer close(c.owner.done)
				if _, err := c.owner.sr.Read(make([]byte, 1)); err != io.EOF {
					t.Fatalf("direct read = %v, want io.EOF", err)
				}
				if !registerDuringRead {
					public = c.writer.CloseNotify()
				}
				select {
				case <-public:
				default:
					t.Fatal("accepted direct EOF failed to notify CloseNotify without a subsequent Read")
				}
			})
		})
	}
}
