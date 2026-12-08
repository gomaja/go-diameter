package diam

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/internal/transport"
)

func TestWriteErrorClosesByteStreamConn(t *testing.T) {
	writeErr := make(chan error, 1)
	closedAfterErr := make(chan bool, 1)
	notifyClosed := make(chan bool, 1)

	mux := NewServeMux()
	mux.HandleFunc("CER", func(c Conn, m *Message) {
		var closeCh <-chan struct{}
		if cn, ok := ConnAs[CloseNotifier](c); ok {
			closeCh = cn.CloseNotify()
		}
		ans := m.Answer(Success)
		ans.AddAVP(NewAVP(avp.ProductName, 0, 0, datatype.UTF8String(string(make([]byte, 60000)))))
		var err error
		for i := 0; i < 4000 && err == nil; i++ {
			_, err = ans.WriteTo(c)
		}
		notified := false
		if closeCh != nil {
			select {
			case <-closeCh:
				notified = true
			default:
			}
		}
		writeErr <- err
		closedAfterErr <- c.Closed()
		notifyClosed <- notified
	})

	srv := &Server{Handler: mux, Dict: dict.Default, WriteTimeout: 100 * time.Millisecond}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Close() }()

	cer := NewRequest(CapabilitiesExchange, 0, dict.Default)
	cer.AddAVP(NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.example.net")))
	if _, err := cer.WriteTo(cli); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-writeErr:
		if err == nil {
			t.Fatal("server writes never failed")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server write did not time out")
	}
	if !<-closedAfterErr {
		t.Fatal("Conn.Closed() = false after byte-stream write failure")
	}
	if !<-notifyClosed {
		t.Fatal("CloseNotify did not fire synchronously on byte-stream write failure")
	}

	// Draining must terminate with EOF because the server closed the socket.
	if err := cli.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, cli); err != nil {
		t.Fatalf("peer did not observe EOF after server write failure: %v", err)
	}
}

type failingByteStreamConn struct {
	net.Conn
	err    error
	closed bool
}

func (c *failingByteStreamConn) Write([]byte) (int, error) {
	return 0, c.err
}

func (c *failingByteStreamConn) Close() error {
	c.closed = true
	return c.Conn.Close()
}

func TestWriteErrorDeferredClose(t *testing.T) {
	raw, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	rwc := &failingByteStreamConn{Conn: raw, err: errors.New("write boom")}
	c := (&Server{}).newConn(rwc)

	outer, ok := transport.DeferWriteClose(c.writer)
	if !ok {
		t.Fatal("native conn did not expose deferred write-close scope")
	}
	inner, ok := transport.DeferWriteClose(c.writer)
	if !ok {
		t.Fatal("nested deferred write-close scope failed")
	}

	if _, err := c.writer.Write([]byte("partial-frame")); err == nil {
		t.Fatal("write succeeded, want failure")
	}
	if c.writer.Closed() || rwc.closed {
		t.Fatalf("deferred write-close closed early (Closed=%v rwc.closed=%v)", c.writer.Closed(), rwc.closed)
	}

	// Releasing inner scope still leaves outer scope active.
	inner.Release()
	inner.Release() // idempotent
	if c.writer.Closed() || rwc.closed {
		t.Fatalf("inner release closed while outer scope remained active (Closed=%v rwc.closed=%v)", c.writer.Closed(), rwc.closed)
	}

	// Releasing outer scope closes the poisoned byte-stream connection.
	outer.Release()
	outer.Release() // idempotent
	if !c.writer.Closed() || !rwc.closed {
		t.Fatalf("final release did not close connection (Closed=%v rwc.closed=%v)", c.writer.Closed(), rwc.closed)
	}
}

func TestWriteErrorDeferredCloseScopedPerGeneration(t *testing.T) {
	raw, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	rwc := &failingByteStreamConn{Conn: raw, err: errors.New("write boom")}
	old := (&Server{}).newConn(rwc)

	oldGuard, ok := transport.DeferWriteClose(old.writer)
	if !ok {
		t.Fatal("old generation did not expose deferred write-close scope")
	}
	defer oldGuard.Release()

	// Renew onto a new generation while the old generation's scope is still active.
	p := old.owner
	old.retirement.Store(uint32(AcceptedCERRenewal))
	old.closed.Store(true)
	next := p.newGeneration(old)
	p.mu.Lock()
	p.current = next
	p.mu.Unlock()

	if _, err := next.writer.Write([]byte("partial-frame")); err == nil {
		t.Fatal("new generation write succeeded, want failure")
	}
	if !next.writer.Closed() || !rwc.closed {
		t.Fatalf("old generation scope blocked new generation closure (Closed=%v rwc.closed=%v)", next.writer.Closed(), rwc.closed)
	}
}

type failingMultistreamWriteConn struct {
	MultistreamConn
	failNext bool
	closed   bool
	writes   int
}

func (c *failingMultistreamWriteConn) Write(b []byte) (int, error) {
	c.writes++
	if c.failNext {
		c.failNext = false
		return 0, errors.New("sctp: message too long")
	}
	return len(b), nil
}

func (c *failingMultistreamWriteConn) WriteStream(b []byte, _ uint) (int, error) {
	c.writes++
	if c.failNext {
		c.failNext = false
		return 0, errors.New("sctp: invalid stream")
	}
	return len(b), nil
}

func (c *failingMultistreamWriteConn) Close() error {
	c.closed = true
	return nil
}

func TestWriteErrorKeepsMultistreamConnOpen(t *testing.T) {
	for _, explicitStream := range []bool{false, true} {
		name := "Write"
		if explicitStream {
			name = "WriteStream"
		}
		t.Run(name, func(t *testing.T) {
			rwc := &failingMultistreamWriteConn{failNext: true}
			c := (&Server{}).newConn(rwc)

			var err error
			if explicitStream {
				_, err = c.writer.WriteStream([]byte("first"), 2)
			} else {
				_, err = c.writer.Write([]byte("first"))
			}
			if err == nil {
				t.Fatal("first write succeeded, want transport error")
			}
			if rwc.closed || c.writer.Closed() {
				t.Fatalf("failed multistream write closed connection (rwc.closed=%v writer.Closed=%v)", rwc.closed, c.writer.Closed())
			}

			// A later message on the same association still succeeds.
			if explicitStream {
				_, err = c.writer.WriteStream([]byte("second"), 1)
			} else {
				_, err = c.writer.Write([]byte("second"))
			}
			if err != nil {
				t.Fatalf("subsequent multistream write failed: %v", err)
			}
			if rwc.writes != 2 {
				t.Fatalf("writes = %d, want 2", rwc.writes)
			}
		})
	}
}
