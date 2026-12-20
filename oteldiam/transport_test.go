package oteldiam

import (
	"context"
	"errors"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/diamtest"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/peer"
)

// pipeListener exercises the normal accept and TLS paths without a fixed
// address or a dependency on the host network.
type pipeListener struct {
	pending chan net.Conn
	done    chan struct{}
	once    sync.Once
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.pending:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *pipeListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3868} }

// Prefer a real loopback socket. In restricted test environments, keep
// exercising Serve, dial, framing and peer address extraction over net.Pipe.
func testListener(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Logf("using in-memory listener: %v", err)
		return &pipeListener{pending: make(chan net.Conn), done: make(chan struct{})}
	}
	if err != nil {
		t.Fatal(err)
	}
	return l
}

type addressedPipe struct {
	net.Conn
	local, remote net.Addr
}

func (c addressedPipe) LocalAddr() net.Addr  { return c.local }
func (c addressedPipe) RemoteAddr() net.Addr { return c.remote }

func (l *pipeListener) dial(ctx context.Context) (net.Conn, error) {
	a, b := net.Pipe()
	client := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 49152}
	select {
	case l.pending <- addressedPipe{a, l.Addr(), client}:
		return addressedPipe{b, client, l.Addr()}, nil
	case <-l.done:
	case <-ctx.Done():
	}
	_ = a.Close()
	_ = b.Close()
	return nil, net.ErrClosed
}

func peerDial(l net.Listener) peer.DialFunc {
	if p, ok := l.(*pipeListener); ok {
		return func(ctx context.Context, _ peer.Endpoint) (net.Conn, error) { return p.dial(ctx) }
	}
	return nil
}

func testDial(t *testing.T, l net.Listener) (net.Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if p, ok := l.(*pipeListener); ok {
		return p.dial(ctx)
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", l.Addr().String())
}

func testServer(t *testing.T, h diam.Handler, d *dict.Parser) (*diamtest.Server, func(diam.Handler) (diam.Conn, error)) {
	t.Helper()
	l := testListener(t)
	srv := &diamtest.Server{Network: "tcp", Listener: l, Config: &diam.Server{Network: "tcp", Handler: h, Dict: d}}
	return srv, func(handler diam.Handler) (diam.Conn, error) {
		if p, ok := l.(*pipeListener); ok {
			return (&diam.Server{Handler: handler, Dict: d}).DialWithContext(t.Context(), p.dial)
		}
		return diam.Dial(srv.Addr, handler, d)
	}
}
