package sm

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/diamtest"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

// Handshake writes and closes can be paused after their externally visible effect.
// afterWrite receives the write's sequence number, taken before the bytes are
// published, so the order it sees is the order of the writes even when a
// writer is preempted between publishing and the hook.
type handshakeConn struct {
	*messageErrorCaptureConn
	mu         sync.Mutex
	ctx        context.Context
	writes     chan []byte
	writeSeq   atomic.Int32
	afterWrite func(seq int32)
	afterClose func()
	closed     atomic.Bool
	writeErr   error
}

func newHandshakeConn() *handshakeConn {
	return &handshakeConn{messageErrorCaptureConn: &messageErrorCaptureConn{dictionary: newTestDictionary(dict.Base())}, ctx: context.Background(), writes: make(chan []byte, 4)}
}

// The handshake fixture supplies a usable source address for capability exchange.
func (c *handshakeConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3868}
}

func (c *handshakeConn) Context() context.Context       { c.mu.Lock(); defer c.mu.Unlock(); return c.ctx }
func (c *handshakeConn) SetContext(ctx context.Context) { c.mu.Lock(); c.ctx = ctx; c.mu.Unlock() }
func (c *handshakeConn) Write(b []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	seq := c.writeSeq.Add(1)
	c.writes <- append([]byte(nil), b...)
	if c.afterWrite != nil {
		c.afterWrite(seq)
	}
	return len(b), nil
}
func (c *handshakeConn) WriteStream(b []byte, _ uint) (int, error)             { return c.Write(b) }
func (c *handshakeConn) WriteContext(_ context.Context, b []byte) (int, error) { return c.Write(b) }
func (c *handshakeConn) WriteStreamContext(_ context.Context, b []byte, s uint) (int, error) {
	return c.WriteStream(b, s)
}
func (c *handshakeConn) Closed() bool { return c.closed.Load() }
func (c *handshakeConn) Close() {
	first := c.closed.CompareAndSwap(false, true)
	if first && c.afterClose != nil {
		c.afterClose()
	}
}
func regressionDWR(t *testing.T) *diam.Message {
	testDict := newSMTestDictionary(creditcontrol.Dictionary())
	clientSettings := cloneTestSettings(clientSettings, testDict)

	t.Helper()
	m := diam.NewRequest(diam.DeviceWatchdog, 0, testDict)
	mustSMClientAVP(t, m, avp.OriginHost, avp.Mbit, 0, clientSettings.OriginHost)
	mustSMClientAVP(t, m, avp.OriginRealm, avp.Mbit, 0, clientSettings.OriginRealm)
	return m
}

func TestAcceptedHandshakePublishedAfterCEAWrite(t *testing.T) {
	testDict := newSMTestDictionary(creditcontrol.Dictionary())

	t.Run("blocked-write", func(t *testing.T) {
		sm := mustNewStateMachine(t, testMessageErrorSettings(testDict), testDict)
		c := newHandshakeConn()
		release := make(chan struct{})
		var releaseOnce sync.Once
		releaseCEA := func() { releaseOnce.Do(func() { close(release) }) }
		c.afterWrite = func(seq int32) {
			if seq == 1 { // Hold only the CEA, the first write.
				<-release
			}
		}
		cleanup := sm.HandleAccept(c)
		defer cleanup()
		cer := regressionCER(t, testDict, 1001)
		done := make(chan struct{})
		go func() { defer close(done); sm.ServeDIAM(c, cer) }()
		defer func() { releaseCEA(); <-done }()
		select {
		case <-c.writes:
		case <-time.After(2 * time.Second):
			t.Fatal("CEA not written")
		}
		if _, ok := smpeer.FromContext(c.Context()); ok {
			t.Fatal("accepted metadata was published before the CEA writer completed")
		}
		sm.ServeDIAM(c, regressionDWR(t))
		select {
		case <-c.writes:
			t.Fatal("DWR crossed the CEA completion barrier")
		default:
		}
		releaseCEA()
		<-done
		metadata, ok := smpeer.FromContext(c.Context())
		if !ok || metadata.CER == nil || metadata.OriginHost != clientSettings.OriginHost {
			t.Fatal("accepted metadata was not published after the CEA writer succeeded")
		}
		if c.closed.Load() {
			t.Fatal("DWR after CEA closed the connection")
		}
		select {
		case wire := <-c.writes:
			answer, err := diam.ReadMessage(bytes.NewReader(wire), testDict)
			if err != nil || answer.Header.CommandCode != diam.DeviceWatchdog || !testResultCode(answer, diam.Success) {
				t.Fatalf("DWA = %v, %v", answer, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("DWR after CEA was not answered")
		}
	})
	t.Run("concurrent-loopback", func(t *testing.T) {
		srv := diamtest.NewUnstartedServer(mustNewStateMachine(t, testMessageErrorSettings(testDict), testDict), testDict)
		srv.Config.MaxConcurrentHandlers = -1
		srv.Start()
		defer srv.Close()
		cer, dwr := regressionCER(t, testDict, 1001), regressionDWR(t)
		for i := 0; i < 300; i++ {
			func() {
				c, err := net.DialTimeout("tcp", srv.Addr, time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = c.Close() }()
				if err = c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
					t.Fatal(err)
				}
				for _, req := range []*diam.Message{cer, dwr} {
					if _, err = req.WriteTo(c); err != nil {
						t.Fatal(err)
					}
					answer, err := diam.ReadMessage(c, testDict)
					if err != nil || answer.Header.CommandCode != req.Header.CommandCode || !testResultCode(answer, diam.Success) {
						t.Fatalf("exchange %d, command %d: answer=%v err=%v", i, req.Header.CommandCode, answer, err)
					}
				}
			}()
		}
		t.Log("300 concurrent-dispatch CER/CEA/DWR/DWA exchanges completed without drops")
	})
}

func TestCERWriteFailureClosesConnection(t *testing.T) {
	testDict := newSMTestDictionary(creditcontrol.Dictionary())

	sm := mustNewStateMachine(t, testMessageErrorSettings(testDict), testDict)
	c := newHandshakeConn()
	c.writeErr = errors.New("CEA write failed")
	cleanup := sm.HandleAccept(c)
	defer cleanup()
	sm.ServeDIAM(c, regressionCER(t, testDict, 1001))
	if !c.closed.Load() {
		t.Fatal("failed CEA write left the connection open")
	}
}

func TestExpiredHandshakeCannotSendSuccessCEA(t *testing.T) {
	testDict := newSMTestDictionary(creditcontrol.Dictionary())

	settings := testMessageErrorSettings(testDict)
	settings.HandshakeTimeout = 100 * time.Millisecond
	var onCEACalls int
	settings.OnCEA = func(diam.Conn, *diam.Message) { onCEACalls++ }
	sm := mustNewStateMachine(t, settings, testDict)
	c := newHandshakeConn()
	closing, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	c.afterClose = func() { close(closing); <-release; close(done) }
	cleanup := sm.HandleAccept(c)
	defer cleanup()
	defer func() { close(release); <-done }()
	select {
	case <-closing:
	case <-time.After(2 * time.Second):
		t.Fatal("handshake timer did not close")
	}
	sm.ServeDIAM(c, regressionCER(t, testDict, 1001))
	select {
	case <-c.writes:
		t.Fatal("expired handshake sent a success CEA")
	default:
	}
	if onCEACalls != 0 {
		t.Fatalf("OnCEA ran %d times for a CEA that was not sent", onCEACalls)
	}
	if _, ok := smpeer.FromContext(c.Context()); ok {
		t.Fatal("expired handshake left peer metadata on the connection context")
	}
}

func TestCERNilSettingsDictionaryUsesConnectionCapabilities(t *testing.T) {
	dictionary := newTestDictionary(dict.Base())
	if err := dictionary.Load(bytes.NewBufferString(`<diameter><application id="16777999" name="Private" type="auth"/></diameter>`)); err != nil {
		t.Fatal(err)
	}
	settings := testMessageErrorSettings()
	settings.Dict = nil
	srv := diamtest.NewServer(mustNewStateMachine(t, settings), dictionary)
	defer srv.Close()
	request := regressionCER(t, dictionary, 1001)
	for _, a := range request.AVP {
		if a.Code == avp.AcctApplicationID {
			a.Code = avp.AuthApplicationID
			a.Data = datatype.Unsigned32(16777999)
		}
	}
	answer, _ := regressionExchange(t, srv, request, dictionary)
	got := readSMCapabilities(t, answer, dictionary)
	if len(got.auth) != 1 || got.auth[0] != 16777999 {
		t.Fatalf("advertised applications = %v", got.auth)
	}
	if !testResultCode(answer, diam.Success) {
		result, _ := answer.FindAVP(avp.ResultCode, 0)
		t.Fatalf("nil Settings.Dict: Result-Code=%v, want 2001", result.Data)
	}
}
