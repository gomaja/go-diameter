package diam

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"

	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-sctp"
)

type syntheticRecord struct {
	frame   []byte
	info    MessageInfo
	restart *TransportRestartError
}

type syntheticMessageConn struct {
	net.Conn
	maximum int
	streams StreamInfo
	records chan syntheticRecord
}

func newSynthetic(t *testing.T) *syntheticMessageConn {
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return &syntheticMessageConn{Conn: a, maximum: MaxDTLSSCTPMessageBytes, streams: StreamInfo{Inbound: 8, Outbound: 4}, records: make(chan syntheticRecord, 8)}
}
func (c *syntheticMessageConn) Transport() Transport     { return DTLSOverSCTP }
func (c *syntheticMessageConn) MaxMessageSize() int      { return c.maximum }
func (c *syntheticMessageConn) Streams() StreamInfo      { return c.streams }
func (c *syntheticMessageConn) Read([]byte) (int, error) { panic("stream read") }
func (c *syntheticMessageConn) ReadMessage(dst []byte) (int, MessageInfo, error) {
	select {
	case r := <-c.records:
		if r.restart != nil {
			c.streams = StreamInfo{Inbound: r.restart.InboundStreams, Outbound: r.restart.OutboundStreams}
			return 0, MessageInfo{}, r.restart
		}
		if len(dst) < len(r.frame) {
			return 0, r.info, io.ErrShortBuffer
		}
		return copy(dst, r.frame), r.info, nil
	default:
		return 0, MessageInfo{}, io.EOF
	}
}
func (c *syntheticMessageConn) WriteMessage(ctx context.Context, b []byte, info MessageInfo) (int, error) {
	if err := CheckMessageSize(c, len(b)); err != nil {
		return 0, err
	}
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case c.records <- syntheticRecord{frame: bytes.Clone(b), info: info}:
		return len(b), nil
	}
}

func sizedFrame(size int) *Message {
	m := NewRequest(DeviceWatchdog, 0, nil)
	m.AddAVP(NewAVP(avp.UserName, 0, 0, datatype.UTF8String(bytes.Repeat([]byte("x"), size-HeaderLength-8))))
	return m
}

func TestMessageTransportBoundaries(t *testing.T) {
	raw := newSynthetic(t)
	c := (&Server{}).newConn(raw)
	w := c.writer
	if c.buf != nil || c.owner.reader != nil || MaxMessageSize(w) != 16384 {
		t.Fatal("unexpected message transport setup")
	}
	_ = w.CloseNotify()
	for _, size := range []int{16380, 16384, 16388, 64} {
		m := sizedFrame(size)
		n, err := m.WriteWithOptions(t.Context(), w, SendOptions{Stream: 3, Explicit: true, Unordered: true})
		if size > 16384 {
			check := func(n int, err error) {
				t.Helper()
				var we *WriteError
				var se *MessageSizeError
				if n != 0 || !errors.As(err, &we) || we.Stage != WriteGate || we.Delivery != NotSent || !errors.As(err, &se) || !errors.Is(err, ErrMessageTooLarge) || se.Transport != DTLSOverSCTP || se.Size != size || se.Maximum != 16384 || w.Closed() || len(raw.records) != 0 {
					t.Fatalf("oversize: %d %v", n, err)
				}
			}
			check(n, err)
			check(w.Write(make([]byte, size)))
			check(raw.WriteMessage(t.Context(), make([]byte, size), MessageInfo{}))
			if err := w.lockWrite(); err != nil {
				t.Fatal(err)
			}
			check(m.WriteToStream(w, 1))
			w.unlockWrite()
			continue
		}
		if err != nil || n != size {
			t.Fatalf("write %d: %d %v", size, n, err)
		}
		got, err := c.readMessage()
		if err != nil || got.Len() != size || got.TransportInfo() != (MessageInfo{Stream: 3, PPID: 47, Unordered: true}) {
			t.Fatalf("read: %v %v", got, err)
		}
		answer := got.Answer(Success)
		if answer.TransportInfo().Unordered || answer.Stream() != 3 {
			t.Fatal(answer.TransportInfo())
		}
		if _, err = answer.WriteTo(w); err != nil {
			t.Fatal(err)
		}
		if r := <-raw.records; r.info != (MessageInfo{Stream: 3, PPID: 47}) {
			t.Fatal(r.info)
		}
	}
	raw.records <- syntheticRecord{restart: &TransportRestartError{InboundStreams: 5, OutboundStreams: 2}}
	var restart *TransportRestartError
	if _, err := c.readMessage(); !errors.As(err, &restart) || !errors.Is(ValidateStream(w, 2), ErrInvalidStream) {
		t.Fatal(err)
	}
	_, err := sizedFrame(64).WriteWithOptions(t.Context(), w, SendOptions{Explicit: true, Stream: 2})
	var we *WriteError
	if !errors.As(err, &we) || we.Delivery != NotSent || !errors.Is(err, ErrInvalidStream) || w.Closed() {
		t.Fatal(err)
	}
}

func TestMessageTransportRejectsFraming(t *testing.T) {
	b := testMessageHeader(1, 20, RequestFlag)
	for _, wire := range [][]byte{b[:10], b[10:], bytes.Repeat(b, 2), append(bytes.Clone(b), 0), testMessageHeader(1, 24, RequestFlag), testMessageHeader(1, 21, RequestFlag), make([]byte, 16388)} {
		raw := newSynthetic(t)
		raw.records <- syntheticRecord{frame: wire, info: MessageInfo{PPID: 47}}
		if _, err := ReadMessage(raw, nil); err == nil {
			t.Fatalf("accepted %d bytes", len(wire))
		}
	}
}

func TestNativeRecordFragmentsAndPPID(t *testing.T) {
	frame, err := sizedFrame(65540).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ppid         uint32
		allow, valid bool
	}{{46, false, true}, {0, false, false}, {0, true, true}, {47, true, false}, {47, false, false}} {
		c := newRestartSCTPConn(nil)
		c.allowZero = tc.allow
		part := func(data []byte, end bool) sctpRestartRead {
			return sctpRestartRead{data: string(data), info: sctp.MsgInfo{Rcv: sctp.RcvInfo{Stream: 6, PPID: tc.ppid, Unordered: true}, EOR: end}}
		}
		tail := part(frame[4096:], true)
		tail.info.Rcv.PPID = 99 // I-DATA continuations need not repeat the PPID.
		c.receiver = restartReceiver(part(frame[:7], false), part(frame[7:4096], false), tail)
		m, err := ReadMessageWithLimits(c, nil, DecodeLimits{MaxMessageBytes: len(frame)})
		if (err == nil) != tc.valid {
			t.Fatalf("%+v: %v", tc, err)
		}
		if tc.valid && (m.Len() != len(frame) || m.TransportInfo() != (MessageInfo{Stream: 6, Unordered: true, PPID: tc.ppid})) {
			t.Fatal(m.TransportInfo())
		}
		c.receiver = restartReceiver(part(frame[:4096], false))
		if tc.valid {
			if _, err := ReadMessageWithLimits(c, nil, DecodeLimits{MaxMessageBytes: 4096}); !errors.Is(err, ErrDecodeLimit) {
				t.Fatal(err)
			}
		}
	}
}

func TestNativeRecordInterrupted(t *testing.T) {
	first := sctpRestartRead{data: "start", info: sctp.MsgInfo{Rcv: sctp.RcvInfo{PPID: 46, Stream: 2}}}
	for _, last := range []sctpRestartRead{
		{err: io.EOF},
		{data: "end", info: sctp.MsgInfo{Rcv: sctp.RcvInfo{PPID: 46, Stream: 1}, EOR: true}},
		{data: "end", info: sctp.MsgInfo{Rcv: sctp.RcvInfo{PPID: 46, Stream: 2, Unordered: true}, EOR: true}},
		notificationRead(partialDeliveryNotification(2), true),
	} {
		c := newRestartSCTPConn(nil)
		c.receiver = restartReceiver(first, last)
		if n, _, err := c.ReadMessage(make([]byte, 128)); n != 0 || err == nil {
			t.Fatalf("read: %d %v", n, err)
		}
	}
}

func TestMessageTransportAdmissionLifetime(t *testing.T) {
	r := testRuntime(t, ServerLimits{MaxBufferedBytes: 16384, SaturationPolicy: RejectImmediately}, Timeouts{})
	raw := newSynthetic(t)
	frame, err := sizedFrame(16384).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	replied := make(chan error, 1)
	srv := &Server{Runtime: r, Handler: HandlerFunc(func(c Conn, m *Message) {
		// The inbound frame buffer permit must be released before ServeDIAM runs
		// so a handler replying to a max-sized request under MaxBufferedBytes=16384
		// does not block or fail against its own inbound reservation.
		if got := r.Stats().BufferedBytes; got != 0 {
			replied <- fmt.Errorf("during handler: BufferedBytes=%d, want 0", got)
			return
		}
		_, err := m.Answer(Success).WriteToContext(t.Context(), c)
		replied <- err
	})}
	raw.records <- syntheticRecord{frame: frame, info: MessageInfo{PPID: 47}}
	c := srv.newConn(raw)
	m, err := c.readMessage()
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Stats().BufferedBytes; got != 0 {
		t.Fatalf("after readMessage: %d", got)
	}
	c.dispatch(m)
	c.hwg.Wait()
	if err := <-replied; err != nil {
		t.Fatalf("handler reply under exact MaxBufferedBytes failed: %v", err)
	}
	if got := r.Stats().BufferedBytes; got != 0 {
		t.Fatalf("after dispatch: %d", got)
	}
}

func TestMessageTransportRecoverableError(t *testing.T) {
	raw := newSynthetic(t)
	bad := testMessageHeader(1, 28, RequestFlag)
	bad = append(bad, 0, 0, 0, 1, 0, 0, 0, 4)
	for _, frame := range [][]byte{bad, testMessageHeader(1, 20, RequestFlag)} {
		raw.records <- syntheticRecord{frame: frame, info: MessageInfo{PPID: 47, Stream: 1}}
	}
	m, err := ReadMessage(raw, nil)
	var me *MessageError
	if !errors.As(err, &me) || me.Fatal || m.Stream() != 1 {
		t.Fatalf("malformed: %v", err)
	}
	if _, err = ReadMessage(raw, nil); err != nil {
		t.Fatal(err)
	}
}

func TestNativeRecordShortBufferFencesSuffix(t *testing.T) {
	c := newRestartSCTPConn(nil)
	meta := sctp.MsgInfo{Rcv: sctp.RcvInfo{PPID: DiameterSCTPPPID}}
	first := sctpRestartRead{data: "prefix", info: meta}
	meta.EOR = true
	c.receiver = restartReceiver(first, sctpRestartRead{data: "suffix", info: meta})
	for _, size := range []int{6, 32} {
		if n, _, err := c.ReadMessage(make([]byte, size)); n != 0 || !errors.Is(err, io.ErrShortBuffer) {
			t.Fatalf("read returned %d, %v", n, err)
		}
	}
}

func TestMessageTransportStreamSelection(t *testing.T) {
	raw := newSynthetic(t)
	c := (&Server{}).newConn(raw)
	for _, stream := range []uint16{1, 3, 0, 2} {
		if _, err := sizedFrame(64).WriteWithOptions(t.Context(), c.writer, SendOptions{Explicit: true, Stream: stream}); err != nil {
			t.Fatal(err)
		}
		m, err := c.readMessage()
		if err != nil || m.TransportInfo() != (MessageInfo{Stream: stream, PPID: DiameterDTLSSCTPPPID}) {
			t.Fatalf("stream %d: %v %v", stream, m, err)
		}
	}
	raw.records <- syntheticRecord{frame: testMessageHeader(1, 20, RequestFlag), info: MessageInfo{PPID: DiameterSCTPPPID}}
	if _, err := c.readMessage(); err == nil {
		t.Fatal("accepted plaintext PPID on protected transport")
	}
}
