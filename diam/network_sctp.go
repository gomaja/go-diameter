// Copyright 2013-2020 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package diam

import (
	"bytes"
	"container/heap"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gomaja/go-sctp"
)

const (
	// MaxInboundSCTPStreams - max inbound streams default for new connections.
	// RFC 9260 §6.5 defines SCTP streams; this value is the association
	// request default used for new Diameter connections.
	MaxInboundSCTPStreams = 16

	// MaxOutboundSCTPStreams - max outbound streams default for new connections.
	MaxOutboundSCTPStreams = MaxInboundSCTPStreams

	// DiameterPPID - SCTP Payload Protocol Identifier for Diameter.
	// RFC 6733 §2.1 runs Diameter over SCTP; RFC 9260 §3.3.1 carries the
	// PPID as upper-layer metadata and RFC 6458 §5.3.4 defines SCTP_SNDINFO
	// byte-order handling.
	DiameterPPID uint32 = 46
)

type sctpDialer struct {
	LocalAddr          *sctp.Addr
	Timeout            time.Duration
	PartialReliability bool
	Config             *SCTPConfig
}

// sctpSingleStreamDialer - SCTP Dialer for stream unaware applications.
type sctpSingleStreamDialer sctpDialer

type sctpListener struct {
	*sctp.Listener
}

type sctpMessageReceiver interface {
	RecvMsg([]byte) (int, sctp.MsgInfo, error)
}

// recvSCTPData consumes notifications, which share the SCTP receive queue
// with data (RFC 6458 §6), without presenting them as Diameter bytes.
func recvSCTPData(r sctpMessageReceiver, b []byte, restartAware bool) (int, sctp.MsgInfo, error) {
	if len(b) == 0 {
		return 0, sctp.MsgInfo{}, nil
	}
	var notification []byte
	for {
		n, info, err := r.RecvMsg(b)
		if !restartAware {
			if err != nil || !info.Notification {
				return n, info, err
			}
			continue
		}
		var restart *TransportRestartError
		if errors.As(err, &restart) {
			return 0, sctp.MsgInfo{}, err
		}
		if err != nil {
			if len(notification) != 0 {
				return 0, sctp.MsgInfo{}, fmt.Errorf("diam: incomplete SCTP notification: %w", err)
			}
			return n, info, err
		}
		if !info.Notification {
			if len(notification) != 0 {
				return 0, sctp.MsgInfo{}, sctp.ErrShortNotification
			}
			return n, info, nil
		}
		// RecvMsg checks notification lengths and bounds reassembly before
		// returning pieces. Collect through MSG_EOR (RFC 6458 §6) to decode the event.
		if n <= 0 || n > len(b) {
			return 0, sctp.MsgInfo{}, sctp.ErrShortNotification
		}
		notification = append(notification, b[:n]...)
		if !info.EOR {
			continue
		}
		event, err := sctp.ParseNotification(notification)
		if err != nil {
			return 0, sctp.MsgInfo{}, fmt.Errorf("diam: parse SCTP notification: %w", err)
		}
		notification = notification[:0]
		switch ev := event.(type) {
		case *sctp.AssocChange:
			if ev.State == sctp.AssocRestart {
				// RFC 9260 §5.2.4 describes upper-layer restart notification.
				// Return it on the receive path before consuming the next DATA record.
				return 0, sctp.MsgInfo{}, &TransportRestartError{
					AssociationID:   uint32(ev.AssocID),
					InboundStreams:  ev.InStreams,
					OutboundStreams: ev.OutStreams,
				}
			}
		case *sctp.PartialDelivery:
			// RFC 6458 §6.1.7: caller-subscribed partial delivery abort
			// invalidates the incomplete Diameter message on that stream.
			return 0, sctp.MsgInfo{}, fmt.Errorf("diam: SCTP partial delivery aborted on stream %d: %w", ev.Stream, sctp.ErrMessageInterrupted)
		}
	}
}

// diameterSCTPListenConfig returns the default SCTP configuration for
// listeners. Both listeners and dialed associations subscribe to
// EventAssocChange before setup (RFC 6458 §§4.1.4, 6.2.2; RFC 9260 §5.2.4).
func diameterSCTPListenConfig() *sctp.Config {
	return diameterSCTPConfig()
}

// diameterSCTPConfig applies the association defaults before dial or listen.
// RFC 6458 §§8.1.3, 8.1.5, 8.1.19 and 8.1.31 define these socket options;
// RFC 6733 §2.1.1 assigns Diameter PPID 46. Both dialed and listened sockets
// subscribe to EventAssocChange so peer restarts cannot reuse stale Diameter
// generations (RFC 9260 §5.2.4; RFC 6458 §6.1.1).
func diameterSCTPConfig() *sctp.Config {
	return &sctp.Config{
		InitMsg:        sctp.InitMsg{OutStreams: MaxOutboundSCTPStreams, MaxInStreams: MaxInboundSCTPStreams},
		NoDelay:        new(true),
		DelayedSACK:    &sctp.DelayedSACK{Frequency: 1},
		DefaultSndInfo: &sctp.SndInfo{PPID: DiameterPPID},
		// RFC 3758 §4.2 recommends disabling PR-SCTP by default.
		PartialReliability: new(false),
		Notifications:      []sctp.EventType{sctp.EventAssocChange},
	}
}

func buildSCTPConfig(override *SCTPConfig, partialReliability bool) *sctp.Config {
	cfg := diameterSCTPConfig()
	cfg.PartialReliability = new(partialReliability)
	if override == nil {
		return cfg
	}
	if override.InboundStreams > 0 {
		cfg.InitMsg.MaxInStreams = override.InboundStreams
	}
	if override.OutboundStreams > 0 {
		cfg.InitMsg.OutStreams = override.OutboundStreams
	}
	if override.NoDelay != nil {
		cfg.NoDelay = new(*override.NoDelay)
	}
	if override.DelayedSACK != nil {
		ds := *override.DelayedSACK
		cfg.DelayedSACK = &ds
	}
	if override.ReadBuffer != nil {
		cfg.ReadBuffer = new(*override.ReadBuffer)
	}
	if override.WriteBuffer != nil {
		cfg.WriteBuffer = new(*override.WriteBuffer)
	}
	if override.CloseTimeout != 0 {
		cfg.CloseTimeout = override.CloseTimeout
	}
	if override.PartialReliability != nil {
		cfg.PartialReliability = new(*override.PartialReliability)
	}
	return cfg
}

type streamBuffer struct {
	*bytes.Buffer
	stream uint
	idx    int
}

type streams struct {
	streamMap  map[uint]*streamBuffer
	streamHeap []*streamBuffer
}

// Go Heap interface implementation
func (pq *streams) Len() int {
	return len(pq.streamHeap)
}

func (pq *streams) Less(i, j int) bool {
	return pq.streamHeap[i].Len() > pq.streamHeap[j].Len()
}

func (pq *streams) Swap(i, j int) {
	pq.streamHeap[i], pq.streamHeap[j] = pq.streamHeap[j], pq.streamHeap[i]
	pq.streamHeap[i].idx = i
	pq.streamHeap[j].idx = j
}

func (pq *streams) Push(x interface{}) {
	sb := x.(*streamBuffer)
	if _, ok := pq.streamMap[sb.stream]; ok {
		panic("pushing an existing stream " + strconv.Itoa(int(sb.stream)))
	}
	sb.idx = len(pq.streamHeap)
	pq.streamHeap = append(pq.streamHeap, sb)
	if pq.streamMap == nil {
		pq.streamMap = map[uint]*streamBuffer{sb.stream: sb}
	} else {
		pq.streamMap[sb.stream] = sb
	}
}

func (pq *streams) Pop() interface{} {
	n := len(pq.streamHeap)
	sb := pq.streamHeap[n-1]
	delete(pq.streamMap, sb.stream)
	pq.streamHeap[n-1] = nil
	pq.streamHeap = pq.streamHeap[0 : n-1]
	sb.idx = -1
	return sb
}

// SCTPConn - MultistreamConn implementation for SCTP.
type SCTPConn struct {
	*sctp.Conn

	receiver     sctpMessageReceiver
	restartAware bool

	streamBuffMu       sync.Mutex
	s                  *streams
	maxBufferedBytes   int
	maxBufferedStreams int
	bufferedBytes      int
	// pendingRestart shares the buffer lock so it fences buffered reads too.
	pendingRestart  error
	receiving       bool
	readCond        *sync.Cond
	readEpoch       uint64
	readErr         error
	mu              sync.RWMutex
	currStream      uint
	wmu             sync.RWMutex
	writerStream    uint
	outStreamsState atomic.Uint64 // high 48 bits: restart epoch, low 16 bits: cached outbound streams
	statusFn        func() (*sctp.Status, error)
	errorHandler    atomic.Pointer[MutistreamConnErrorHandler]
}

// NewSCTPConn wraps a go-sctp connection the caller opened as a
// MultistreamConn. It applies the two latency settings that Dial, Listen and
// MultistreamListen give every association through their sctp.Config:
// SCTP_NODELAY (RFC 6458 §8.1.5), so small Diameter messages are sent at
// once instead of being coalesced, and a delayed-SACK frequency of 1
// (RFC 6458 §8.1.19), so every packet is acknowledged without delay.
//
// Association notifications are also subscribed (RFC 6458 §6.2.2), and
// SCTP_RESTART is returned as an ordered TransportRestartError. If a supplied
// go-sctp NotificationHandler consumes notifications, it must synchronously
// return TransportRestartError for restart; a swallowed event is invisible.
//
// A failure to apply a setting or subscription is returned, as go-sctp returns it, and
// sctpConn is left open for the caller to close. Settings fixed when the
// association is set up, such as its stream counts (RFC 6458 §8.1.3), are
// chosen by whoever opens sctpConn.
// PR-SCTP negotiation is also left to whoever opened the association.
func NewSCTPConn(sctpConn *sctp.Conn) (MultistreamConn, error) {
	if sctpConn == nil {
		return nil, errors.New("diam: nil SCTP connection")
	}
	if err := sctpConn.SetNoDelay(true); err != nil {
		return nil, fmt.Errorf("diam: set SCTP_NODELAY: %w", err)
	}
	if err := sctpConn.SetDelayedSACK(&sctp.DelayedSACK{Frequency: 1}); err != nil {
		return nil, fmt.Errorf("diam: set SCTP delayed SACK: %w", err)
	}
	if err := sctpConn.Subscribe(sctp.EventAssocChange, true); err != nil {
		return nil, fmt.Errorf("diam: subscribe SCTP association changes: %w", err)
	}
	return newRestartSCTPConn(sctpConn), nil
}

// newSCTPConn wraps a connection without changing socket options.
func newSCTPConn(sctpConn *sctp.Conn) *SCTPConn {
	msc := &SCTPConn{Conn: sctpConn, receiver: sctpConn, s: &streams{}, currStream: InvalidStreamID, writerStream: InvalidStreamID}
	msc.readCond = sync.NewCond(&msc.streamBuffMu)
	return msc
}

// newRestartSCTPConn wraps an association whose EventAssocChange subscription
// was applied before listen/dial, or subscribed by NewSCTPConn.
func newRestartSCTPConn(conn *sctp.Conn) *SCTPConn {
	msc := newSCTPConn(conn)
	msc.restartAware = true
	return msc
}

// SetStreamBufferLimits configures aggregate bounds for unread non-active SCTP
// stream buffers. Non-positive values remove the respective cap.
func (msc *SCTPConn) SetStreamBufferLimits(maxBytes, maxStreams int) {
	msc.streamBuffMu.Lock()
	msc.maxBufferedBytes = maxBytes
	msc.maxBufferedStreams = maxStreams
	msc.streamBuffMu.Unlock()
}

const (
	sctpStreamEpochStep uint64 = 1 << 16
	sctpStreamCountMask uint64 = math.MaxUint16
)

func (msc *SCTPConn) advanceOutboundStreams(count uint16) {
	for {
		cur := msc.outStreamsState.Load()
		next := ((cur &^ sctpStreamCountMask) + sctpStreamEpochStep) | uint64(count)
		if msc.outStreamsState.CompareAndSwap(cur, next) {
			return
		}
	}
}

// OutboundStreams returns the negotiated outbound SCTP stream count for this
// association, or 0 if unavailable.
func (msc *SCTPConn) OutboundStreams() uint16 {
	state := msc.outStreamsState.Load()
	if cached := uint16(state & sctpStreamCountMask); cached > 0 {
		return cached
	}
	var (
		st  *sctp.Status
		err error
	)
	if msc.statusFn != nil {
		st, err = msc.statusFn()
	} else {
		if msc.Conn == nil {
			return 0
		}
		st, err = msc.Status()
	}
	if err != nil || st == nil || st.OutStreams == 0 {
		return 0
	}
	// Publish atomically only if no restart/reset changed the epoch since state
	// was observed; otherwise prefer the newer epoch's stream count if known.
	next := (state &^ sctpStreamCountMask) | uint64(st.OutStreams)
	if msc.outStreamsState.CompareAndSwap(state, next) {
		return st.OutStreams
	}
	if updated := uint16(msc.outStreamsState.Load() & sctpStreamCountMask); updated > 0 {
		return updated
	}
	return st.OutStreams
}

func (msc *SCTPConn) validateExplicitStream(stream uint) (uint16, error) {
	if stream == InvalidStreamID {
		return 0, nil
	}
	if stream > math.MaxUint16 {
		return 0, fmt.Errorf("%w: %d exceeds uint16 maximum", ErrInvalidStream, stream)
	}
	if out := msc.OutboundStreams(); out > 0 && stream >= uint(out) {
		return 0, fmt.Errorf("%w: stream %d >= negotiated outbound streams %d", ErrInvalidStream, stream, out)
	}
	return uint16(stream), nil
}

func (msc *SCTPConn) resolveWriteStream() (uint16, error) {
	msc.wmu.RLock()
	stream := msc.writerStream
	msc.wmu.RUnlock()
	if stream != InvalidStreamID {
		return msc.validateExplicitStream(stream)
	}
	// Automatic stream selection borrows the last inbound stream if valid for
	// outbound transmission; otherwise RFC 6733 §2.1.1 permits falling back to
	// a valid outbound stream when inbound/outbound counts are asymmetric.
	stream = msc.CurrentStream()
	if stream == InvalidStreamID {
		return 0, nil
	}
	if out := msc.OutboundStreams(); out > 0 {
		if stream >= uint(out) {
			stream %= uint(out)
		}
		return uint16(stream), nil
	}
	if stream > math.MaxUint16 {
		return 0, nil
	}
	return uint16(stream), nil
}

func (msc *SCTPConn) recvData(b []byte) (int, sctp.MsgInfo, error) {
	receiver := msc.receiver
	if receiver == nil {
		receiver = msc.Conn
	}
	n, info, err := recvSCTPData(receiver, b, msc.restartAware)
	var restart *TransportRestartError
	if errors.As(err, &restart) {
		msc.streamBuffMu.Lock()
		msc.pendingRestart = err
		msc.advanceOutboundStreams(restart.OutboundStreams)
		msc.readCond.Broadcast()
		msc.streamBuffMu.Unlock()
	}
	return n, info, err
}

// ResetForRestart discards the retired generation's fragments and stream
// selections. The caller must finish its outer read before calling this method.
// The marker remains latched until reset, preventing subsequent DATA reads.
func (msc *SCTPConn) ResetForRestart() {
	msc.ResetCurrentStream()
	msc.ResetWriterStream()
	msc.streamBuffMu.Lock()
	defer msc.streamBuffMu.Unlock()
	for msc.receiving {
		msc.readCond.Wait()
	}
	var restart *TransportRestartError
	var outStreams uint16
	if errors.As(msc.pendingRestart, &restart) && restart.OutboundStreams > 0 {
		outStreams = restart.OutboundStreams
	}
	msc.advanceOutboundStreams(outStreams)
	msc.s = &streams{}
	msc.bufferedBytes = 0
	msc.pendingRestart = nil
	msc.readCond.Broadcast()
}

// beginRead consumes buffered bytes or claims the single wire receiver. A
// queued reader wakes when its buffer changes, even while another stream owns
// the receiver. A receive failure applies to callers already waiting; later
// calls may retry, for example after clearing a read deadline.
func (msc *SCTPConn) beginRead(b []byte, stream uint) (n int, receivedStream uint, err error, receive bool) {
	msc.streamBuffMu.Lock()
	defer msc.streamBuffMu.Unlock()
	epoch := msc.readEpoch
	for {
		if n, stream, err, ready := msc.readBufferedLocked(b, stream); ready {
			return n, stream, err, false
		}
		if epoch != msc.readEpoch {
			return 0, stream, msc.readErr, false
		}
		if !msc.receiving {
			msc.receiving = true
			return 0, stream, nil, true
		}
		msc.readCond.Wait()
	}
}

func (msc *SCTPConn) endRead(err error) {
	msc.streamBuffMu.Lock()
	defer msc.streamBuffMu.Unlock()
	var restart *TransportRestartError
	if err != nil && !errors.As(err, &restart) {
		msc.readEpoch++
		msc.readErr = err
	}
	msc.receiving = false
	msc.readCond.Broadcast()
}

// readBufferedLocked checks the restart fence with streamBuffMu held.
// InvalidStreamID selects the longest buffer. Empty buffers are dropped
// immediately to avoid retaining oversized backing arrays across idle streams.
func (msc *SCTPConn) readBufferedLocked(b []byte, stream uint) (n int, receivedStream uint, err error, ready bool) {
	if msc.pendingRestart != nil {
		return 0, InvalidStreamID, msc.pendingRestart, true
	}
	var sb *streamBuffer
	if stream == InvalidStreamID {
		if msc.s.Len() > 0 {
			sb = msc.s.streamHeap[0]
		}
	} else {
		sb = msc.s.streamMap[stream]
	}
	if sb == nil || sb.Len() == 0 {
		return 0, stream, nil, false
	}
	n, err = sb.Read(b)
	msc.bufferedBytes -= n
	if msc.bufferedBytes < 0 {
		msc.bufferedBytes = 0
	}
	if sb.Len() == 0 {
		heap.Remove(msc.s, sb.idx)
	} else {
		heap.Fix(msc.s, sb.idx)
	}
	return n, sb.stream, err, true
}

func (msc *SCTPConn) notifyReadError(err error) {
	if err == nil {
		return
	}
	var restart *TransportRestartError
	if errors.As(err, &restart) {
		return
	}
	if h := msc.errorHandler.Load(); h != nil && *h != nil {
		(*h)(msc, err)
	}
}

// ReadAny reads data from any association's stream (if available).
// Returns number of bytes read and the stream number.
func (msc *SCTPConn) ReadAny(b []byte) (n int, stream uint, err error) {
	if n, stream, err, receive := msc.beginRead(b, InvalidStreamID); !receive {
		return n, stream, err
	}
	var receiveErr error
	// Defers run LIFO: endRead releases receiving and wakes queued readers
	// before notifyReadError invokes the registered error handler once.
	defer func() { msc.notifyReadError(err) }()
	defer func() { msc.endRead(receiveErr) }()
	var info sctp.MsgInfo
	n, info, err = msc.recvData(b)
	receiveErr = err
	if n < 0 {
		n = 0
	}
	stream = uint(info.Rcv.Stream)
	// shortcut for non empty stream buffer
	n, err = msc.verifyStreamBuff(b, n, stream, err)
	return
}

// SetErrorHandler sets reader error notification handler,
// it'll be called on any read IO error for the connection.
func (msc *SCTPConn) SetErrorHandler(h MutistreamConnErrorHandler) {
	if h == nil {
		msc.errorHandler.Store(nil)
		return
	}
	msc.errorHandler.Store(&h)
}

// ReadStream reads data from the specified association's stream.
func (msc *SCTPConn) ReadStream(b []byte, stream uint) (n int, err error) {
	if n, _, err, receive := msc.beginRead(b, stream); !receive {
		return n, err
	}
	var receiveErr error
	defer func() { msc.notifyReadError(err) }()
	defer func() { msc.endRead(receiveErr) }()
	var info sctp.MsgInfo
	var currStream uint
	for {
		msc.streamBuffMu.Lock()
		n, _, err, ready := msc.readBufferedLocked(b, stream)
		msc.streamBuffMu.Unlock()
		if ready {
			return n, err
		}
		n, info, err = msc.recvData(b)
		receiveErr = err
		if n <= 0 {
			return 0, err
		}

		currStream = uint(info.Rcv.Stream)
		// Keep byte reassembly across SCTP messages on each stream.
		if currStream == stream {
			// A concurrent read may have buffered data while RecvMsg was waiting.
			return msc.verifyStreamBuff(b, n, stream, err)
		}
		rb := b[0:n]
		msc.streamBuffMu.Lock()
		bufErr := msc.bufferStreamDataLocked(rb, currStream)
		msc.streamBuffMu.Unlock()
		if bufErr != nil {
			receiveErr = bufErr
			return 0, bufErr
		}
		if err != nil {
			return 0, err
		}
	}
}

// ReadAtLeast reads into b from the stream until it has read at least min bytes.
// It returns the number of bytes copied and an error if fewer bytes were read.
// If min is greater than the length of buf, ReadAtLeast returns ErrShortBuffer.
func (msc *SCTPConn) ReadAtLeast(buf []byte, min int, strm uint) (n int, stream uint, err error) {
	if len(buf) < min {
		return 0, InvalidStreamID, io.ErrShortBuffer
	}
	var nn int
	if strm == InvalidStreamID {
		nn, stream, err = msc.ReadAny(buf)
		n += nn
	} else {
		stream = strm
	}
	for n < min && err == nil {
		nn, err = msc.ReadStream(buf[n:], stream)
		n += nn
	}
	if n >= min {
		err = nil
	} else if n > 0 && err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return
}

// verifyStreamBuff checks if there is ready buffered data for the stream already,
// pipes b through the same buffer if there is and re-reads b from the beginning of the buffer.
func (msc *SCTPConn) verifyStreamBuff(b []byte, n int, stream uint, currErr error) (int, error) {
	var restart *TransportRestartError
	if errors.As(currErr, &restart) {
		return 0, currErr
	}
	msc.streamBuffMu.Lock()
	defer msc.streamBuffMu.Unlock()
	if sb, ok := msc.s.streamMap[stream]; ok && sb.Len() > 0 {
		sb.Write(b[0:n])
		msc.bufferedBytes += n
		rn, rerr := sb.Read(b)
		msc.bufferedBytes -= rn
		if msc.bufferedBytes < 0 {
			msc.bufferedBytes = 0
		}
		if sb.Len() == 0 {
			heap.Remove(msc.s, sb.idx)
		} else {
			heap.Fix(msc.s, sb.idx)
		}
		return rn, rerr
	}
	return n, currErr
}

// bufferStreamDataLocked buffers b into the corresponding stream buffer while
// enforcing configured stream-buffer limits before growing buffers.
func (msc *SCTPConn) bufferStreamDataLocked(b []byte, stream uint) error {
	if len(b) == 0 {
		return nil
	}
	sb, ok := msc.s.streamMap[stream]
	if !ok && msc.maxBufferedStreams > 0 && len(msc.s.streamMap) >= msc.maxBufferedStreams {
		return fmt.Errorf("%w: buffered SCTP streams exceeds limit %d", ErrDecodeLimit, msc.maxBufferedStreams)
	}
	if msc.maxBufferedBytes > 0 && (len(b) > msc.maxBufferedBytes || msc.bufferedBytes > msc.maxBufferedBytes-len(b)) {
		return fmt.Errorf("%w: buffered SCTP stream bytes exceeds limit %d", ErrDecodeLimit, msc.maxBufferedBytes)
	}
	if ok {
		sb.Write(b)
		heap.Fix(msc.s, sb.idx)
	} else {
		sb = &streamBuffer{Buffer: new(bytes.Buffer), stream: stream}
		sb.Write(b)
		heap.Push(msc.s, sb)
	}
	msc.bufferedBytes += len(b)
	msc.readCond.Broadcast()
	return nil
}

// WriteStream writes data to the association's stream.
func (msc *SCTPConn) WriteStream(b []byte, stream uint) (int, error) {
	sid, err := msc.validateExplicitStream(stream)
	if err != nil {
		return 0, err
	}
	info := &sctp.SndInfo{PPID: DiameterPPID, Stream: sid}
	return msc.SendMsg(b, sctp.SendOptions{Info: info})
}

// WriteStreamContext writes data to the association's stream honoring ctx.
func (msc *SCTPConn) WriteStreamContext(ctx context.Context, b []byte, stream uint) (int, error) {
	sid, err := msc.validateExplicitStream(stream)
	if err != nil {
		return 0, err
	}
	info := &sctp.SndInfo{PPID: DiameterPPID, Stream: sid}
	return msc.SendMsgContext(ctx, b, sctp.SendOptions{Info: info})
}

// CurrentStream returns the last stream read by Read 'adaptor'.
func (msc *SCTPConn) CurrentStream() uint {
	msc.mu.RLock()
	defer msc.mu.RUnlock()
	return msc.currStream
}

// ResetCurrentStream resets current read stream so the next Read adaptor call will read from any stream.
func (msc *SCTPConn) ResetCurrentStream() {
	msc.mu.Lock()
	msc.currStream = InvalidStreamID
	msc.mu.Unlock()
}

// SetCurrentStream sets current read stream so the next Read adaptor call will be forced to read from it.
func (msc *SCTPConn) SetCurrentStream(stream uint) uint {
	msc.mu.Lock()
	stream, msc.currStream = msc.currStream, stream
	msc.mu.Unlock()
	return stream
}

// CurrentWriterStream returns the stream that the next call to Write adaptor will be used for writing.
func (msc *SCTPConn) CurrentWriterStream() uint {
	msc.wmu.RLock()
	defer msc.wmu.RUnlock()
	return msc.writerStream
}

// ResetWriterStream resets current write stream so the next Write adaptor call
// will use either the current Read stream (if set) or the protocol specific
// default stream to write to.
func (msc *SCTPConn) ResetWriterStream() {
	msc.wmu.Lock()
	msc.writerStream = InvalidStreamID
	msc.wmu.Unlock()
}

// SetWriterStream sets current write stream so the next Write adaptor call
// will use it.
func (msc *SCTPConn) SetWriterStream(stream uint) uint {
	msc.wmu.Lock()
	stream, msc.writerStream = msc.writerStream, stream
	msc.wmu.Unlock()
	return stream
}

// Read 'adaptor' reads data from the specified association while maintaining stream continuity.
// Read implements io.Reader interface on multi-stream protocols for stream unaware (legacy) applications.
// Read will guarantee that every read into a single buffer 'b' is sourced from a single stream and that
// multiple consecutive & concurrent reads will continue from the same stream between calls to ResetCurrentStream or
// SetCurrentStream.
func (msc *SCTPConn) Read(b []byte) (n int, err error) {
	for {
		msc.mu.RLock()
		strm := msc.currStream
		msc.mu.RUnlock()

		if strm == InvalidStreamID {
			n, strm, err = msc.ReadAny(b)
			if err != nil {
				return n, err
			}
			msc.mu.Lock()
			if msc.currStream == InvalidStreamID {
				msc.currStream = strm
				msc.mu.Unlock()
				return n, nil
			}
			if msc.currStream == strm {
				msc.mu.Unlock()
				return n, nil
			}
			// Another concurrent reader selected a different stream while ReadAny ran;
			// buffer these bytes for strm and loop to read from currStream.
			msc.streamBuffMu.Lock()
			bufErr := msc.bufferStreamDataLocked(b[0:n], strm)
			msc.streamBuffMu.Unlock()
			msc.mu.Unlock()
			if bufErr != nil {
				return 0, bufErr
			}
			continue
		}
		return msc.ReadStream(b, strm)
	}
}

// Write writes data to the association while maintaining stream continuity.
// The write stream will be selected in the following order:
//  1. If current write stream is set (is not InvalidStreamID), it'll be used for writing.
//  2. If current read stream is set, it'll be used for writing (remapped into
//     negotiated outbound streams per RFC 6733 §2.1.1 if asymmetric).
//  3. If neither current write nor current read streams are set, write will use default
//     protocol stream (0 for the current SCTP implementation).
func (msc *SCTPConn) Write(b []byte) (int, error) {
	sid, err := msc.resolveWriteStream()
	if err != nil {
		return 0, err
	}
	info := &sctp.SndInfo{PPID: DiameterPPID, Stream: sid}
	return msc.SendMsg(b, sctp.SendOptions{Info: info})
}

// WriteContext writes data to the association honoring ctx using the same
// stream-selection rules as Write.
func (msc *SCTPConn) WriteContext(ctx context.Context, b []byte) (int, error) {
	sid, err := msc.resolveWriteStream()
	if err != nil {
		return 0, err
	}
	info := &sctp.SndInfo{PPID: DiameterPPID, Stream: sid}
	return msc.SendMsgContext(ctx, b, sctp.SendOptions{Info: info})
}

// Dial connects to the address on the named SCTP network.
func (d sctpDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

// Dial - SCTP dial for stream unaware apps.
func (d sctpSingleStreamDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

// Accept implements the Accept method in the listener interface for sctpListener (see: MultistreamListen).
func (l sctpListener) Accept() (net.Conn, error) {
	conn, err := l.AcceptSCTP()
	if err != nil {
		return nil, err
	}
	return newRestartSCTPConn(conn), nil
}
