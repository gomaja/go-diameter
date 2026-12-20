// Copyright 2013-2020 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package diam

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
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
	DiameterPPID = DiameterSCTPPPID
)

type sctpDialer struct {
	LocalAddr          *sctp.Addr
	Timeout            time.Duration
	PartialReliability bool
	Config             *SCTPConfig
}

type sctpListener struct {
	*sctp.Listener
	allowZero bool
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
		n = min(n, sctp.NotificationReassemblyLimit-len(notification))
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
		case *sctp.Shutdown:
			return 0, sctp.MsgInfo{}, io.EOF
		case *sctp.SendFailed:
			// RFC 6458 §6.1.11 reports a previous send, never a new DATA record.
			continue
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

// SCTPConn owns the association's sole record receiver.
type SCTPConn struct {
	*sctp.Conn
	receiver        sctpMessageReceiver
	restartAware    bool
	allowZero       bool
	receiveMu       sync.Mutex
	receiveErr      error
	outStreamsState atomic.Uint64 // epoch, inbound and outbound counts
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
	msc := &SCTPConn{Conn: sctpConn, receiver: sctpConn}
	return msc
}

// newRestartSCTPConn wraps an association whose EventAssocChange subscription
// was applied before listen/dial, or subscribed by NewSCTPConn.
func newRestartSCTPConn(conn *sctp.Conn) *SCTPConn {
	msc := newSCTPConn(conn)
	msc.restartAware = true
	return msc
}

func (msc *SCTPConn) publishStreams(in, out uint16) {
	for {
		cur := msc.outStreamsState.Load()
		next := ((cur>>32)+1)<<32 | uint64(in)<<16 | uint64(out)
		if msc.outStreamsState.CompareAndSwap(cur, next) {
			return
		}
	}
}

func (msc *SCTPConn) Streams() StreamInfo {
	state := msc.outStreamsState.Load()
	if uint16(state) == 0 {
		var st *sctp.Status
		var err error
		if msc.statusFn != nil {
			st, err = msc.statusFn()
		} else if msc.Conn != nil {
			st, err = msc.Status()
		}
		if err == nil && st != nil {
			msc.outStreamsState.CompareAndSwap(state, state|uint64(st.InStreams)<<16|uint64(st.OutStreams))
		}
		state = msc.outStreamsState.Load()
	}
	return StreamInfo{Inbound: uint16(state >> 16), Outbound: uint16(state)}
}
func (msc *SCTPConn) OutboundStreams() uint16 { return msc.Streams().Outbound }
func (*SCTPConn) Transport() Transport        { return SCTP }

func (msc *SCTPConn) validateExplicitStream(stream uint) (uint16, error) {
	if stream == InvalidStreamID {
		return 0, nil
	}
	if stream >= math.MaxUint16 {
		return 0, fmt.Errorf("%w: %d exceeds uint16 maximum", ErrInvalidStream, stream)
	}
	if out := msc.OutboundStreams(); out > 0 && stream >= uint(out) {
		return 0, fmt.Errorf("%w: stream %d >= negotiated outbound streams %d", ErrInvalidStream, stream, out)
	}
	return uint16(stream), nil
}

// ResetForRestart releases the receive fence only after generation renewal.
func (msc *SCTPConn) ResetForRestart() {
	msc.receiveMu.Lock()
	defer msc.receiveMu.Unlock()
	var restart *TransportRestartError
	if errors.As(msc.receiveErr, &restart) {
		msc.publishStreams(restart.InboundStreams, restart.OutboundStreams)
		msc.receiveErr = nil
	}
}

// ReadMessage consumes exactly one SCTP record. A short destination is terminal.
func (msc *SCTPConn) ReadMessage(dst []byte) (int, MessageInfo, error) {
	return msc.receiveRecord(dst, nil)
}

// RFC 6458 §§5.3.5, 6: only MSG_EOR completes the record. grow transfers
// the prefix to admitted storage without releasing receive ownership.
func (msc *SCTPConn) receiveRecord(dst []byte, grow func([]byte) ([]byte, error)) (n int, info MessageInfo, err error) {
	msc.receiveMu.Lock()
	defer func() { msc.notifyReadError(err) }()
	// Once a prefix has been consumed, a failed read must never let a
	// later caller mistake the remainder for the start of another record.
	var partial bool
	defer func() {
		if partial && err != nil {
			msc.receiveErr = err
		}
		msc.receiveMu.Unlock()
	}()
	if msc.receiveErr != nil {
		return 0, info, msc.receiveErr
	}
	for {
		if n == len(dst) {
			if grow == nil {
				return 0, info, io.ErrShortBuffer
			}
			dst, err = grow(dst)
			if err != nil {
				return 0, info, err
			}
			grow = nil
		}
		k, meta, e := recvSCTPData(msc.receiver, dst[n:], msc.restartAware)
		if e != nil {
			var restart *TransportRestartError
			if errors.As(e, &restart) {
				msc.receiveErr = e
				msc.publishStreams(restart.InboundStreams, restart.OutboundStreams)
			} else if n != 0 && errors.Is(e, io.EOF) {
				e = io.ErrUnexpectedEOF
			}
			return 0, info, e
		}
		if k <= 0 || k > len(dst)-n {
			return 0, info, io.ErrUnexpectedEOF
		}
		partial = !meta.EOR
		// The pinned RecvMsg reports the PPID on the first piece only for I-DATA.
		part := MessageInfo{Stream: meta.Rcv.Stream, PPID: meta.Rcv.PPID, Unordered: meta.Rcv.Unordered}
		if n == 0 {
			info = part
			if info.PPID != DiameterSCTPPPID && (!msc.allowZero || info.PPID != 0) {
				return 0, info, fmt.Errorf("diam: invalid plaintext SCTP PPID %d", info.PPID)
			}
		} else if part.Stream != info.Stream || part.Unordered != info.Unordered {
			return 0, info, sctp.ErrMessageInterrupted
		}
		n += k
		if meta.EOR {
			return n, info, nil
		}
	}
}

func (msc *SCTPConn) ReadAny(b []byte) (int, uint, error) {
	n, info, err := msc.ReadMessage(b)
	return n, uint(info.Stream), err
}
func (msc *SCTPConn) Read(b []byte) (int, error) { n, _, err := msc.ReadMessage(b); return n, err }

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

// SetErrorHandler sets reader error notification handler,
// it'll be called on any read IO error for the connection.
func (msc *SCTPConn) SetErrorHandler(h MutistreamConnErrorHandler) {
	if h == nil {
		msc.errorHandler.Store(nil)
		return
	}
	msc.errorHandler.Store(&h)
}

// WriteMessage sends one user message. The socket's negotiated PR policy
// and default TTL remain in effect (RFC 6458 §§5.3.4, 5.3.7).
func (msc *SCTPConn) WriteMessage(ctx context.Context, b []byte, info MessageInfo) (int, error) {
	if _, err := msc.validateExplicitStream(uint(info.Stream)); err != nil {
		return 0, wrapWriteError(WriteGate, NotSent, err)
	}
	snd := &sctp.SndInfo{Stream: info.Stream, PPID: DiameterSCTPPPID}
	if info.Unordered {
		snd.Flags = sctp.SendUnordered
	}
	return msc.SendMsgContext(ctx, b, sctp.SendOptions{Info: snd})
}
func (msc *SCTPConn) WriteStreamContext(ctx context.Context, b []byte, stream uint) (int, error) {
	if stream == InvalidStreamID {
		stream = 0
	}
	if stream >= math.MaxUint16 {
		return 0, wrapWriteError(WriteGate, NotSent, ErrInvalidStream)
	}
	return msc.WriteMessage(ctx, b, MessageInfo{Stream: uint16(stream)})
}
func (msc *SCTPConn) WriteStream(b []byte, stream uint) (int, error) {
	return msc.WriteStreamContext(context.Background(), b, stream)
}
func (msc *SCTPConn) WriteContext(ctx context.Context, b []byte) (int, error) {
	return msc.WriteMessage(ctx, b, MessageInfo{})
}
func (msc *SCTPConn) Write(b []byte) (int, error) { return msc.WriteContext(context.Background(), b) }

// Dial connects to the address on the named SCTP network.
func (d sctpDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

// Accept implements the Accept method in the listener interface for sctpListener (see: MultistreamListen).
func (l sctpListener) Accept() (net.Conn, error) {
	conn, err := l.AcceptSCTP()
	if err != nil {
		return nil, err
	}
	msc := newRestartSCTPConn(conn)
	msc.allowZero = l.allowZero
	return msc, nil
}
