package diam

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
)

const (
	// RFC 6083 §§1.1, 3.2, 4.1 limit the application message, excluding record overhead.
	MaxDTLSSCTPMessageBytes = 1 << 14
	// IANA SCTP Payload Protocol Identifiers, RFC 6733 §2.1.1.
	DiameterSCTPPPID     uint32 = 46
	DiameterDTLSSCTPPPID uint32 = 47
)

// MessageInfo describes the received user message.
type MessageInfo struct {
	Stream    uint16
	PPID      uint32
	Unordered bool
}

// SendOptions selects a stream when Explicit is set. Otherwise answers
// inherit the request stream, remapped for asymmetric associations.
type SendOptions struct {
	Stream    uint16
	Explicit  bool
	Unordered bool
}

// messageConn transfers a complete record or returns a terminal error.
type messageConn interface {
	ReadMessage([]byte) (int, MessageInfo, error)
	WriteMessage(context.Context, []byte, MessageInfo) (int, error)
}

type maxMessageSizer interface{ MaxMessageSize() int }
type transportKind interface{ Transport() Transport }
type streamCounts interface{ Streams() StreamInfo }
type unorderedKey struct{}

var ErrInvalidPPID = errors.New("diam: invalid PPID")
var ErrMessageTooLarge = errors.New("diam: message exceeds transport limit")

type MessageSizeError struct {
	Transport Transport
	Size      int
	Maximum   int
}

func (e *MessageSizeError) Error() string {
	return fmt.Sprintf("%v: %s: %d bytes (maximum %d)", ErrMessageTooLarge, e.Transport, e.Size, e.Maximum)
}
func (e *MessageSizeError) Unwrap() error { return ErrMessageTooLarge }

func kindOf(w io.Writer) Transport {
	if c, ok := w.(Conn); ok {
		if k, ok := ConnAs[transportKind](c); ok {
			return k.Transport()
		}
	}
	if k, ok := w.(transportKind); ok {
		return k.Transport()
	}
	return 0
}

func messageLimit(w io.Writer) int {
	var limit int
	if c, ok := w.(Conn); ok {
		if s, ok := ConnAs[maxMessageSizer](c); ok {
			limit = s.MaxMessageSize()
		}
	} else if s, ok := w.(maxMessageSizer); ok {
		limit = s.MaxMessageSize()
	}
	if kindOf(w) == DTLSOverSCTP && (limit <= 0 || limit > MaxDTLSSCTPMessageBytes) {
		return MaxDTLSSCTPMessageBytes
	}
	return max(0, limit)
}

// MaxMessageSize returns the transport application limit, or zero if unbounded.
func MaxMessageSize(c Conn) int         { return messageLimit(c) }
func (w *response) MaxMessageSize() int { return messageLimit(w.conn.rwc) }

// CheckMessageSize rejects impossible writes before reserving resources.
func CheckMessageSize(w io.Writer, size int) error {
	if limit := messageLimit(w); limit > 0 && size > limit {
		observeWriteRejection(w, ErrMessageTooLarge, 0, size)
		return &WriteError{Stage: WriteGate, Delivery: NotSent, Err: &MessageSizeError{Transport: kindOf(w), Size: size, Maximum: limit}}
	}
	return nil
}

// ValidateStream checks a watchdog selection against the live association.
// RFC 9260 §§5.1.1, 6.5 number streams from zero through count-1.
func ValidateStream(c Conn, stream uint) error {
	if stream >= math.MaxUint16 {
		return fmt.Errorf("%w: watchdog stream %d exceeds SCTP maximum %d", ErrInvalidStream, stream, math.MaxUint16-1)
	}
	if c == nil || stream == 0 {
		return nil
	}
	if out := outboundStreamsFor(c); out != 0 {
		if stream >= uint(out) {
			return fmt.Errorf("%w: watchdog stream %d out of range for %d negotiated SCTP outbound streams", ErrInvalidStream, stream, out)
		}
		return nil
	}
	for raw := c.Connection(); raw != nil; {
		if isMessageTransport(raw) {
			return fmt.Errorf("%w: negotiated SCTP outbound stream count unavailable for watchdog stream %d", ErrInvalidStream, stream)
		}
		u, ok := raw.(interface{ NetConn() net.Conn })
		if !ok {
			break
		}
		raw = u.NetConn()
	}
	return nil
}

func isMessageTransport(raw net.Conn) bool {
	_, native := raw.(messageConn)
	_, multi := raw.(MultistreamConn)
	return native || multi
}

type ppidError struct {
	info      MessageInfo
	transport string
}

func (e *ppidError) Error() string {
	return fmt.Sprintf("diam: invalid %s PPID %d", e.transport, e.info.PPID)
}
func (e *ppidError) Unwrap() error { return ErrInvalidPPID }

func observeWriteRejection(writer io.Writer, err error, stream uint, size int) {
	if c, ok := writer.(Conn); ok {
		if w, ok := ConnAs[*response](c); ok {
			w.conn.frameFailure(err, DirectionOutbound, MessageInfo{Stream: uint16(stream)}, size)
		}
	}
}
