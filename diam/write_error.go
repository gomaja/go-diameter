package diam

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
)

// WriteStage identifies where a Diameter write failed.
type WriteStage uint8

const (
	// WriteQueue indicates the write failed while queued before reaching the
	// connection's physical write gate (for example, an outbound session queue).
	WriteQueue WriteStage = iota
	// WriteGate indicates the write failed before entering transport I/O
	// (while waiting for or validating the connection's write gate).
	WriteGate
	// WriteTransport indicates the write failed during transport deadline
	// setup or socket I/O.
	WriteTransport
)

// String returns a human-readable stage name.
func (s WriteStage) String() string {
	switch s {
	case WriteQueue:
		return "queue"
	case WriteGate:
		return "gate"
	case WriteTransport:
		return "transport"
	default:
		return fmt.Sprintf("WriteStage(%d)", uint8(s))
	}
}

// DeliveryState reports what is known about wire transmission of a failed write.
type DeliveryState uint8

const (
	// NotSent indicates the message was definitely not handed to the transport.
	NotSent DeliveryState = iota
	// Sent indicates the transport accepted the complete message.
	Sent
	// DeliveryUnknown indicates part or all of the message may have been handed
	// to the transport before the error was observed.
	DeliveryUnknown
)

// String returns a human-readable delivery state name.
func (d DeliveryState) String() string {
	switch d {
	case NotSent:
		return "not_sent"
	case Sent:
		return "sent"
	case DeliveryUnknown:
		return "delivery_unknown"
	default:
		return fmt.Sprintf("DeliveryState(%d)", uint8(d))
	}
}

// WriteError describes a failed Diameter write together with the stage where it
// failed and whether bytes may have reached the transport. It unwraps to Err so
// existing errors.Is and errors.As checks continue to work.
type WriteError struct {
	Stage    WriteStage
	Delivery DeliveryState
	Err      error
}

func (e *WriteError) Error() string {
	if e == nil || e.Err == nil {
		return "diam: write failed"
	}
	return e.Err.Error()
}

func (e *WriteError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Timeout reports whether the underlying write error is a timeout error,
// implementing net.Error for callers that inspect timeouts directly.
func (e *WriteError) Timeout() bool {
	return e != nil && isTimeoutError(e.Err)
}

// Temporary reports whether the underlying write error implements Temporary()
// and returns true.
func (e *WriteError) Temporary() bool {
	if e == nil || e.Err == nil {
		return false
	}
	var temp interface{ Temporary() bool }
	return errors.As(e.Err, &temp) && temp.Temporary()
}

// ErrInvalidStream reports an SCTP stream identifier outside the representable
// 16-bit range or the association's negotiated outbound stream count.
var ErrInvalidStream = errors.New("diam: invalid SCTP stream")

// SCTPWriteTimeoutPolicy controls how Server handles a confirmed zero-byte
// transport write timeout on an SCTP (MultistreamConn) connection.
type SCTPWriteTimeoutPolicy uint8

const (
	// SCTPWriteTimeoutClose retires and closes a stalled SCTP association when
	// a configured transport write timeout expires (default). This matches the
	// fail-fast behavior of stalled byte streams and bounds concurrent writer
	// wait times.
	SCTPWriteTimeoutClose SCTPWriteTimeoutPolicy = iota
	// SCTPWriteTimeoutKeep keeps the SCTP association open after a confirmed
	// zero-byte transport write timeout. Association-fatal errors and
	// unexpected partial writes still close the association.
	SCTPWriteTimeoutKeep
)

func wrapWriteError(stage WriteStage, delivery DeliveryState, err error) error {
	if err == nil {
		return nil
	}
	var existing *WriteError
	if errors.As(err, &existing) {
		return err
	}
	return &WriteError{Stage: stage, Delivery: delivery, Err: err}
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// isTransportWriteTimeout reports whether err represents a transport write
// timeout (including synthetic MultistreamConn implementations returning
// context.DeadlineExceeded while the caller's context is still live), rather
// than a caller-owned context cancellation or deadline expiry.
func isTransportWriteTimeout(err error, ctx context.Context, fromTimeout, callerTimedOut bool) bool {
	if err == nil || callerTimedOut || errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return fromTimeout || ctx == nil || ctx.Err() == nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ctx == nil || ctx.Err() == nil || fromTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return ctx == nil || ctx.Err() == nil || fromTimeout
	}
	return false
}

// isFatalSCTPWriteError reports whether err indicates the SCTP association or
// socket itself is broken or shut down rather than a per-message rejection
// (such as EMSGSIZE, ErrInvalidStream, or caller cancellation with zero bytes).
func isFatalSCTPWriteError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.ErrShortWrite) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrClosedPipe) {
		return true
	}
	for _, sentinel := range [...]syscall.Errno{
		syscall.EPIPE,
		syscall.ESHUTDOWN,
		syscall.ECONNRESET,
		syscall.ECONNABORTED,
		syscall.ENOTCONN,
		syscall.ETIMEDOUT,
		syscall.EHOSTUNREACH,
		syscall.ENETUNREACH,
		syscall.ENETDOWN,
		syscall.ENETRESET,
		syscall.ECONNREFUSED,
		syscall.EBADF,
	} {
		if errors.Is(err, sentinel) {
			return true
		}
	}
	return false
}
