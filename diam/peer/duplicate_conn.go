package peer

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
)

// recordingConn serializes capture and sealing, never transport I/O. Capture
// precedes the write so even ambiguous delivery leaves one recoverable result.
type recordingConn struct {
	diam.Conn
	d       *duplicateSuppressor
	request diam.Header
	mu      sync.Mutex
	sealed  bool
	answer  []byte
}

func (c *recordingConn) Unwrap() diam.Conn { return c.Conn }

func (c *recordingConn) Write(b []byte) (int, error) {
	if err := c.record(b); err != nil {
		return 0, err
	}
	return c.Conn.Write(b)
}

func (c *recordingConn) WriteStream(b []byte, stream uint) (int, error) {
	if err := c.record(b); err != nil {
		return 0, err
	}
	return c.Conn.WriteStream(b, stream)
}

func (c *recordingConn) WriteContext(ctx context.Context, b []byte) (int, error) {
	if err := c.record(b); err != nil {
		return 0, err
	}
	return c.Conn.WriteContext(ctx, b)
}

func (c *recordingConn) WriteStreamContext(ctx context.Context, b []byte, stream uint) (int, error) {
	if err := c.record(b); err != nil {
		return 0, err
	}
	return c.Conn.WriteStreamContext(ctx, b, stream)
}

func (c *recordingConn) finish(e *duplicateEntry, m *Manager) {
	c.mu.Lock()
	c.sealed = true
	answer := c.answer
	c.answer = nil
	c.mu.Unlock()
	c.d.complete(e, answer, m.clockNow())
}

func (c *recordingConn) record(b []byte) error {
	if err := diam.CheckMessageSize(c.Conn, len(b)); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sealed {
		return fmt.Errorf("%w: answer already written or handler returned", ErrInvalidRequest)
	}
	// RFC 6733 §3, Verified Erratum 3805. Reject partial and concatenated
	// frames as well as answers belonging to another transaction.
	var h diam.Header
	if err := h.DecodeFromBytes(b); err != nil || int(h.MessageLength) != len(b) ||
		h.CommandFlags&(diam.RequestFlag|diam.RetransmittedFlag|0x0f) != 0 ||
		h.CommandFlags&diam.ProxiableFlag != c.request.CommandFlags&diam.ProxiableFlag ||
		h.CommandCode != c.request.CommandCode ||
		h.ApplicationID != c.request.ApplicationID || h.HopByHopID != c.request.HopByHopID ||
		h.EndToEndID != c.request.EndToEndID {
		return fmt.Errorf("%w: expected one matching Diameter answer", ErrInvalidRequest)
	}
	n, err := answerTemplate(b, nil)
	if err != nil {
		return err
	}
	c.sealed = true
	if len(b) > c.d.cfg.MaxAnswerBytes {
		return nil
	}
	raw := c.d.owner.clockNow()
	c.d.mu.Lock()
	before := c.d.evictions()
	ok := c.d.reserve(n, c.d.logicalNow(raw), nil)
	c.d.unlockAndEmit(before)
	if ok {
		c.answer = make([]byte, n)
		// The first pass validated every boundary before reserving space.
		_, _ = answerTemplate(b, c.answer)
	}
	return nil
}

// answerTemplate measures (dst == nil) or copies the complete frame except
// top-level base Proxy-Info. RFC 6733 §§4.1 and 6.2: an AVP's length excludes
// its padding, while the message length includes it.
func answerTemplate(b, dst []byte) (int, error) {
	n := diam.HeaderLength
	copy(dst, b[:n])
	var found, protocolError bool
	for rest := b[n:]; len(rest) != 0; {
		if len(rest) < 8 {
			return 0, ErrInvalidRequest
		}
		vendor := rest[4]&avp.Vbit != 0
		size := int(binary.BigEndian.Uint32(rest[4:8]) & 0xffffff)
		padded := (size + 3) &^ 3
		if size < 8 || vendor && size < 12 || padded > len(rest) {
			return 0, ErrInvalidRequest
		}
		// Vendor-Id zero is forbidden with V set (RFC 6733 §4.1.1).
		// Never retain an ambiguous base Proxy-Info in the template.
		if vendor && binary.BigEndian.Uint32(rest[8:12]) == 0 {
			return 0, ErrInvalidRequest
		}
		code := binary.BigEndian.Uint32(rest[:4])
		if !vendor && code == avp.ResultCode && !found {
			if size != 12 {
				return 0, ErrInvalidRequest
			}
			result := binary.BigEndian.Uint32(rest[8:12])
			found, protocolError = true, result >= 3000 && result < 4000
		}
		if vendor || code != avp.ProxyInfo {
			if dst != nil {
				copy(dst[n:], rest[:padded])
			}
			n += padded
		}
		rest = rest[padded:]
	}
	// RFC 6733 §§6.2, 7.1.3 and 7.2: only protocol errors carry E.
	if (b[4]&diam.ErrorFlag != 0) != protocolError {
		return 0, ErrInvalidRequest
	}
	if dst != nil {
		setAnswerLength(dst)
	}
	return n, nil
}

func setAnswerLength(wire []byte) {
	wire[1], wire[2], wire[3] = byte(len(wire)>>16), byte(len(wire)>>8), byte(len(wire))
}

func isProxyInfo(a *diam.AVP) bool {
	return a != nil && a.Code == avp.ProxyInfo && a.VendorID == 0 && a.Flags&avp.Vbit == 0
}

// As in Message.Answer, clear reserved flags recursively on the echoed wire
// image (RFC 6733 §4.1). Never mutate the retry's AVPs.
func clearEchoFlags(wire []byte, a *diam.AVP, req *diam.Message) error {
	wire[4] &^= 0x1f
	group, _ := a.Data.(*diam.GroupedAVP)
	if raw, ok := a.Data.(datatype.Grouped); ok {
		// Use the request dictionary to distinguish nested groups from opaque
		// Proxy-State bytes. Only the replay copy may be changed.
		var err error
		group, err = diam.DecodeGroupedWithSnapshot(raw, req.Header.ApplicationID, req.DictionarySnapshot())
		if err != nil {
			return err
		}
	}
	if group == nil {
		return nil
	}
	offset := 8
	if a.Flags&avp.Vbit != 0 {
		offset += 4
	}
	for _, child := range group.AVP {
		if err := clearEchoFlags(wire[offset:], child, req); err != nil {
			return err
		}
		offset += child.Len()
	}
	return nil
}

var errNoReplay = errors.New("peer: duplicate answer unavailable or expired")

func (d *duplicateSuppressor) replayBuffer(c diam.Conn, e *duplicateEntry, extra int, now time.Time) ([]byte, error) {
	d.mu.Lock()
	now = d.logicalNow(now)
	if d.closed || e.state != duplicateReady || !now.Before(e.expires) {
		d.mu.Unlock()
		return nil, errNoReplay
	}
	template := e.answer
	n := len(template) + extra
	if err := diam.CheckMessageSize(c, n); err != nil {
		d.mu.Unlock()
		return nil, err
	}
	if n > d.cfg.MaxAnswerBytes || n > diam.MaxMessageLength {
		d.mu.Unlock()
		return nil, errNoReplay
	}
	before := d.evictions()
	if !d.reserve(n, now, e) {
		// Only a sole owner can rewrite the template in place.
		if extra != 0 || e.readers != 0 {
			d.unlockAndEmit(before)
			return nil, ErrQueueFull
		}
		d.discard(e)
		d.totals.AnswerEvictions++
		d.pinnedBytes += n
		d.bytes += n
		d.unlockAndEmit(before)
		return template, nil
	}
	d.pinTemplate(e)
	d.unlockAndEmit(before)

	wire := make([]byte, n)
	copy(wire, template)

	d.releaseTemplate(e, len(template))
	return wire, nil
}

// Pin the source once across overlapping copies. Keep its FIFO position
// and prevent a single-buffer replay from modifying it under a reader.
// The caller holds d.mu.
func (d *duplicateSuppressor) pinTemplate(e *duplicateEntry) {
	if e.readers == 0 {
		d.answerBytes -= len(e.answer)
		d.pinnedBytes += len(e.answer)
	}
	e.readers++
}

func (d *duplicateSuppressor) releaseTemplate(e *duplicateEntry, size int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	e.readers--
	if e.readers != 0 || d.closed {
		return
	}
	d.pinnedBytes -= size
	if e.state == duplicateReady {
		d.answerBytes += size
	} else {
		d.bytes -= size
	}
}

func (d *duplicateSuppressor) replay(s *session, a *actor, gen uint64, req *diam.Message, e *duplicateEntry) error {
	// RFC 6733 §6.2 (Verified Erratum 4887): retain the original local
	// origins and application result, echo only this request's proxy path.
	extra := 0
	for _, field := range req.AVP {
		if isProxyInfo(field) {
			extra += field.Len()
			if extra > d.cfg.MaxAnswerBytes {
				return errNoReplay
			}
		}
	}
	wire, err := d.replayBuffer(s.handlerConn, e, extra, s.m.clockNow())
	if err != nil {
		return err
	}
	defer func() {
		d.mu.Lock()
		if !d.closed {
			d.bytes -= len(wire)
			d.pinnedBytes -= len(wire)
		}
		d.mu.Unlock()
	}()
	offset := len(wire) - extra
	for _, field := range req.AVP {
		if isProxyInfo(field) {
			if err := field.SerializeTo(wire[offset:]); err != nil {
				return err
			}
			if err := clearEchoFlags(wire[offset:], field, req); err != nil {
				return err
			}
			offset += field.Len()
		}
	}
	setAnswerLength(wire)
	binary.BigEndian.PutUint32(wire[12:16], req.Header.HopByHopID)
	wire[4] &^= diam.RetransmittedFlag

	// Match Message.resolvedWriteStream for answers (RFC 6733 §2.1.1).
	stream := req.MessageStream()
	if streams, ok := diam.ConnAs[interface{ OutboundStreams() uint16 }](s.handlerConn); ok {
		if out := streams.OutboundStreams(); out > 0 {
			stream %= uint(out)
		}
	}
	if !duplicateLive(s, a, gen, req) || !d.now().Before(e.expires) {
		return errNoReplay
	}
	_, err = s.handlerConn.WriteStreamContext(req.Context(), wire, stream)
	return err
}
