// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package diam

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"strings"
	"sync"
	"time"

	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/internal/resource"
	"github.com/gomaja/go-diameter/diam/internal/transport"
)

// MessageBufferLength is the default buffer length for Diameter messages.
var MessageBufferLength = 1 << 10

// unknownCommandAVPCap is the AVP slice capacity preallocated when a received
// message's command is absent from the dictionary and has no rule list.
const unknownCommandAVPCap = 32

// DecodeLimits bounds memory and CPU spent decoding a single Diameter
// message. Zero fields impose no
// additional limit beyond the protocol's 24-bit Message Length
// (MaxMessageLength) and the dictionary's MaxGroupedDepth.
type DecodeLimits struct {
	MaxMessageBytes int // Maximum allowed message length in bytes (must be >= HeaderLength when > 0)
	MaxAVPs         int // Maximum total AVPs (including nested Grouped members) decoded per message
	MaxGroupedDepth int // Overrides dict.Parser.MaxGroupedDepth when > 0 and reports ErrDecodeLimit
}

// ErrDecodeLimit reports that an incoming message exceeded a configured DecodeLimits bound.
var ErrDecodeLimit = errors.New("diam: decode limit exceeded")

var errDecodeComplexity = errors.New("diam: decode complexity limit exceeded")

type decodeBudget struct {
	maxAVPs         int
	count           int
	maxGroupedDepth int
}

func (b *decodeBudget) consumeAVP() error {
	if b.maxAVPs <= 0 {
		return nil
	}
	b.count++
	if b.count > b.maxAVPs {
		return fmt.Errorf("%w: %w: AVP count exceeds limit %d", ErrDecodeLimit, errDecodeComplexity, b.maxAVPs)
	}
	return nil
}

// Message represents a Diameter message.
type Message struct {
	echoedProxyInfo map[*AVP][]byte // Peer-owned echoes required by RFC 6733 §6.2, with their bytes as echoed.
	Header          *Header
	AVP             []*AVP           // AVPs in this message.
	dispatch        *dispatchBarrier // callback admission order on a Server connection

	DecodeErr            error // Possible decoding error on one or more AVPs (does not halt parsing)
	unknownMandatoryAVPs []*AVP
	dictionary           *dict.Parser   // dictionary parser object used to encode and decode AVPs.
	snapshot             *dict.Snapshot // pinned dictionary revision, if any
	transport            MessageInfo
	local                bool // locally constructed messages have no inbound stream
	ctx                  context.Context
}

// dispatchQueue retains only callbacks whose admission has not finished.
// All links and releases are protected by mu; sequence numbers are immutable.
type dispatchQueue struct {
	mu                   sync.Mutex
	head, tail           *dispatchBarrier
	sequence             uint64
	handler              Handler // dispatch handler, captured once for lazy protocol observer discovery
	readEnded            bool
	pumpEmptyEOF         bool
	inSequentialDispatch bool
	eofClosed            bool
	eofDone              chan struct{}
}

func (q *dispatchQueue) maybeCloseEOFLocked() {
	if q.eofDone == nil || q.eofClosed || q.head != nil {
		return
	}
	if q.readEnded || (q.pumpEmptyEOF && q.inSequentialDispatch) {
		q.eofClosed = true
		close(q.eofDone)
	}
}

func (q *dispatchQueue) markReadEnded() {
	q.mu.Lock()
	if !q.readEnded {
		q.readEnded = true
		q.maybeCloseEOFLocked()
	}
	q.mu.Unlock()
}

func (q *dispatchQueue) markPumpEmptyEOF() {
	q.mu.Lock()
	if !q.pumpEmptyEOF {
		q.pumpEmptyEOF = true
		q.maybeCloseEOFLocked()
	}
	q.mu.Unlock()
}

func (q *dispatchQueue) leaveSequentialDispatch() {
	q.mu.Lock()
	q.inSequentialDispatch = false
	q.mu.Unlock()
}

func (q *dispatchQueue) orderedEOF() <-chan struct{} {
	q.mu.Lock()
	if q.eofDone == nil {
		q.eofDone = make(chan struct{})
		q.maybeCloseEOFLocked()
	}
	ch := q.eofDone
	q.mu.Unlock()
	return ch
}

type dispatchBarrier struct {
	queue          *dispatchQueue
	sequence       uint64
	previous, next *dispatchBarrier
	done           chan struct{}
	released       bool
}

// BeginDispatch waits for every earlier callback on this Server connection to
// finish admission. Its idempotent release function only releases this message:
// neither release nor Server's automatic release waits for another callback.
// Release before running independent application handlers to retain concurrency.
// Outside Server dispatch this is a no-op. Wrappers must forward synchronously
// before returning to retain a message's arrival position (see Handler).
//
// BeginDispatch also waits for earlier callbacks that never call it to
// return. Such a callback must not wait for later messages on the same
// connection: with a positive Server.MaxConcurrentHandlers, the callbacks
// waiting here can hold every slot, and the message it waits for is never
// dispatched.
func (m *Message) BeginDispatch() func() {
	if m == nil || m.dispatch == nil {
		return func() {}
	}
	barrier := m.dispatch
	queue := barrier.queue
	for {
		queue.mu.Lock()
		first := queue.head
		if first == nil || first.sequence >= barrier.sequence {
			queue.mu.Unlock()
			return m.releaseDispatch
		}
		done := first.done
		queue.mu.Unlock()
		<-done
	}
}

func (m *Message) releaseDispatch() {
	if m == nil || m.dispatch == nil {
		return
	}
	barrier := m.dispatch
	queue := barrier.queue
	queue.mu.Lock()
	defer queue.mu.Unlock()
	if barrier.released {
		return
	}
	barrier.released = true
	if barrier.previous == nil {
		queue.head = barrier.next
	} else {
		barrier.previous.next = barrier.next
	}
	if barrier.next == nil {
		queue.tail = barrier.previous
	} else {
		barrier.next.previous = barrier.previous
	}
	barrier.previous, barrier.next = nil, nil
	close(barrier.done)
	queue.maybeCloseEOFLocked()
}

// UnknownMandatoryAVPs returns the unknown mandatory AVPs found during decode.
// For nested AVPs, each returned root retains only the Grouped hierarchy
// leading to offending AVPs. The returned slice is independent; AVPs are shared.
func (m *Message) UnknownMandatoryAVPs() []*AVP {
	return append([]*AVP(nil), m.unknownMandatoryAVPs...)
}

func unknownMandatoryHierarchy(a *AVP, appID uint32, dictionary *dict.Snapshot) *AVP {
	// RFC 6733 §4.1: an AVP is unsupported only on a dictionary miss.
	// Raw data from a known but undecodable AVP is not an unknown AVP.
	if a.Flags&avp.Mbit != 0 {
		if _, raw := a.Data.(datatype.Unknown); raw {
			if _, found := dictionary.AVP(appID, a.Code, a.VendorID); !found {
				return a
			}
		}
	}
	if _, ok := a.Data.(*GroupedAVP); !ok {
		return nil
	}
	var children []*AVP
	for _, child := range members(a) {
		if failed := unknownMandatoryHierarchy(child, appID, dictionary); failed != nil {
			children = append(children, failed)
		}
	}
	if len(children) == 0 {
		return nil
	}
	// RFC 6733 §7.5 permits the Failed-AVP to retain the Grouped hierarchy.
	return newAVPWithFlags(a.Code, a.Flags, a.VendorID, &GroupedAVP{AVP: children})
}

var frameClasses = [...]struct {
	size int
	pool sync.Pool
}{{size: 4096}, {size: 16384}, {size: 65536}}

func newFrameBuffer(size int) *bytes.Buffer {
	for i := range frameClasses {
		class := &frameClasses[i]
		if size <= class.size {
			if b := class.pool.Get(); b != nil {
				return b.(*bytes.Buffer)
			}
			size = class.size
			break
		}
	}
	return bytes.NewBuffer(make([]byte, size))
}
func putFrameBuffer(b *bytes.Buffer) {
	if b == nil {
		return
	}
	for i := range frameClasses {
		if b.Cap() == frameClasses[i].size {
			b.Reset()
			frameClasses[i].pool.Put(b)
			return
		}
	}
}

// ReadMessage reads a binary stream from the reader and uses the given
// dictionary to parse it. With a strict dictionary, recoverable AVP payload
// failures in requests return the decoded message and a non-fatal MessageError (5014 for
// invalid lengths, 5004 for invalid values; RFC 6733 §7.1.5). A non-strict
// dictionary leaves the failure in Message.DecodeErr and returns no error.
// Strict answers with payload failures outside Failed-AVP return Message.DecodeErr.
//
// The whole message, its command and every AVP, is decoded against the
// dict.Snapshot of dictionary current when ReadMessage starts, including its
// strictness, so a dictionary change made meanwhile applies to all of the
// message or to none of it. A nil dictionary means the shared, initially
// base-only dict.Default.
func ReadMessage(reader io.Reader, dictionary *dict.Parser) (*Message, error) {
	return ReadMessageWithLimits(reader, dictionary, DecodeLimits{})
}

// ReadMessageWithLimits is ReadMessage with explicit resource bounds applied
// before allocating the body buffer or decoding unbounded AVP trees.
func ReadMessageWithLimits(reader io.Reader, dictionary *dict.Parser, limits DecodeLimits) (*Message, error) {
	return ReadMessageWithSnapshot(reader, dictionary, decodingSnapshot(dictionary), limits)
}

// ReadMessageWithSnapshot is ReadMessageWithLimits using an explicit immutable
// dictionary snapshot instead of taking a new live snapshot of dictionary.
// A nil snapshot falls back to dictionary's current snapshot.
func ReadMessageWithSnapshot(reader io.Reader, dictionary *dict.Parser, snapshot *dict.Snapshot, limits DecodeLimits) (*Message, error) {
	return readFrame(reader, dictionary, snapshot, limits, nil, time.Time{})
}

func readFrame(reader io.Reader, dictionary *dict.Parser, snapshot *dict.Snapshot, limits DecodeLimits, c *conn, deadline time.Time) (*Message, error) {
	if snapshot == nil {
		snapshot = decodingSnapshot(dictionary)
	}
	limit := MaxMessageLength
	if limits.MaxMessageBytes > 0 {
		limit = min(limit, limits.MaxMessageBytes)
	}
	var permit *resource.Permit
	var storage *bytes.Buffer
	defer func() { putFrameBuffer(storage); permit.Release() }()
	reserve := func(size int) error {
		if size > limit {
			return fmt.Errorf("%w: message length %d exceeds limit %d", ErrDecodeLimit, size, limit)
		}
		if c == nil || c.server.runtime == nil {
			return nil
		}
		wait, cancel := context.WithDeadline(context.Background(), deadline)
		defer cancel()
		var err error
		permit, err = c.server.runtime.controller.Acquire(wait, c.writeClosed, resource.Buffered, int64(size), resource.Policy)
		permit.Account(&c.buffered, &c.server.counters.buffered)
		return err
	}
	var raw []byte
	var info MessageInfo
	var err error
	if mc, ok := reader.(messageConn); ok {
		if w, ok := reader.(io.Writer); ok {
			if maximum := messageLimit(w); maximum > 0 {
				limit = min(limit, maximum)
			}
		}
		var n int
		if sc, ok := mc.(*SCTPConn); ok {
			// Idle associations retain only a small prefix. Grow once, using the
			// validated declared length, while the sole receiver still owns the record.
			prefix := newFrameBuffer(min(limit, 4096))
			defer putFrameBuffer(prefix)
			raw = prefix.Bytes()[:min(limit, 4096)]
			n, info, err = sc.receiveRecord(raw, func(first []byte) ([]byte, error) {
				if len(first) < HeaderLength {
					return nil, ErrDecodeLimit
				}
				size := int(uint24to32(first[1:4]))
				if size <= len(first) {
					return nil, fmt.Errorf("%w: SCTP record exceeds declared length", ErrDecodeLimit)
				}
				if e := reserve(size); e != nil {
					return nil, e
				}
				storage = newFrameBuffer(size)
				raw = storage.Bytes()[:size]
				copy(raw, first)
				return raw, nil
			})
			if err == nil && storage == nil {
				err = reserve(n)
			}
		} else {
			// A transport without a growth protocol must receive the full bounded
			// destination. Never retry a consumed record with a larger buffer.
			if err = reserve(limit); err != nil {
				return nil, err
			}
			storage = newFrameBuffer(limit)
			raw = storage.Bytes()[:limit]
			n, info, err = mc.ReadMessage(raw)
		}
		if err != nil {
			return nil, err
		}
		if n < 0 || n > len(raw) {
			return nil, ErrDecodeLimit
		}
		if k, ok := reader.(transportKind); ok && k.Transport().IsSCTP() {
			if _, plain := mc.(*SCTPConn); !plain && info.PPID != k.Transport().PPID() {
				return nil, &ppidError{info, k.Transport().String()}
			}
		}
		raw = raw[:n]
	} else {
		var header [HeaderLength]byte
		if _, err = io.ReadFull(reader, header[:]); err != nil {
			return nil, err
		}
		h := new(Header)
		m := &Message{Header: h, dictionary: dictionary, snapshot: snapshot, transport: info}
		if err = h.DecodeFromBytes(header[:]); err != nil {
			return m, err
		}
		size := int(h.MessageLength)
		if err = reserve(size); err != nil {
			return m, err
		}
		bodyLen := size - HeaderLength
		if bodyLen > 0 {
			storage = newFrameBuffer(bodyLen)
			raw = storage.Bytes()[:bodyLen]
			if n, e := io.ReadFull(reader, raw); e != nil {
				return m, fmt.Errorf("read body error: %w, %d bytes read", e, n)
			}
		}
		return m, m.decodeFrameBody(raw, limits)
	}
	m, err := decodeFrame(raw, dictionary, snapshot, limits)
	if m != nil {
		m.transport = info
	}
	return m, err
}

// decodeFrame consumes exactly one Diameter message (RFC 6733 §3,
// Verified Erratum 3805). Decoders copy retained AVP bytes before pooling.
func decodeFrame(raw []byte, dictionary *dict.Parser, snapshot *dict.Snapshot, limits DecodeLimits) (*Message, error) {
	if len(raw) < HeaderLength {
		return nil, io.ErrUnexpectedEOF
	}
	if snapshot == nil {
		snapshot = decodingSnapshot(dictionary)
	}
	m := &Message{Header: new(Header), dictionary: dictionary, snapshot: snapshot}
	if err := m.Header.DecodeFromBytes(raw); err != nil {
		return m, err
	}
	if int(m.Header.MessageLength) != len(raw) {
		return m, &MessageError{ResultCode: InvalidMessageLength, Fatal: true, Err: fmt.Errorf("diam: declared length %d differs from record length %d", m.Header.MessageLength, len(raw))}
	}
	if limits.MaxMessageBytes > 0 && len(raw) > limits.MaxMessageBytes {
		return m, ErrDecodeLimit
	}
	return m, m.decodeFrameBody(raw[HeaderLength:], limits)
}

func (m *Message) decodeFrameBody(body []byte, limits DecodeLimits) error {
	cmd, _ := m.snapshot.Command(m.Header.ApplicationID, m.Header.CommandCode)
	if err := m.decodeBody(body, cmd, m.snapshot, limits); err != nil {
		return err
	}
	return m.strictDecodeError()
}

func (m *Message) strictDecodeError() error {
	if m.snapshot.Strict() && m.DecodeErr != nil {
		var decodeErr *avpDecodeError
		if m.Header.CommandFlags&RequestFlag != 0 && errors.As(m.DecodeErr, &decodeErr) {
			return &MessageError{
				ResultCode: decodeErr.resultCode,
				FailedAVP:  decodeErr.failedAVP,
				Err:        m.DecodeErr,
			}
		}
		return m.DecodeErr
	}
	return nil
}

// TransportInfo returns a copy of the received record metadata.
func (m *Message) TransportInfo() MessageInfo { return m.transport }
func (m *Message) Stream() uint               { return uint(m.transport.Stream) }
func (m *Message) MessageStream() uint {
	if m.local {
		return InvalidStreamID
	}
	return m.Stream()
}

func (m *Message) decodeBody(b []byte, cmd *dict.Command, dictionary *dict.Snapshot, limits DecodeLimits) error {
	n := m.maxAVPsFor(cmd)
	if n == 0 {
		// TODO: fail to load the dictionary instead.
		return fmt.Errorf(
			"command %s (%d) has no AVPs defined in the dictionary",
			cmd.Name, cmd.Code)
	}
	if limits.MaxAVPs > 0 && n > limits.MaxAVPs {
		n = limits.MaxAVPs
	}
	// Pre-allocate max # of AVPs for this message.
	m.AVP = make([]*AVP, 0, n)
	if err := m.decodeAVPs(b, dictionary, limits); err != nil {
		return err
	}
	return nil
}

// maxAVPsFor returns the AVP capacity to preallocate for cmd, or
// unknownCommandAVPCap when cmd is nil (command absent from the dictionary).
func (m *Message) maxAVPsFor(cmd *dict.Command) int {
	if cmd == nil {
		return unknownCommandAVPCap
	}
	if m.Header.CommandFlags&RequestFlag == RequestFlag {
		return len(cmd.Request.Rule)
	}
	return len(cmd.Answer.Rule)
}

func (m *Message) decodeAVPs(b []byte, dictionary *dict.Snapshot, limits DecodeLimits) error {
	var a *AVP
	var decodeErrs *decodeErrors
	var err error
	maxDepth := dictionary.MaxGroupedDepth()
	if limits.MaxGroupedDepth > 0 {
		maxDepth = limits.MaxGroupedDepth
	}
	var budget *decodeBudget
	if limits.MaxAVPs > 0 || limits.MaxGroupedDepth > 0 {
		budget = &decodeBudget{
			maxAVPs:         limits.MaxAVPs,
			maxGroupedDepth: limits.MaxGroupedDepth,
		}
	}
	for n := 0; n < len(b); {
		a, err = decodeAVPWithLimits(b[n:], m.Header.ApplicationID, dictionary, 0, maxDepth, false, budget)
		if err != nil {
			if errors.Is(err, ErrDecodeLimit) {
				return err
			}
			var lengthErr *avpLengthError
			if errors.As(err, &lengthErr) {
				return &MessageError{
					ResultCode: InvalidAVPLength,
					FailedAVP:  lengthErr.failedAVP,
					Err:        lengthErr,
				}
			}
			// Recoverable payload errors preserve their bytes as Unknown. A nil
			// Data value means framing failed and there is no safe next offset.
			if a.Data == nil {
				return err
			}
			decodeErrs = decodeErrs.add(err)
		}
		advance := paddedAVPLength(a.Length)
		// RFC 6733 section 4.1 requires the next AVP to begin on a 32-bit
		// boundary. Validate the padded wire length before advancing.
		if advance <= 0 || advance > len(b)-n {
			lengthErr := newDecodedAVPLengthError(a, fmt.Errorf(
				"%w: AVP at offset %d consumes %d padded bytes, have %d",
				errAVPDataTooShort, n, advance, len(b)-n))
			return &MessageError{
				ResultCode: InvalidAVPLength,
				FailedAVP:  lengthErr.failedAVP,
				Err:        lengthErr,
			}
		}
		m.AVP = append(m.AVP, a)
		if failed := unknownMandatoryHierarchy(a, m.Header.ApplicationID, dictionary); failed != nil {
			m.unknownMandatoryAVPs = append(m.unknownMandatoryAVPs, failed)
		}
		n += advance
	}
	if decodeErrs != nil {
		// Depending on the settings, this will be thrown by the state machine or passed to the best handler
		m.DecodeErr = fmt.Errorf("failed to decode one or more AVPs: {%w}", decodeErrs)
	}
	return nil
}

// NewMessage creates and initializes a Message.
func NewMessage(cmd uint32, flags uint8, appid, hopbyhop, endtoend uint32, dictionary *dict.Parser) *Message {
	if hopbyhop == 0 {
		hopbyhop = rand.Uint32()
	}
	if endtoend == 0 {
		endtoend = NextEndToEndID()
	}
	return &Message{
		Header: &Header{
			Version:       1,
			MessageLength: HeaderLength,
			CommandFlags:  flags,
			CommandCode:   cmd,
			ApplicationID: appid,
			HopByHopID:    hopbyhop,
			EndToEndID:    endtoend,
		},
		dictionary: dictionary, local: true,
	}
}

// NewRequest creates a request for command cmd of application appid, with
// the command flags its definition in dictionary requires: R, and P when
// the request's Command Code Format carries PXY (RFC 6733 §3 and §3.2), as
// recorded by the definition's proxiable attribute. The definition is the
// one Message.Validate checks the request against, so the flags pass its
// check. A command that dictionary does not define, or whose definition
// does not state the P bit, gets R alone. A nil dictionary means
// the shared, initially base-only dict.Default. The request keeps this
// dictionary revision until RebindDictionary is called.
//
// Use NewMessage to choose every flag.
func NewRequest(cmd uint32, appid uint32, dictionary *dict.Parser) *Message {
	return NewRequestWithSnapshot(cmd, appid, dictionary, nil)
}

// NewRequestWithSnapshot is NewRequest using a pinned dictionary revision.
// A nil snapshot selects the current revision of dictionary.
func NewRequestWithSnapshot(cmd, appid uint32, dictionary *dict.Parser, snapshot *dict.Snapshot) *Message {
	m := NewMessage(cmd, RequestFlag, appid, 0, 0, dictionary)
	if snapshot == nil {
		snapshot = m.Dictionary().Snapshot()
	}
	m.snapshot = snapshot
	if command, ok := snapshot.Command(appid, cmd); ok {
		if proxiable := command.Request.Proxiable; proxiable != nil && *proxiable {
			m.Header.CommandFlags |= ProxiableFlag
		}
	}
	return m
}

// Dictionary returns the dictionary parser object associated with this
// message. This dictionary is used to encode and decode the message.
// If no dictionary is associated, it returns the shared, initially base-only
// dict.Default. Application definitions require an explicitly selected parser.
func (m *Message) Dictionary() *dict.Parser {
	if m.dictionary == nil {
		return dict.Default
	}
	return m.dictionary
}

// DictionarySnapshot returns the revision pinned by NewRequest, decoding,
// or RebindDictionary. An unbound NewMessage uses the current revision.
func (m *Message) DictionarySnapshot() *dict.Snapshot {
	if m != nil && m.snapshot != nil {
		return m.snapshot
	}
	return m.Dictionary().Snapshot()
}

// RebindDictionary associates m with d and updates its pinned snapshot to d's
// current revision. A nil d selects dict.Default.
func (m *Message) RebindDictionary(d *dict.Parser) {
	if m == nil {
		return
	}
	m.dictionary = d
	m.snapshot = decodingSnapshot(d)
}

// NewAVP creates and initializes a new AVP and adds it to the Message.
// It is not safe for concurrent calls.
func (m *Message) NewAVP(code uint32, flags uint8, vendor uint32, data datatype.Type) (*AVP, error) {
	// RFC 6733 §4.3.1: locally supplied addresses must have a valid family and length.
	switch address := data.(type) {
	case datatype.Address:
		if err := address.Valid(); err != nil {
			return nil, err
		}
	case *datatype.Address:
		if address == nil {
			return nil, errors.New("nil Address")
		}
		if err := address.Valid(); err != nil {
			return nil, err
		}
		data = *address
	}
	if isNilDatatype(data) {
		return nil, errAVPSerializeNilData
	}
	a := NewAVP(code, flags, vendor, data)
	m.AVP = append(m.AVP, a)
	m.Header.MessageLength += uint32(a.Len())
	return a, nil
}

// NewAVPByName resolves name in the message's application dictionary, then
// creates an AVP with the definition's code and Vendor-Id.
// It is not safe for concurrent calls.
func (m *Message) NewAVPByName(name string, flags uint8, data datatype.Type) (*AVP, error) {
	definition, err := m.DictionarySnapshot().FindAVPByName(m.Header.ApplicationID, name)
	if err != nil {
		return nil, err
	}
	return m.NewAVP(definition.Code, flags, definition.VendorID, data)
}

// AddAVP adds the AVP to the Message. It is not safe for concurrent calls.
func (m *Message) AddAVP(a *AVP) {
	m.AVP = append(m.AVP, a)
	m.Header.MessageLength += uint32(a.Len())
}

// InsertAVP inserts the AVP to the Message as the first AVP. It is not
// safe for concurrent calls.
func (m *Message) InsertAVP(a *AVP) {
	m.AVP = append([]*AVP{a}, m.AVP...)
	m.Header.MessageLength += uint32(a.Len())
}

// DeleteAVP removes all AVPs matching the given code and vendor ID from the
// Message. It returns the number of AVPs removed. It is not safe for
// concurrent calls.
func (m *Message) DeleteAVP(code, vendorID uint32) int {
	n := 0
	filtered := m.AVP[:0]
	for _, a := range m.AVP {
		if a != nil && a.Code == code && a.VendorID == vendorID {
			n++
		} else {
			filtered = append(filtered, a)
		}
	}
	clear(m.AVP[len(filtered):])
	m.AVP = filtered
	m.Header.MessageLength = uint32(m.Len())
	return n
}

func frameBuffer(ctx context.Context, native *response, size int) (*bytes.Buffer, *resource.Permit, error) {
	if native == nil || native.Runtime() == nil {
		return newFrameBuffer(size), nil, nil
	}
	permit, err := native.Runtime().controller.Acquire(ctx, native.conn.writeClosed, resource.Buffered, int64(size), resource.Policy)
	if err != nil {
		native.conn.server.limit(err)
		return nil, nil, err
	}
	permit.Account(&native.conn.buffered, &native.conn.server.counters.buffered)
	return bytes.NewBuffer(make([]byte, size)), permit, nil
}

// WriteTo serializes the Message and writes into the writer.
// When m was created via Answer and inherited an inbound SCTP stream that
// exceeds the transport's negotiated outbound stream count, WriteTo remaps it
// onto a valid outbound stream per RFC 6733 §2.1.1.
func (m *Message) WriteTo(writer io.Writer) (int64, error) {
	stream := m.resolvedWriteStream(writer)
	n, err := m.WriteToStream(writer, stream)
	return int64(n), err
}

// WriteToContext serializes the Message and writes it to c while honoring ctx
// across buffering, serialization, gate acquisition and transport I/O.
func (m *Message) WriteToContext(ctx context.Context, c Conn) (int64, error) {
	stream := m.resolvedWriteStream(c)
	n, err := m.WriteToStreamContext(ctx, c, stream)
	return int64(n), err
}

// WriteToStreamContext serializes the Message and writes it to the specified
// stream of c while honoring ctx across buffering, serialization, gate acquisition and transport I/O.
func (m *Message) WriteToStreamContext(ctx context.Context, c Conn, stream uint) (int, error) {
	if c == nil {
		return 0, errors.New("diam: nil Conn")
	}
	return m.writeWithOptions(ctx, c, stream, true)
}

// WriteWithOptions writes one message through the outermost Conn, keeping
// wrapper accounting and the physical connection's write gate in the path.
func (m *Message) WriteWithOptions(ctx context.Context, c Conn, opts SendOptions) (int, error) {
	stream := uint(opts.Stream)
	if !opts.Explicit {
		stream = m.resolvedWriteStream(c)
	}
	if opts.Unordered && ctx != nil {
		ctx = context.WithValue(ctx, unorderedKey{}, true)
	}
	return m.WriteToStreamContext(ctx, c, stream)
}

func (m *Message) resolvedWriteStream(writer io.Writer) uint {
	stream := m.Stream()
	if stream == 0 || m.Header == nil || m.Header.CommandFlags&RequestFlag != 0 {
		return stream
	}
	if out := outboundStreamsFor(writer); out > 0 && stream >= uint(out) {
		return stream % uint(out)
	}
	return stream
}

func outboundStreamsFor(writer io.Writer) uint16 {
	if writer == nil {
		return 0
	}
	if sc, ok := writer.(streamCounts); ok {
		if out := sc.Streams().Outbound; out != 0 {
			return out
		}
	}
	if s, ok := writer.(interface{ OutboundStreams() uint16 }); ok {
		return s.OutboundStreams()
	}
	if c, ok := writer.(Conn); ok {
		if sc, ok := ConnAs[streamCounts](c); ok {
			if out := sc.Streams().Outbound; out != 0 {
				return out
			}
		}
		if s, ok := ConnAs[interface{ OutboundStreams() uint16 }](c); ok {
			return s.OutboundStreams()
		}
	}
	return 0
}

// WriteToStream serializes the Message and writes into the writer.
// If writer implements MultistreamWriter, writes the message into specified stream.
// A Conn is written with its own WriteStream, so a wrapper sees the message.
func (m *Message) WriteToStream(writer io.Writer, stream uint) (int, error) {
	return m.writeWithOptions(context.Background(), writer, stream, false)
}

func (m *Message) writeWithOptions(ctx context.Context, writer io.Writer, stream uint, contextual bool) (int, error) {
	if ctx == nil {
		return 0, wrapWriteError(WriteGate, NotSent, errors.New("diam: nil write context"))
	}
	var native *response
	if c, ok := writer.(Conn); ok {
		native, _ = ConnAs[*response](c)
	}
	admission := ctx
	if managed, ok := ctx.(transport.WriteAdmission); ok {
		ctx, admission = managed.Context, managed.Wait
	}
	// A manager deadline starts at enqueue. Freeze the tighter server/runtime
	// deadline here so neither buffering nor serialization can restart it.
	deadline, fromTimeout := writeDeadline(ctx, native, transport.WriteDeadline(ctx))
	checkAdmission := func() error {
		if err := admission.Err(); err != nil {
			if ctx.Err() == nil {
				err = ErrRequestCompleted
			}
			return wrapWriteError(WriteGate, NotSent, err)
		}
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return wrapWriteError(WriteGate, NotSent, gateDeadlineError(ctx, fromTimeout))
		}
		return nil
	}
	if err := checkAdmission(); err != nil {
		return 0, err
	}
	l, err := m.serializedLength()
	if err != nil {
		return 0, wrapWriteError(WriteGate, NotSent, err)
	}
	if err := CheckMessageSize(writer, l); err != nil {
		obsStream := stream
		if obsStream == InvalidStreamID {
			obsStream = 0
		}
		observeWriteRejection(writer, err, obsStream, l)
		return 0, err
	}
	if stream != InvalidStreamID && stream != 0 {
		if out := outboundStreamsFor(writer); stream >= 65535 || out > 0 && stream >= uint(out) {
			observeWriteRejection(writer, ErrInvalidStream, stream, l)
			return 0, wrapWriteError(WriteGate, NotSent, ErrInvalidStream)
		}
	}
	wait := admission
	if native == nil {
		// No buffer permit is needed and the wrapper owns transport I/O.
		wait = ctx
	}
	if fromTimeout {
		var cancel context.CancelFunc
		wait, cancel = context.WithDeadline(wait, deadline)
		defer cancel()
	}
	buf, permit, err := frameBuffer(wait, native, l)
	if err != nil {
		if err == context.Canceled && admission.Err() != nil && ctx.Err() == nil {
			err = ErrRequestCompleted
		} else if fromTimeout && err == context.DeadlineExceeded {
			err = gateDeadlineError(ctx, true)
		}
		return 0, wrapWriteError(WriteGate, NotSent, err)
	}
	defer permit.Release()
	defer putFrameBuffer(buf)
	if err := checkAdmission(); err != nil {
		return 0, err
	}
	b := buf.Bytes()[0:l]
	if err := m.serializeTo(b, l); err != nil {
		return 0, wrapWriteError(WriteGate, NotSent, err)
	}
	if err := checkAdmission(); err != nil {
		return 0, err
	}
	var n int
	if native != nil && writer == native {
		n, err = native.writeContextWithTimeoutDeadline(ctx, b, stream, true, deadline)
	} else if contextual {
		if native == nil {
			ctx = wait
		} else if fromTimeout {
			ctx = transport.WithWriteDeadline(ctx, deadline)
		}
		n, err = writer.(Conn).WriteStreamContext(ctx, b, stream)
	} else if w, ok := writer.(MultistreamWriter); ok {
		// Conn also implements MultistreamWriter. Keep the outer wrapper in the path.
		n, err = w.WriteStream(b, stream)
	} else {
		n, err = writer.Write(b)
	}
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	return n, err
}

// Serialize returns the serialized bytes of the Message.
func (m *Message) Serialize() ([]byte, error) {
	l, err := m.serializedLength()
	if err != nil {
		return nil, err
	}
	b := make([]byte, l)
	if err := m.serializeTo(b, l); err != nil {
		return nil, err
	}
	return b, nil
}

// SerializeTo writes the serialized bytes of the Message into b.
// It validates header fields, AVPs, and destination capacity before mutating b.
func (m *Message) SerializeTo(b []byte) (err error) {
	l, err := m.serializedLengthChecked()
	if err != nil {
		return err
	}
	if len(b) < l {
		return io.ErrShortBuffer
	}
	return m.serializeTo(b, l)
}

// AppendTo appends the serialized bytes of the Message to dst and returns the
// extended slice.
func (m *Message) AppendTo(dst []byte) ([]byte, error) {
	l, err := m.serializedLength()
	if err != nil {
		return nil, err
	}
	start := len(dst)
	dst = append(dst, make([]byte, l)...)
	if err := m.serializeTo(dst[start:start+l], l); err != nil {
		return nil, err
	}
	return dst, nil
}

// serializeTo is shared by all message writers after the length check.
// It writes l, the computed length, rather than Header.MessageLength, which
// goes stale when an AVP is changed through a pointer (FindAVP, Unmarshal into
// *AVP fields). Serializing never writes to m, so one message can be
// serialized and read by several goroutines at once.
func (m *Message) serializeTo(b []byte, l int) (err error) {
	if len(b) < l {
		return io.ErrShortBuffer
	}
	m.Header.SerializeTo(b[0:HeaderLength])
	// RFC 6733 §3: Message Length covers the header and the padded AVPs.
	putUint24(b[1:4], uint32(l))
	offset := HeaderLength
	for _, a := range m.AVP {
		written, err := a.serializeToValidated(b[offset:l])
		if err != nil {
			return err
		}
		offset += written
	}
	if offset != l {
		return fmt.Errorf("diameter message length %d differs from serialized length %d", l, offset)
	}
	return nil
}

// SerializedLength checks the frame size without allocating its wire buffer.
func (m *Message) SerializedLength() (int, error) { return m.serializedLength() }
func (m *Message) serializedLength() (int, error) {
	if m == nil || m.Header == nil {
		return 0, fmt.Errorf("nil Diameter message or header")
	}
	if err := m.Header.checkVersion(); err != nil {
		return 0, err
	}
	if m.Header.CommandCode > MaxCommandCode {
		return 0, fmt.Errorf("diameter command code %d exceeds 24-bit maximum %d", m.Header.CommandCode, MaxCommandCode)
	}
	var path groupPath
	l := HeaderLength
	for _, a := range m.AVP {
		al, err := a.checkedLen(&path)
		if err != nil {
			return 0, err
		}
		if al < 0 || al > MaxMessageLength-l {
			return 0, fmt.Errorf("diameter message length exceeds 24-bit maximum %d", MaxMessageLength)
		}
		l += al
	}
	if l < HeaderLength {
		return 0, fmt.Errorf("invalid Diameter message length %d", l)
	}
	return l, nil
}

func (m *Message) serializedLengthChecked() (int, error) {
	if m == nil || m.Header == nil {
		return 0, fmt.Errorf("nil Diameter message or header")
	}
	if err := m.Header.checkVersion(); err != nil {
		return 0, err
	}
	if m.Header.CommandCode > MaxCommandCode {
		return 0, fmt.Errorf("diameter command code %d exceeds 24-bit maximum %d", m.Header.CommandCode, MaxCommandCode)
	}
	var path groupPath
	l := HeaderLength
	for _, a := range m.AVP {
		al, err := a.validateSerialize(&path)
		if err != nil {
			return 0, err
		}
		if al < 0 || al > MaxMessageLength-l {
			return 0, fmt.Errorf("diameter message length exceeds 24-bit maximum %d", MaxMessageLength)
		}
		l += al
	}
	if l < HeaderLength {
		return 0, fmt.Errorf("invalid Diameter message length %d", l)
	}
	return l, nil
}

// Len returns the length of the Message in bytes.
func (m *Message) Len() int {
	l := HeaderLength
	for _, avp := range m.AVP {
		l += avp.Len()
	}
	return l
}

// AVPRef identifies an AVP by its code and Vendor-Id. An AVP is identified by
// its code and its Vendor-Id together (RFC 6733 §4.1): one code denotes
// different AVPs in different vendors' spaces.
type AVPRef struct {
	Code     uint32
	VendorID uint32
}

// members returns the members of a Grouped AVP: none when a is nil or not
// Grouped, including when its Data is a nil *GroupedAVP.
func members(a *AVP) []*AVP {
	if group, ok := a.Data.(*GroupedAVP); ok && group != nil {
		return group.AVP
	}
	return nil
}

// findAVPs appends to found the AVPs among avps, and inside their Grouped
// AVPs at any depth, that carry key's code and Vendor-Id, in depth-first
// order. With first, it stops at the first one.
func findAVPs(found, avps []*AVP, key avpKey, first bool) []*AVP {
	for _, a := range avps {
		if a == nil {
			continue
		}
		if a.Code == key.Code && a.VendorID == key.VendorID {
			found = append(found, a)
			if first {
				return found
			}
		}
		if group := members(a); len(group) > 0 {
			n := len(found)
			found = findAVPs(found, group, key, first)
			if first && len(found) > n {
				return found
			}
		}
	}
	return found
}

// avpsWithPath returns the AVPs at the end of path, where path[0] is among
// avps and each following element is a member of the Grouped AVP before it.
func avpsWithPath(avps []*AVP, path []AVPRef) []*AVP {
	if len(path) == 0 {
		return avps
	}
	var found []*AVP
	for _, a := range avps {
		if a == nil || a.Code != path[0].Code || a.VendorID != path[0].VendorID {
			continue
		}
		if len(path) == 1 {
			found = append(found, a)
			continue
		}
		found = append(found, avpsWithPath(members(a), path[1:])...)
	}
	return found
}

// ErrAVPNotFound indicates that a message contains no AVP matching the lookup.
var ErrAVPNotFound = errors.New("AVP not found in message")

// findAVP is FindAVP and, with all, FindAVPs.
func (m *Message) findAVP(code, vendorID uint32, all bool) ([]*AVP, error) {
	key := avpKey{code, vendorID}
	found := findAVPs(nil, m.AVP, key, !all)
	if len(found) == 0 {
		return nil, fmt.Errorf("AVP %d of vendor %d: %w", key.Code, key.VendorID, ErrAVPNotFound)
	}
	return found, nil
}

// FindAVPs returns every AVP of the Message, at the top level and inside
// Grouped AVPs at any depth, depth-first, whose code and Vendor-Id are
// those of code and vendorID. A miss wraps ErrAVPNotFound.
//
// vendorID is the AVP's Vendor-Id, 0 for an IETF AVP, and is always
// matched (RFC 6733 §4.1). A code needs no dictionary.
//
// Example:
//
//	avps, err := m.FindAVPs(avp.SupportedVendorID, 0)
//	avps, err := m.FindAVPs(avp.SubscriptionData, 10415)
func (m *Message) FindAVPs(code, vendorID uint32) ([]*AVP, error) {
	return m.findAVP(code, vendorID, true)
}

// FindAVP returns the first AVP that FindAVPs would return.
//
// Example:
//
//	a, err := m.FindAVP(avp.OriginHost, 0)
//	a, err := m.FindAVP(avp.VisitedPLMNID, 10415)
func (m *Message) FindAVP(code, vendorID uint32) (*AVP, error) {
	found, err := m.findAVP(code, vendorID, false)
	if err != nil {
		return nil, err
	}
	return found[0], nil
}

// FindAVPsByName resolves name in the message's application dictionary and
// finds every AVP with its code and Vendor-Id. A missing definition wraps
// dict.ErrNotFound; an absent AVP wraps ErrAVPNotFound.
func (m *Message) FindAVPsByName(name string) ([]*AVP, error) {
	definition, err := m.DictionarySnapshot().FindAVPByName(m.Header.ApplicationID, name)
	if err != nil {
		return nil, err
	}
	return m.FindAVPs(definition.Code, definition.VendorID)
}

// FindAVPByName resolves name in the message's application dictionary and
// finds the first AVP with its code and Vendor-Id. A missing definition wraps
// dict.ErrNotFound; an absent AVP wraps ErrAVPNotFound.
func (m *Message) FindAVPByName(name string) (*AVP, error) {
	definition, err := m.DictionarySnapshot().FindAVPByName(m.Header.ApplicationID, name)
	if err != nil {
		return nil, err
	}
	return m.FindAVP(definition.Code, definition.VendorID)
}

// FindAVPsWithPath returns the AVPs reached by path through the Grouped
// AVP hierarchy: path[0] is an AVP at the top level of the Message and
// each following element a member of the Grouped AVP before it. Each
// element is matched by its own code and Vendor-Id, as in FindAVPs, since
// the members of a vendor's Grouped AVP can belong to another vendor's
// space. An empty path returns the top-level AVPs; a path that leads
// nowhere returns none.
//
// Example:
//
//	avps := m.FindAVPsWithPath(
//		diam.AVPRef{Code: avp.SubscriptionData, VendorID: 10415},
//		diam.AVPRef{Code: avp.APNConfigurationProfile, VendorID: 10415},
//		diam.AVPRef{Code: avp.APNConfiguration, VendorID: 10415},
//		diam.AVPRef{Code: avp.ServiceSelection},
//	)
func (m *Message) FindAVPsWithPath(path ...AVPRef) []*AVP {
	return avpsWithPath(m.AVP, path)
}

// Answer creates an answer for the current Message
// with an optional Result-Code AVP. Per RFC 6733 §6.2 it deep-copies every
// top-level Proxy-Info in request order; callers must not copy them again.
// Reserved AVP flag bits are cleared recursively (RFC 6733 §4.1). Other
// peer flags and contents are retained and exempt from outgoing AVP validation. Locally added Proxy-Info AVPs are validated normally.
func (m *Message) Answer(resultCode uint32) *Message {
	nm := NewMessage(
		m.Header.CommandCode,
		// RFC 6733 §3: an answer clears R, and T "MUST NOT be set in answer
		// messages". Reserved bits must be zero when sent (§3).
		// Only P keeps the request's value (§6.2).
		m.Header.CommandFlags&ProxiableFlag,
		m.Header.ApplicationID,
		m.Header.HopByHopID,
		m.Header.EndToEndID,
		m.Dictionary(),
	)
	nm.snapshot = m.DictionarySnapshot()
	// RFC 6733 §3: an answer copies both identifiers from its request,
	// including zero values. NewMessage generates IDs only for new messages.
	nm.Header.HopByHopID = m.Header.HopByHopID
	nm.Header.EndToEndID = m.Header.EndToEndID
	// RFC 6733 §§7.1.3 and 7.2: only 3xxx Result-Codes require E.
	// The caller supplies the remaining answer-message AVPs.
	if resultCode >= 3000 && resultCode < 4000 {
		nm.Header.CommandFlags |= ErrorFlag
	}
	if resultCode != 0 {
		if _, err := nm.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(resultCode)); err != nil {
			panic(err)
		}
	}
	// RFC 6733 §6.2: preserve every top-level Proxy-Info in request
	// order, including for errors. Nested Proxy-Info is not a proxy hop.
	for _, a := range m.AVP {
		if a != nil && a.Code == avp.ProxyInfo && a.VendorID == 0 {
			copied := cloneEchoAVP(a, make(map[*AVP]*AVP), nm.snapshot, m.Header.ApplicationID)
			nm.AddAVP(copied)
			// The exemption covers the echo as copied: a caller that later
			// changes it is sending its own AVP, which the sending rules check.
			if b, err := copied.Serialize(); err == nil {
				if nm.echoedProxyInfo == nil {
					nm.echoedProxyInfo = make(map[*AVP][]byte)
				}
				nm.echoedProxyInfo[copied] = b
			}
		}
	}
	nm.local = m.local
	nm.transport = m.transport
	nm.transport.Unordered = false
	return nm
}

func (m *Message) String() string {
	var b bytes.Buffer
	if m == nil || m.Header == nil {
		return "<nil Message>"
	}
	snapshot := m.DictionarySnapshot()
	var typ string
	if m.Header.CommandFlags&RequestFlag == RequestFlag {
		typ = "Request"
	} else {
		typ = "Answer"
	}
	if dictCMD, err := snapshot.FindCommand(
		m.Header.ApplicationID,
		m.Header.CommandCode,
	); err != nil {
		fmt.Fprintf(&b, "Unknown-%s\n%s\n", typ, m.Header)
	} else {
		fmt.Fprintf(&b, "%s-%s (%s%c)\n%s\n",
			dictCMD.Name,
			typ,
			dictCMD.Short,
			typ[0],
			m.Header,
		)
	}
	for _, a := range m.AVP {
		if a == nil {
			fmt.Fprintf(&b, "\t<nil AVP>\n")
			continue
		}
		if dictAVP, err := snapshot.FindAVP(
			m.Header.ApplicationID,
			a.Code,
			a.VendorID,
		); err != nil {
			fmt.Fprintf(&b, "\tUnknown %s (%s)\n", a, err)
		} else if !isNilDatatype(a.Data) && a.Data.Type() == GroupedAVPType {
			fmt.Fprintf(&b, "\t%s %s\n", dictAVP.Name, printGrouped("\t", m, snapshot, a, 1))
		} else {
			fmt.Fprintf(&b, "\t%s %s\n", dictAVP.Name, a)
		}
	}
	return b.String()
}

func printGrouped(prefix string, m *Message, snapshot *dict.Snapshot, a *AVP, indent int) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "{Code:%d,Flags:0x%x,Length:%d,VendorId:%d,Value:Grouped{\n",
		a.Code,
		a.Flags,
		a.Len(),
		a.VendorID,
	)
	for _, ga := range members(a) {
		if ga == nil {
			fmt.Fprintf(&b, "%s\t<nil AVP>,\n", prefix)
			continue
		}
		if dictAVP, err := snapshot.FindAVP(
			m.Header.ApplicationID,
			ga.Code,
			ga.VendorID,
		); err != nil {
			if dictAVP != nil {
				fmt.Fprintf(&b, "%s\t%s %s (%s),\n", prefix, dictAVP.Name, ga, err)
			} else {
				fmt.Fprintf(&b, "%s\tUnknown %s (%s),\n", prefix, ga, err)
			}
		} else {
			if !isNilDatatype(ga.Data) && ga.Data.Type() == GroupedAVPType {
				nextIndent := indent + 1
				tabs := indentTabs(nextIndent)
				fmt.Fprintf(&b, "%s%s %s\n", tabs, dictAVP.Name, printGrouped(tabs, m, snapshot, ga, nextIndent))
			} else {
				fmt.Fprintf(&b, "%s\t%s %s,\n", prefix, dictAVP.Name, ga)
			}
		}
	}
	fmt.Fprintf(&b, "%s}}", prefix)
	return b.String()
}

func indentTabs(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.Repeat("\t", n)
}

// Context returns the message's context. To change the context, use
// SetContext.
func (m *Message) Context() context.Context {
	if m.ctx != nil {
		return m.ctx
	}
	return context.Background()
}

// SetContext replaces the message's context.
func (m *Message) SetContext(ctx context.Context) {
	m.ctx = ctx
}

// cloneEchoAVP preserves peer data without sharing mutable payloads. Memoizing
// pointers also preserves in-memory cycles for the serializer to reject.
func cloneEchoAVP(a *AVP, copies map[*AVP]*AVP, snapshot *dict.Snapshot, appID uint32) *AVP {
	if a == nil {
		return nil
	}
	if copied := copies[a]; copied != nil {
		return copied
	}
	copied := *a
	// RFC 6733 §4.1: senders MUST clear reserved bits, including on §6.2 echoes.
	copied.Flags &^= 0x1f
	copies[a] = &copied
	if a.Data == nil {
		return &copied
	}
	switch data := a.Data.(type) {
	case *GroupedAVP:
		if data != nil {
			group := &GroupedAVP{AVP: make([]*AVP, len(data.AVP))}
			copied.Data = group
			for i, child := range data.AVP {
				group.AVP[i] = cloneEchoAVP(child, copies, snapshot, appID)
			}
		}
	case datatype.Address:
		copied.Data = data.Clone()
	case *datatype.Address:
		if data != nil {
			address := data.Clone()
			copied.Data = &address
		}
	default:
		copied.Data = a.CloneScalarData(snapshot, appID)
	}
	return &copied
}
