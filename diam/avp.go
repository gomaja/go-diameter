// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package diam

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"

	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
)

// Used to signal that parsing should not stop.
type DecodeError error

// Pre-allocated sentinel errors for the hot decode path.
// Using errors.New avoids fmt.Errorf formatting overhead on error paths.
var (
	errAVPHeaderTooShort   = errors.New("not enough data to decode AVP header")
	errAVPDataTooShort     = errors.New("not enough data to decode AVP")
	errAVPVendorTooShort   = errors.New("not enough data to decode AVP with Vendor-ID")
	errAVPSerializeNilData = errors.New("failed to serialize AVP: Data is nil")
	errGroupedTooDeep      = errors.New("grouped AVP nesting exceeds limit")
)

// decodingSnapshot returns the dictionary state a decode uses throughout:
// d's current Snapshot, or the initially base-only dict.Default's when d is
// nil, as for Message.Dictionary. Resolving every AVP of a message against one Snapshot
// means a dictionary change made meanwhile applies to the whole message or
// to none of it.
func decodingSnapshot(d *dict.Parser) *dict.Snapshot {
	if d == nil {
		d = dict.Default
	}
	return d.Snapshot()
}

// AVP is a Diameter attribute-value-pair.
type AVP struct {
	source   *dict.AVP     // compiled custom codec for copies detached from the message
	Code     uint32        // Code of this AVP
	Flags    uint8         // Flags of this AVP
	Length   int           // Header and payload length, excluding padding
	VendorID uint32        // VendorId of this AVP
	Data     datatype.Type // Data of this AVP (payload)
}

// NewAVP creates and initializes a new AVP. Address pointers are stored as
// values; a nil Address pointer becomes the invalid zero Address. Message
// serialization rejects invalid Addresses, including Grouped descendants.
// The V bit is derived from vendor; the remaining flags are kept.
func NewAVP(code uint32, flags uint8, vendor uint32, data datatype.Type) *AVP {
	// RFC 6733 (October 2012) §§4.1, 4.1.1: V controls the Vendor-Id field;
	// Vendor-Id 0 belongs to the IETF space and must not be sent in that field.
	flags &^= avp.Vbit
	if vendor != 0 {
		flags |= avp.Vbit
	}
	return newAVPWithFlags(code, flags, vendor, data)
}

// newAVPWithFlags also serves received Failed-AVP evidence: RFC 6733
// (October 2012) §7.5 preserves the offending header, including invalid flags.
func newAVPWithFlags(code uint32, flags uint8, vendor uint32, data datatype.Type) *AVP {
	if address, ok := data.(*datatype.Address); ok {
		data = datatype.Address{}
		if address != nil {
			data = *address
		}
	}
	a := &AVP{Code: code, Flags: flags, VendorID: vendor, Data: data}
	if isNilDatatype(a.Data) {
		a.Length = a.headerLen()
	} else {
		a.Length = a.headerLen() + a.Data.Len() // no padding length
	}
	return a
}

// isNilDatatype reports whether d is nil or a typed nil pointer whose value
// methods would panic if invoked. A nil *GroupedAVP has pointer-receiver
// methods and represents an empty Grouped AVP for wire operations (validation
// still rejects it explicitly).
func isNilDatatype(d datatype.Type) bool {
	if d == nil {
		return true
	}
	switch v := d.(type) {
	case datatype.Unsigned32, datatype.Integer32, datatype.Enumerated,
		datatype.Unsigned64, datatype.Integer64,
		datatype.Float32, datatype.Float64,
		datatype.OctetString, datatype.UTF8String,
		datatype.DiameterIdentity, datatype.DiameterURI,
		datatype.IPFilterRule, datatype.QoSFilterRule,
		datatype.IPv4, datatype.IPv6, datatype.Time,
		datatype.Address, datatype.Grouped, datatype.Unknown:
		return false
	case *GroupedAVP:
		return false
	case *datatype.Address:
		return v == nil
	default:
		rv := reflect.ValueOf(d)
		return rv.Kind() == reflect.Pointer && rv.IsNil()
	}
}

// unwrapBuiltinDatatype dereferences non-nil pointers to built-in datatype
// values so validation and serialization checks cannot be bypassed via pointer
// forms. The second return value reports whether a pointer was dereferenced,
// avoiding interface equality checks that panic on non-comparable types or
// misbehave on NaN.
func unwrapBuiltinDatatype(d datatype.Type) (datatype.Type, bool) {
	switch v := d.(type) {
	case *datatype.Unsigned32:
		return *v, true
	case *datatype.Integer32:
		return *v, true
	case *datatype.Enumerated:
		return *v, true
	case *datatype.Unsigned64:
		return *v, true
	case *datatype.Integer64:
		return *v, true
	case *datatype.Float32:
		return *v, true
	case *datatype.Float64:
		return *v, true
	case *datatype.OctetString:
		return *v, true
	case *datatype.UTF8String:
		return *v, true
	case *datatype.DiameterIdentity:
		return *v, true
	case *datatype.DiameterURI:
		return *v, true
	case *datatype.IPFilterRule:
		return *v, true
	case *datatype.QoSFilterRule:
		return *v, true
	case *datatype.IPv4:
		return *v, true
	case *datatype.IPv6:
		return *v, true
	case *datatype.Time:
		return *v, true
	case *datatype.Address:
		return *v, true
	case *datatype.Grouped:
		return *v, true
	case *datatype.Unknown:
		return *v, true
	default:
		return d, false
	}
}

// DecodeAVP decodes the bytes of a Diameter AVP.
// It uses the given application id and dictionary for decoding the bytes.
//
// Grouped AVPs are decoded at most dictionary.MaxGroupedDepth() levels deep
// (dict.DefaultMaxGroupedDepth unless set), counting the outermost Grouped
// AVP as level 1. A Grouped AVP nested deeper keeps its payload undecoded as
// datatype.Unknown and a DecodeError is returned, as for any Grouped AVP
// whose members fail to decode. The AVP and its members are resolved against
// one dict.Snapshot of dictionary; a nil dictionary means the shared,
// initially base-only dict.Default.
func DecodeAVP(data []byte, application uint32, dictionary *dict.Parser) (*AVP, error) {
	return decodeAVP(data, application, decodingSnapshot(dictionary), 0, false)
}

// decodeAVP is DecodeAVP for an AVP enclosed by depth Grouped AVPs.
func decodeAVP(data []byte, application uint32, dictionary *dict.Snapshot, depth int, failedAVP bool) (*AVP, error) {
	return decodeAVPWithLimits(data, application, dictionary, depth, dictionary.MaxGroupedDepth(), failedAVP, nil)
}

func decodeAVPWithLimits(data []byte, application uint32, dictionary *dict.Snapshot, depth, maxDepth int, failedAVP bool, budget *decodeBudget) (*AVP, error) {
	if budget != nil {
		if err := budget.consumeAVP(); err != nil {
			return &AVP{}, err
		}
	}
	a := &AVP{}
	if err := a.decodeFromBytes(data, application, dictionary, depth, maxDepth, failedAVP, budget); err != nil {
		if errors.Is(err, ErrDecodeLimit) {
			return a, err
		}
		var lengthErr *avpLengthError
		if errors.As(err, &lengthErr) {
			return a, lengthErr
		}
		if errors.Is(err, errAVPHeaderTooShort) ||
			errors.Is(err, errAVPDataTooShort) ||
			errors.Is(err, errAVPVendorTooShort) {
			return a, newAVPLengthError(data, application, dictionary, err)
		}
		return a, err
	}
	return a, nil
}

// DecodeFromBytes decodes the bytes of a Diameter AVP.
// It uses the given application id and dictionary for decoding the bytes.
// Grouped AVP nesting is limited, and dictionary used, as described for
// DecodeAVP.
func (a *AVP) DecodeFromBytes(data []byte, application uint32, dictionary *dict.Parser) error {
	snapshot := decodingSnapshot(dictionary)
	return a.decodeFromBytes(data, application, snapshot, 0, snapshot.MaxGroupedDepth(), false, nil)
}

// decodeFromBytes is DecodeFromBytes for an AVP enclosed by depth Grouped
// AVPs. A Grouped AVP at depth maxDepth is not descended into: its payload is
// kept as datatype.Unknown and a DecodeError is returned.
func (a *AVP) decodeFromBytes(data []byte, application uint32, dictionary *dict.Snapshot, depth, maxDepth int, failedAVP bool, budget *decodeBudget) error {
	if len(data) < 8 {
		return fmt.Errorf("%w: have %d need %d", errAVPHeaderTooShort, len(data), 8)
	}
	a.source = nil
	a.Code = binary.BigEndian.Uint32(data[0:4])
	a.Flags = data[4]
	a.Length = int(uint24to32(data[5:8]))
	if len(data) < a.Length {
		return fmt.Errorf("%w: have %d need %d", errAVPDataTooShort, len(data), a.Length)
	}
	data = data[:a.Length] // this cuts padded bytes off
	if len(data) < 8 {
		return fmt.Errorf("%w: have %d need %d", errAVPHeaderTooShort, len(data), 8)
	}

	var hdrLength int
	var payload []byte
	// Read VendorId when required.
	if a.Flags&avp.Vbit == avp.Vbit {
		if a.Length < 12 {
			return fmt.Errorf("%w: have %d need %d", errAVPVendorTooShort, a.Length, 12)
		}
		a.VendorID = binary.BigEndian.Uint32(data[8:12])
		payload = data[12:]
		hdrLength = 12
	} else {
		a.VendorID = 0 // RFC 6733 §4.1.1: no field means the IETF code space.
		payload = data[8:]
		hdrLength = 8
	}
	bodyLen := a.Length - hdrLength
	if n := len(payload); n < bodyLen {
		return fmt.Errorf("%w: have %d need %d", errAVPDataTooShort, n, bodyLen)
	}
	dictAVP, ok := dictionary.AVP(application, a.Code, a.VendorID)
	if !ok {
		// RFC 6733 (October 2012) §4.1: retain unknown AVPs, with owned bytes.
		// Handling their M bit belongs to message processing, not decoding.
		a.Data = unknownCopy(payload[:bodyLen])
		return nil
	}
	// Handle grouped AVPs directly to avoid an intermediate copy.
	if dictAVP.Data.Type == datatype.GroupedType {
		// Command rules are not enforced while decoding, so a peer can nest a
		// Grouped AVP inside itself. Bound recursion even for empty groups.
		if depth >= maxDepth {
			a.Data = fallbackData(payload[:bodyLen], depth)
			if budget != nil && budget.maxGroupedDepth > 0 && depth >= budget.maxGroupedDepth {
				return fmt.Errorf("%w: %w: grouped AVP nesting exceeds limit %d", ErrDecodeLimit, errDecodeComplexity, budget.maxGroupedDepth)
			}
			return newAVPDecodeError(a, dictAVP.Data.Type, fmt.Errorf("%s(%d): %w", dictAVP.Name, dictAVP.Code, errGroupedTooDeep))
		}
		// RFC 6733 §7.5: Failed-AVP carries erroneous values as evidence.
		// Its members and their Grouped descendants may retain undecodable
		// payloads; framing and nesting limits still apply.
		failedAVP = failedAVP || (a.Code == avp.FailedAVP && a.VendorID == 0)
		g, groupErr := decodeGroupedFromBytes(payload[:bodyLen], application, dictionary, depth+1, maxDepth, failedAVP, budget)
		if groupErr != nil {
			if errors.Is(groupErr, ErrDecodeLimit) {
				return groupErr
			}
			var lengthErr *avpLengthError
			if errors.As(groupErr, &lengthErr) {
				// Preserve the complete outer AVP bytes for callers that need its
				// wire length, while the error separately carries a bounded
				// Failed-AVP hierarchy for RFC 6733 Sections 7.1.5 and 7.5.
				a.Data = fallbackData(payload[:bodyLen], depth)
				return lengthErr.withGroupedParent(a)
			}
			// Preserve raw bytes to prevent offset misalignment in the parent parse loop.
			a.Data = fallbackData(payload[:bodyLen], depth)
			err := fmt.Errorf("%s(%d): Grouped{%w}", dictAVP.Name, dictAVP.Code, groupErr)
			var decodeErr *avpDecodeError
			if errors.As(groupErr, &decodeErr) {
				return decodeErr.withGroupedParent(a, err)
			}
			return DecodeError(err)
		}
		a.Data = g
	} else {
		decoded, decodeErr := dictionary.DecodeAVP(dictAVP, payload[:bodyLen])
		if dictAVP.CustomDecoder() != nil && decodeErr == nil && isNilDatatype(decoded) {
			decodeErr = errors.New("decoder returned nil")
		}
		if decodeErr != nil || decoded.Len() != bodyLen {
			// Preserve raw bytes to prevent offset misalignment in the parent parse loop.
			if decodeErr == nil {
				decodeErr = fmt.Errorf("size mismatch: %s expects %d bytes, wire has %d", dictAVP.Data.TypeName, decoded.Len(), bodyLen)
			}
			a.Data = fallbackData(payload[:bodyLen], depth)
			return newAVPDecodeError(a, dictAVP.Data.Type, fmt.Errorf("%s(%d): %w", dictAVP.Name, dictAVP.Code, decodeErr))
		}
		if dictAVP.CustomDecoder() != nil {
			a.source = dictAVP
		}
		a.Data = decoded
	}
	return nil
}

// Serialize returns the byte sequence that represents this AVP.
// It requires at least the Code, Flags and Data fields set.
func (a *AVP) Serialize() ([]byte, error) {
	var path groupPath
	totalLen, err := a.checkedLen(&path)
	if err != nil {
		return nil, err
	}
	b := make([]byte, totalLen)
	if _, err := a.serializeToValidated(b); err != nil {
		return nil, err
	}
	return b, nil
}

// SerializeTo writes the byte sequence that represents this AVP to b.
// It validates capacity, structure, and value representation before mutating b.
func (a *AVP) SerializeTo(b []byte) error {
	var path groupPath
	totalLen, err := a.validateSerialize(&path)
	if err != nil {
		return err
	}
	if len(b) < totalLen {
		return io.ErrShortBuffer
	}
	_, err = a.serializeToValidated(b)
	return err
}

// groupPath tracks only the current ancestors. Keep shallow preflights on
// the stack and switch to constant-time lookups for deeper nesting.
type groupPath struct {
	stack  [8]*GroupedAVP
	depth  int // stays at len(stack) after promotion to the map
	active map[*GroupedAVP]struct{}
}

func (p *groupPath) push(g *GroupedAVP) bool {
	if p.depth == len(p.stack) {
		return p.pushDeep(g)
	}
	if slices.Contains(p.stack[:p.depth], g) {
		return false
	}
	p.stack[p.depth] = g
	p.depth++
	return true
}

func (p *groupPath) pushDeep(g *GroupedAVP) bool {
	if p.active == nil {
		p.active = make(map[*GroupedAVP]struct{}, 2*len(p.stack))
		for _, ancestor := range p.stack {
			p.active[ancestor] = struct{}{}
		}
	}
	if _, found := p.active[g]; found {
		return false
	}
	p.active[g] = struct{}{}
	return true
}

func (p *groupPath) pop(g *GroupedAVP) {
	if p.active != nil {
		delete(p.active, g)
	} else {
		p.depth--
	}
}

func (a *AVP) checkedLen(path *groupPath) (int, error) {
	if a == nil || a.Data == nil {
		return 0, errAVPSerializeNilData
	}
	return a.checkedLenData(a.Data, path)
}

func (a *AVP) checkedLenData(data datatype.Type, path *groupPath) (int, error) {
	hl := a.headerLen()
	var payloadLen int
	switch v := data.(type) {
	case datatype.Unsigned32, datatype.Integer32, datatype.Enumerated, datatype.Float32, datatype.Time:
		payloadLen = 4
	case datatype.Unsigned64, datatype.Integer64, datatype.Float64:
		payloadLen = 8
	case datatype.OctetString:
		payloadLen = len(v)
	case datatype.UTF8String:
		payloadLen = len(v)
	case datatype.DiameterIdentity:
		payloadLen = len(v)
	case datatype.DiameterURI:
		payloadLen = len(v)
	case datatype.IPFilterRule:
		payloadLen = len(v)
	case datatype.QoSFilterRule:
		payloadLen = len(v)
	case datatype.IPv4:
		payloadLen = v.Len()
	case datatype.IPv6:
		payloadLen = v.Len()
	case datatype.Grouped:
		payloadLen = len(v)
	case datatype.Unknown:
		payloadLen = len(v)
	case datatype.Address:
		payloadLen = v.Len()
	case *datatype.Address:
		if v == nil {
			return 0, errors.New("nil Address")
		}
		payloadLen = v.Len()
	case *GroupedAVP:
		if v == nil {
			return paddedAVPLength(hl), nil
		}
		if !path.push(v) {
			return 0, fmt.Errorf("AVP %d: cyclic GroupedAVP", a.Code)
		}
		consumed := 0
		for _, child := range v.AVP {
			childLen, err := child.checkedLen(path)
			if err != nil {
				return 0, err
			}
			if childLen < 0 || childLen > MaxMessageLength-hl-consumed {
				return 0, fmt.Errorf("AVP %d: grouped payload length exceeds 24-bit maximum %d", a.Code, MaxMessageLength-hl)
			}
			consumed += childLen
		}
		path.pop(v)
		return paddedAVPLength(hl + consumed), nil
	default:
		if isNilDatatype(data) {
			return 0, errAVPSerializeNilData
		}
		if unwrapped, ok := unwrapBuiltinDatatype(data); ok {
			return a.checkedLenData(unwrapped, path)
		}
		payloadLen = data.Len()
	}
	if payloadLen < 0 || payloadLen > MaxMessageLength-hl {
		return 0, fmt.Errorf("AVP %d payload length %d exceeds 24-bit maximum %d", a.Code, payloadLen, MaxMessageLength-hl)
	}
	return paddedAVPLength(hl + payloadLen), nil
}

func (a *AVP) validateSerialize(path *groupPath) (int, error) {
	if a == nil || a.Data == nil {
		return 0, errAVPSerializeNilData
	}
	return a.validateSerializeData(a.Data, path)
}

func (a *AVP) validateSerializeData(data datatype.Type, path *groupPath) (int, error) {
	hl := a.headerLen()
	var payloadLen int
	switch v := data.(type) {
	case datatype.Unsigned32, datatype.Integer32, datatype.Enumerated, datatype.Float32:
		payloadLen = 4
	case datatype.Unsigned64, datatype.Integer64, datatype.Float64:
		payloadLen = 8
	case datatype.OctetString:
		payloadLen = len(v)
	case datatype.UTF8String:
		payloadLen = len(v)
	case datatype.DiameterIdentity:
		payloadLen = len(v)
	case datatype.DiameterURI:
		payloadLen = len(v)
	case datatype.IPFilterRule:
		payloadLen = len(v)
	case datatype.QoSFilterRule:
		payloadLen = len(v)
	case datatype.Unknown:
		payloadLen = len(v)
	case datatype.Address:
		if err := v.Valid(); err != nil {
			return 0, err
		}
		payloadLen = v.Len()
	case *datatype.Address:
		if v == nil {
			return 0, errors.New("nil Address")
		}
		if err := v.Valid(); err != nil {
			return 0, err
		}
		payloadLen = v.Len()
	case datatype.IPv4:
		if err := v.Valid(); err != nil {
			return 0, err
		}
		payloadLen = v.Len()
	case datatype.IPv6:
		if err := v.Valid(); err != nil {
			return 0, err
		}
		payloadLen = v.Len()
	case datatype.Time:
		if err := v.Valid(); err != nil {
			return 0, err
		}
		payloadLen = 4
	case datatype.Grouped:
		if err := v.Valid(); err != nil {
			return 0, err
		}
		payloadLen = len(v)
	case *GroupedAVP:
		if v == nil {
			return paddedAVPLength(hl), nil
		}
		if !path.push(v) {
			return 0, fmt.Errorf("AVP %d: cyclic GroupedAVP", a.Code)
		}
		consumed := 0
		for _, child := range v.AVP {
			childLen, err := child.validateSerialize(path)
			if err != nil {
				return 0, err
			}
			if childLen < 0 || childLen > MaxMessageLength-hl-consumed {
				return 0, fmt.Errorf("AVP %d: grouped payload length exceeds 24-bit maximum %d", a.Code, MaxMessageLength-hl)
			}
			consumed += childLen
		}
		path.pop(v)
		return paddedAVPLength(hl + consumed), nil
	default:
		if isNilDatatype(data) {
			return 0, errAVPSerializeNilData
		}
		if unwrapped, ok := unwrapBuiltinDatatype(data); ok {
			return a.validateSerializeData(unwrapped, path)
		}
		payloadLen = data.Len()
		if payloadLen < 0 || payloadLen > MaxMessageLength-hl {
			return 0, fmt.Errorf("AVP %d payload length %d exceeds 24-bit maximum %d", a.Code, payloadLen, MaxMessageLength-hl)
		}
		if n := len(data.Serialize()); n != payloadLen {
			return 0, fmt.Errorf("AVP %d: serialized payload length %d disagrees with declared length %d", a.Code, n, payloadLen)
		}
		return paddedAVPLength(hl + payloadLen), nil
	}
	if payloadLen < 0 || payloadLen > MaxMessageLength-hl {
		return 0, fmt.Errorf("AVP %d payload length %d exceeds 24-bit maximum %d", a.Code, payloadLen, MaxMessageLength-hl)
	}
	return paddedAVPLength(hl + payloadLen), nil
}

// serializeToValidated returns the padded wire length. Grouped lengths are
// filled in once the children have been written (RFC 6733 §§4.1, 4.4).
func (a *AVP) serializeToValidated(b []byte) (int, error) {
	if a == nil || a.Data == nil {
		return 0, errAVPSerializeNilData
	}
	hl := a.headerLen()
	if len(b) < hl {
		return 0, io.ErrShortBuffer
	}
	if g, ok := a.Data.(*GroupedAVP); ok {
		offset := hl
		if g != nil {
			for _, child := range g.AVP {
				n, err := child.serializeToValidated(b[offset:])
				if err != nil {
					return 0, err
				}
				offset += n
			}
		}
		if offset > MaxMessageLength {
			return 0, fmt.Errorf("AVP %d: grouped length exceeds 24-bit maximum", a.Code)
		}
		a.serializeHeaderTo(b, offset-hl)
		return offset, nil
	}
	if n, err := a.serializeBuiltinAVP(a.Data, b, hl); n != 0 || err != nil {
		return n, err
	}
	if isNilDatatype(a.Data) {
		return 0, errAVPSerializeNilData
	}
	if unwrapped, ok := unwrapBuiltinDatatype(a.Data); ok {
		if n, err := a.serializeBuiltinAVP(unwrapped, b, hl); n != 0 || err != nil {
			return n, err
		}
	}
	payloadLen := a.Data.Len()
	if payloadLen < 0 || payloadLen > MaxMessageLength-hl {
		return 0, fmt.Errorf("AVP %d payload length %d exceeds 24-bit maximum %d", a.Code, payloadLen, MaxMessageLength-hl)
	}
	totalLen := paddedAVPLength(hl + payloadLen)
	if len(b) < totalLen {
		return 0, io.ErrShortBuffer
	}
	payload := a.Data.Serialize()
	if len(payload) != payloadLen {
		return 0, fmt.Errorf("AVP %d: serialized payload length %d disagrees with declared length %d", a.Code, len(payload), payloadLen)
	}
	a.serializeHeaderTo(b, payloadLen)
	copy(b[hl:], payload)
	clear(b[hl+payloadLen : totalLen])
	return totalLen, nil
}

// serializeBuiltinAVP dispatches only concrete built-in datatypes to their
// zero-allocation SerializeTo methods in a single switch. Custom wrapper types
// that embed a built-in datatype and override Serialize are intentionally not
// matched here, avoiding Go method-promotion bypass.
func (a *AVP) serializeBuiltinAVP(data datatype.Type, b []byte, hl int) (int, error) {
	writeString := func(src string) (int, error) {
		payloadLen := len(src)
		if payloadLen > MaxMessageLength-hl {
			return 0, fmt.Errorf("AVP %d payload length %d exceeds 24-bit maximum %d", a.Code, payloadLen, MaxMessageLength-hl)
		}
		totalLen := paddedAVPLength(hl + payloadLen)
		if len(b) < totalLen {
			return 0, io.ErrShortBuffer
		}
		a.serializeHeaderTo(b, payloadLen)
		copy(b[hl:], src)
		clear(b[hl+payloadLen : totalLen])
		return totalLen, nil
	}
	writeBytes := func(src []byte) (int, error) {
		payloadLen := len(src)
		if payloadLen > MaxMessageLength-hl {
			return 0, fmt.Errorf("AVP %d payload length %d exceeds 24-bit maximum %d", a.Code, payloadLen, MaxMessageLength-hl)
		}
		totalLen := paddedAVPLength(hl + payloadLen)
		if len(b) < totalLen {
			return 0, io.ErrShortBuffer
		}
		a.serializeHeaderTo(b, payloadLen)
		copy(b[hl:], src)
		clear(b[hl+payloadLen : totalLen])
		return totalLen, nil
	}
	writeWith := func(payloadLen int, fn func([]byte) (int, error)) (int, error) {
		if payloadLen < 0 || payloadLen > MaxMessageLength-hl {
			return 0, fmt.Errorf("AVP %d payload length %d exceeds 24-bit maximum %d", a.Code, payloadLen, MaxMessageLength-hl)
		}
		totalLen := paddedAVPLength(hl + payloadLen)
		if len(b) < totalLen {
			return 0, io.ErrShortBuffer
		}
		written, err := fn(b[hl : hl+payloadLen])
		if err != nil {
			return 0, err
		}
		if written != payloadLen {
			return 0, fmt.Errorf("AVP %d: serialized payload length %d disagrees with declared length %d", a.Code, written, payloadLen)
		}
		a.serializeHeaderTo(b, payloadLen)
		clear(b[hl+written : totalLen])
		return totalLen, nil
	}
	switch v := data.(type) {
	case datatype.Unsigned32:
		if len(b) < hl+4 {
			return 0, io.ErrShortBuffer
		}
		a.serializeHeaderTo(b, 4)
		binary.BigEndian.PutUint32(b[hl:hl+4], uint32(v))
		return hl + 4, nil
	case datatype.Integer32:
		if len(b) < hl+4 {
			return 0, io.ErrShortBuffer
		}
		a.serializeHeaderTo(b, 4)
		binary.BigEndian.PutUint32(b[hl:hl+4], uint32(v))
		return hl + 4, nil
	case datatype.Enumerated:
		if len(b) < hl+4 {
			return 0, io.ErrShortBuffer
		}
		a.serializeHeaderTo(b, 4)
		binary.BigEndian.PutUint32(b[hl:hl+4], uint32(v))
		return hl + 4, nil
	case datatype.Unsigned64:
		if len(b) < hl+8 {
			return 0, io.ErrShortBuffer
		}
		a.serializeHeaderTo(b, 8)
		binary.BigEndian.PutUint64(b[hl:hl+8], uint64(v))
		return hl + 8, nil
	case datatype.Integer64:
		if len(b) < hl+8 {
			return 0, io.ErrShortBuffer
		}
		a.serializeHeaderTo(b, 8)
		binary.BigEndian.PutUint64(b[hl:hl+8], uint64(v))
		return hl + 8, nil
	case datatype.OctetString:
		return writeString(string(v))
	case datatype.UTF8String:
		return writeString(string(v))
	case datatype.DiameterIdentity:
		return writeString(string(v))
	case datatype.DiameterURI:
		return writeString(string(v))
	case datatype.IPFilterRule:
		return writeString(string(v))
	case datatype.QoSFilterRule:
		return writeString(string(v))
	case datatype.Unknown:
		return writeBytes(v)
	case datatype.Float32:
		return writeWith(4, v.SerializeTo)
	case datatype.Float64:
		return writeWith(8, v.SerializeTo)
	case datatype.Time:
		return writeWith(4, v.SerializeTo)
	case datatype.IPv4:
		return writeWith(v.Len(), v.SerializeTo)
	case datatype.IPv6:
		return writeWith(v.Len(), v.SerializeTo)
	case datatype.Grouped:
		return writeWith(len(v), v.SerializeTo)
	case datatype.Address:
		return writeWith(v.Len(), v.SerializeTo)
	case *datatype.Address:
		if v == nil {
			return 0, errors.New("nil Address")
		}
		return writeWith(v.Len(), v.SerializeTo)
	default:
		return 0, nil
	}
}

func (a *AVP) serializeHeaderTo(b []byte, payloadLen int) int {
	binary.BigEndian.PutUint32(b[0:4], a.Code)
	b[4] = a.Flags
	hl := a.headerLen()
	putUint24(b[5:8], uint32(hl+payloadLen))
	if a.Flags&avp.Vbit == avp.Vbit {
		binary.BigEndian.PutUint32(b[8:12], a.VendorID)
	}
	return hl
}

// Len returns the length of this AVP in bytes with padding.
func (a *AVP) Len() int {
	if a == nil {
		return 0
	}
	switch d := a.Data.(type) {
	case nil:
		length := a.Length
		if headerLen := a.headerLen(); length < headerLen {
			length = headerLen
		}
		return paddedAVPLength(length)
	case datatype.Unknown:
		return paddedAVPLength(a.headerLen() + len(d))
	case datatype.Unsigned32, datatype.Integer32, datatype.Enumerated, datatype.Float32, datatype.Time:
		return a.headerLen() + 4
	case datatype.Unsigned64, datatype.Integer64, datatype.Float64:
		return a.headerLen() + 8
	case datatype.OctetString:
		return paddedAVPLength(a.headerLen() + len(d))
	case datatype.UTF8String:
		return paddedAVPLength(a.headerLen() + len(d))
	case datatype.DiameterIdentity:
		return paddedAVPLength(a.headerLen() + len(d))
	case *GroupedAVP:
		return paddedAVPLength(a.headerLen() + d.Len())
	case datatype.Address:
		return paddedAVPLength(a.headerLen() + d.Len())
	case *datatype.Address:
		if d == nil {
			return a.headerLen()
		}
		return paddedAVPLength(a.headerLen() + d.Len())
	default:
		return a.lenSlow()
	}
}

func (a *AVP) lenSlow() int {
	if isNilDatatype(a.Data) {
		length := a.Length
		if headerLen := a.headerLen(); length < headerLen {
			length = headerLen
		}
		return paddedAVPLength(length)
	}
	return paddedAVPLength(a.headerLen() + a.Data.Len())
}

// paddedAVPLength returns the bytes consumed by an AVP, including padding.
// RFC 6733 section 4.1 excludes padding from AVP Length while requiring the
// next AVP to start on a 32-bit boundary.
func paddedAVPLength(length int) int {
	return (length + 3) &^ 3
}

func (a *AVP) headerLen() int {
	if a.Flags&avp.Vbit == avp.Vbit {
		return 12
	}
	return 8
}

func (a *AVP) String() string {
	if a == nil {
		return "<nil>"
	}
	value := "<nil>"
	if !isNilDatatype(a.Data) {
		value = a.Data.String()
	}
	return fmt.Sprintf("{Code:%d,Flags:0x%x,Length:%d,VendorId:%d,Value:%s}",
		a.Code,
		a.Flags,
		a.Len(),
		a.VendorID,
		value,
	)
}

// fallbackData keeps the payload of an AVP that failed to decode, enclosed by
// depth Grouped AVPs. Callers keep only the outermost AVP, so it owns a copy
// that stays valid after ReadMessage returns its pooled buffer. A failed
// member makes its enclosing Grouped AVP fall back too and discard its
// members, so a member's payload may alias the input: copying at every level
// multiplied the work by the nesting depth, 33 times the message size for an
// over-deep 16 MB message. Members that leave the decoder through a Failed-AVP
// or DecodeGroupedFromBytes are copied there by ownAVPData.
func fallbackData(payload []byte, depth int) datatype.Unknown {
	if depth > 0 {
		return datatype.Unknown(payload)
	}
	return unknownCopy(payload)
}

// ownAVPData gives a decoded Grouped member that leaves the decoder its own
// copy of fallback bytes. An AVP that decoded without error holds no input
// bytes: the datatype decoders copy theirs, and a Grouped AVP owns any
// failed members it retains inside Failed-AVP.
func ownAVPData(a *AVP) {
	if u, ok := a.Data.(datatype.Unknown); ok {
		a.Data = unknownCopy(u)
	}
}

// unknownCopy returns b as a datatype.Unknown with its own backing array.
func unknownCopy(b []byte) datatype.Unknown {
	return datatype.Unknown(append([]byte(nil), b...))
}

// CloneScalarData detaches a non-nil scalar value for a message copy.
// A nil snapshot uses the original codec of a decoded, detached AVP.
func (a *AVP) CloneScalarData(snapshot *dict.Snapshot, appID uint32) datatype.Type {
	if isNilDatatype(a.Data) {
		return a.Data
	}
	// A copy must not turn an out-of-range time into a different date or
	// malformed IP data into an unchecked Unknown. Keep invalid values
	// detached so the eventual write reports the original validation error.
	var raw []byte
	var err error
	data, _ := unwrapBuiltinDatatype(a.Data)
	switch v := data.(type) {
	case datatype.Time:
		raw, err = v.MarshalBinary()
		if err != nil {
			return v
		}
	case datatype.IPv4:
		raw, err = v.MarshalBinary()
		if err != nil {
			return datatype.IPv4(append([]byte(nil), v...))
		}
	case datatype.Address:
		raw, err = v.MarshalBinary()
		if err != nil {
			return v.Clone()
		}
	default:
		raw = append([]byte(nil), a.Data.Serialize()...)
	}
	id := a.Data.Type()
	var value datatype.Type
	switch {
	case snapshot != nil && id != datatype.UnknownType:
		if def, ok := snapshot.AVP(appID, a.Code, a.VendorID); ok && def.CustomDecoder() != nil {
			value, err = snapshot.DecodeAVP(def, raw)
		} else {
			value, err = snapshot.Decode(id, raw)
		}
	case a.source != nil:
		value, err = a.source.CustomDecoder()(raw)
	default:
		value, err = datatype.Decode(id, raw)
	}
	if err != nil || isNilDatatype(value) {
		return datatype.Unknown(raw)
	}
	return value
}
