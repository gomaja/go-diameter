package diam

import (
	"errors"
	"fmt"
	"slices"

	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
)

// CloneWithSnapshot makes an independent outbound message pinned to snapshot
// (or m.DictionarySnapshot when nil). Like a wire copy, it carries no receive
// stream, context, dispatch barrier or transport ownership.
func (m *Message) CloneWithSnapshot(snapshot *dict.Snapshot) (*Message, error) {
	// Validate lengths, cycles and scalar encodings before following pointers.
	size, err := m.serializedLengthChecked()
	if err != nil {
		return nil, err
	}
	if snapshot == nil {
		snapshot = m.DictionarySnapshot()
	}
	h := *m.Header
	// RFC 6733 §3, Verified Erratum 3805. Lengths can be stale after AVP edits.
	h.MessageLength = uint32(size)
	out := &Message{Header: &h, dictionary: m.Dictionary(), snapshot: snapshot}
	if h.Version != 1 {
		return out, &MessageError{ResultCode: UnsupportedVersion, Fatal: true, Err: fmt.Errorf("unsupported Diameter version: %d", h.Version)}
	}
	cmd, _ := snapshot.FindCommand(h.ApplicationID, h.CommandCode)
	if m.maxAVPsFor(cmd) == 0 {
		return out, fmt.Errorf("command %s (%d) has no AVPs defined in the dictionary", cmd.Name, cmd.Code)
	}
	out.AVP = make([]*AVP, len(m.AVP))
	values := make([]AVP, len(m.AVP))
	var failures *decodeErrors
	for i, src := range m.AVP {
		a := &values[i]
		if !out.cloneAVP(a, src, 0) {
			// A custom decoder, a type change or malformed Grouped data
			// requires the pinned decoder, including its Failed-AVP evidence.
			// Restrict this work to the affected top-level AVP.
			wire, err := src.Serialize()
			if err != nil {
				return nil, err
			}
			a, err = decodeAVP(wire, h.ApplicationID, snapshot, 0, false)
			if err != nil {
				if errors.Is(err, ErrDecodeLimit) {
					return out, err
				}
				if length, ok := errors.AsType[*avpLengthError](err); ok {
					return out, &MessageError{ResultCode: InvalidAVPLength, FailedAVP: length.failedAVP, Err: length}
				}
				if a.Data == nil {
					return out, err
				}
				failures = failures.add(err)
			}
		}
		out.AVP[i] = a
		if failed := unknownMandatoryHierarchy(a, h.ApplicationID, snapshot); failed != nil {
			out.unknownMandatoryAVPs = append(out.unknownMandatoryAVPs, failed)
		}
	}
	if failures == nil {
		// Existing diagnostics are metadata. Strict mode applies to failures
		// decoding this copy against the chosen snapshot.
		out.DecodeErr = m.DecodeErr
		return out, nil
	}
	out.DecodeErr = fmt.Errorf("failed to decode one or more AVPs: {%w}", failures)
	return out, out.strictDecodeError()
}

// cloneAVP copies the built-in representations directly. Never share an
// arbitrary implementation of datatype.Type, even if it reports a built-in ID.
func (m *Message) cloneAVP(dst, src *AVP, depth int) bool {
	// A sibling may keep this entire backing array alive after a fallback.
	// Never store caller-owned Data in it, even temporarily.
	*dst = AVP{Code: src.Code, Flags: src.Flags, VendorID: src.VendorID}
	if dst.Flags&avp.Vbit == 0 {
		dst.VendorID = 0
	}
	data, _ := unwrapBuiltinDatatype(src.Data)
	def, known := m.snapshot.AVP(m.Header.ApplicationID, dst.Code, dst.VendorID)
	if known && def.CustomDecoder() != nil {
		return false
	}
	if g, ok := data.(*GroupedAVP); ok {
		// RFC 6733 §4.4. Respect the negotiated decoder's nesting bound.
		if !known || depth >= m.snapshot.MaxGroupedDepth() || def.Data.Type != datatype.GroupedType {
			return false
		}
		group := &GroupedAVP{}
		dst.Data = group
		dst.Length = dst.headerLen()
		if g != nil {
			group.AVP = make([]*AVP, len(g.AVP))
			children := make([]AVP, len(g.AVP))
			for i, child := range g.AVP {
				if !m.cloneAVP(&children[i], child, depth+1) {
					return false
				}
				group.AVP[i] = &children[i]
				dst.Length += paddedAVPLength(children[i].Length)
			}
		}
		return true
	}
	if !known {
		if data.Type() != datatype.UnknownType {
			return false
		}
	} else if def.Data.Type != data.Type() || def.Data.Type == datatype.GroupedType {
		return false
	}
	switch v := data.(type) {
	case datatype.Unsigned32, datatype.Unsigned64, datatype.Integer32, datatype.Integer64,
		datatype.Enumerated, datatype.Float32, datatype.Float64, datatype.Time,
		datatype.OctetString, datatype.UTF8String, datatype.DiameterIdentity,
		datatype.DiameterURI, datatype.IPFilterRule, datatype.QoSFilterRule:
		dst.Data = v
	case datatype.Address:
		dst.Data = v.Clone()
	case datatype.IPv4:
		dst.Data = slices.Clone(v)
	case datatype.IPv6:
		dst.Data = slices.Clone(v)
	case datatype.Unknown:
		dst.Data = slices.Clone(v)
	default:
		return false
	}
	dst.Length = dst.headerLen() + data.Len()
	return true
}
