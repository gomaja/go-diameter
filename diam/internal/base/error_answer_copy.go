package base

import (
	"strings"
	"unicode/utf8"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/internal/validation"
)

// rebuildAnswerAVP preserves a received value while applying RFC 6733 §4.1's
// sending rules at every level. Receive-side tolerance of M and reserved bits
// must not prevent the answers required by §§6.2 and 7 from being sent.
func rebuildAnswerAVP(received *diam.AVP, appID uint32, definitions *dict.Snapshot, depth int) *diam.AVP {
	if received == nil || received.Data == nil {
		return nil
	}
	flags := received.Flags & avp.Mbit
	definition, err := definitions.FindAVP(appID, received.Code, received.VendorID)
	if err == nil {
		if _, raw := received.Data.(datatype.Unknown); raw {
			// Undecoded known values cannot be reused as ordinary answer fields.
			return nil
		}
		if definition.Data.Type != datatype.GroupedType && !reusableKnownValue(received.Data, definition) {
			return nil
		}
		flags = 0
		if strings.Contains(definition.Must, "M") {
			flags |= avp.Mbit
		}
		if strings.Contains(definition.Must, "P") {
			flags |= avp.Pbit
		}
	}
	if received.VendorID != 0 {
		flags |= avp.Vbit
	}
	data := received.Data
	// RFC 6733 §7.5: Failed-AVP descendants are evidence, including their flags.
	if received.Code == avp.FailedAVP && received.VendorID == 0 {
		if !answerEvidenceFits(received, depth, definitions.MaxGroupedDepth()) {
			return nil
		}
	} else {
		var group *diam.GroupedAVP
		switch value := data.(type) {
		case *diam.GroupedAVP:
			group = value
			if group == nil {
				return nil
			}
		case datatype.Grouped:
			group, err = diam.DecodeGroupedWithSnapshot(value, appID, definitions)
			if err != nil {
				return nil
			}
		}
		if group != nil {
			if depth >= definitions.MaxGroupedDepth() {
				return nil
			}
			copied := &diam.GroupedAVP{AVP: make([]*diam.AVP, 0, len(group.AVP))}
			for _, child := range group.AVP {
				rebuilt := rebuildAnswerAVP(child, appID, definitions, depth+1)
				if rebuilt == nil {
					return nil
				}
				copied.AVP = append(copied.AVP, rebuilt)
			}
			data = copied
		}
	}
	return diam.NewAVP(received.Code, flags, received.VendorID, data)
}

func reusableKnownValue(data datatype.Type, def *dict.AVP) bool {
	if data == nil || def == nil || data.Type() != def.Data.Type {
		return false
	}
	switch def.Data.Type {
	case datatype.Integer32Type, datatype.Unsigned32Type, datatype.EnumeratedType, datatype.Float32Type, datatype.TimeType, datatype.IPv4Type:
		if data.Len() != 4 {
			return false
		}
	case datatype.Integer64Type, datatype.Unsigned64Type, datatype.Float64Type:
		if data.Len() != 8 {
			return false
		}
	case datatype.IPv6Type:
		if data.Len() != 16 {
			return false
		}
	}
	switch v := data.(type) {
	case datatype.Enumerated:
		if v == 0 && validation.NeedsRequestValue(def) {
			return false
		}
	case *datatype.Enumerated:
		if v == nil || (*v == 0 && validation.NeedsRequestValue(def)) {
			return false
		}
	case datatype.UTF8String:
		return utf8.ValidString(string(v))
	case *datatype.UTF8String:
		return v != nil && utf8.ValidString(string(*v))
	case datatype.Address:
		return v.Valid() == nil
	case *datatype.Address:
		return v != nil && v.Valid() == nil
	case datatype.IPv4:
		return v.Valid() == nil
	case datatype.IPv6:
		return v.Valid() == nil
	case datatype.Time:
		return v.Valid() == nil
	}
	return true
}

// Check evidence without changing its flags or interpreting its payload.
func answerEvidenceFits(a *diam.AVP, depth, limit int) bool {
	if a == nil || a.Data == nil {
		return false
	}
	if group, ok := a.Data.(*diam.GroupedAVP); ok {
		if group == nil || depth >= limit {
			return false
		}
		for _, child := range group.AVP {
			if !answerEvidenceFits(child, depth+1, limit) {
				return false
			}
		}
	}
	return true
}
