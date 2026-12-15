// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package datatype

import "errors"

// ErrInvalidLength reports a wire payload whose byte length does not match a
// fixed-width Diameter datatype (RFC 6733 §§4.2–4.3).
var ErrInvalidLength = errors.New("invalid datatype length")

// Type is an interface to support Diameter AVP data types.
type Type interface {
	Serialize() []byte
	Len() int
	Padding() int
	Type() TypeID
	String() string
}

// SerializerTo is implemented by built-in datatypes that can validate and
// encode their payload directly into a destination buffer without allocating
// an intermediate byte slice. diam.AVP.SerializeTo dispatches only concrete
// built-in types to SerializeTo so custom wrappers that embed a built-in type
// and override Serialize are never bypassed by method promotion.
type SerializerTo interface {
	SerializeTo(b []byte) (int, error)
}

// TypeID is the identifier of an AVP data type.
type TypeID int

// List of available AVP data types.
const (
	UnknownType TypeID = iota
	AddressType
	DiameterIdentityType
	DiameterURIType
	EnumeratedType
	Float32Type
	Float64Type
	GroupedType
	IPFilterRuleType
	IPv4Type
	Integer32Type
	Integer64Type
	OctetStringType
	QoSFilterRuleType
	TimeType
	UTF8StringType
	Unsigned32Type
	Unsigned64Type
	IPv6Type
)

// Available is a map of data types available, indexed by name.
var Available = map[string]TypeID{
	"Address":          AddressType,
	"DiameterIdentity": DiameterIdentityType,
	"DiameterURI":      DiameterURIType,
	"Enumerated":       EnumeratedType,
	"Float32":          Float32Type,
	"Float64":          Float64Type,
	"Grouped":          GroupedType,
	"IPFilterRule":     IPFilterRuleType,
	"IPv4":             IPv4Type,
	"IPv6":             IPv6Type,
	"Integer32":        Integer32Type,
	"Integer64":        Integer64Type,
	"OctetString":      OctetStringType,
	"QoSFilterRule":    QoSFilterRuleType,
	"Time":             TimeType,
	"UTF8String":       UTF8StringType,
	"Unsigned32":       Unsigned32Type,
	"Unsigned64":       Unsigned64Type,
}

var typeNames = [...]string{
	UnknownType:          "Unknown",
	AddressType:          "Address",
	DiameterIdentityType: "DiameterIdentity",
	DiameterURIType:      "DiameterURI",
	EnumeratedType:       "Enumerated",
	Float32Type:          "Float32",
	Float64Type:          "Float64",
	GroupedType:          "Grouped",
	IPFilterRuleType:     "IPFilterRule",
	IPv4Type:             "IPv4",
	Integer32Type:        "Integer32",
	Integer64Type:        "Integer64",
	OctetStringType:      "OctetString",
	QoSFilterRuleType:    "QoSFilterRule",
	TimeType:             "Time",
	UTF8StringType:       "UTF8String",
	Unsigned32Type:       "Unsigned32",
	Unsigned64Type:       "Unsigned64",
	IPv6Type:             "IPv6",
}

// TypeName returns the canonical dictionary name for a built-in TypeID, or
// empty string if id is unrecognized.
func TypeName(id TypeID) string {
	if id >= 0 && int(id) < len(typeNames) {
		return typeNames[id]
	}
	return ""
}
