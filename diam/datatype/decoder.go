// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package datatype

import (
	"errors"
	"fmt"
	"maps"
	"strings"
)

// DecoderFunc is an adapter to decode a byte array to an AVP data type.
//
// A DecoderFunc must be safe for concurrent calls. It must not retain its
// argument after it returns. ReadMessage
// decodes from a pooled buffer that the next message overwrites. Copy any
// bytes the result keeps, as the built-in decoders do.
type DecoderFunc func([]byte) (Type, error)

// DecoderRegistry is immutable. Its zero value selects the built-in decoders.
type DecoderRegistry struct{ table *decoderTable }

const maxTypeID = IPv6Type + 1

type decoderTable struct {
	builtin [maxTypeID]DecoderFunc
	custom  map[TypeID]DecoderFunc // includes overridden built-ins for restoration
	names   map[string]TypeID
	ids     map[TypeID]string
}

var builtins = func() *decoderTable {
	t := &decoderTable{
		builtin: [maxTypeID]DecoderFunc{
			UnknownType:          DecodeUnknown,
			AddressType:          DecodeAddress,
			DiameterIdentityType: DecodeDiameterIdentity,
			DiameterURIType:      DecodeDiameterURI,
			EnumeratedType:       DecodeEnumerated,
			Float32Type:          DecodeFloat32,
			Float64Type:          DecodeFloat64,
			GroupedType:          DecodeGrouped,
			IPFilterRuleType:     DecodeIPFilterRule,
			IPv4Type:             DecodeIPv4,
			IPv6Type:             DecodeIPv6,
			Integer32Type:        DecodeInteger32,
			Integer64Type:        DecodeInteger64,
			OctetStringType:      DecodeOctetString,
			QoSFilterRuleType:    DecodeQoSFilterRule,
			TimeType:             DecodeTime,
			UTF8StringType:       DecodeUTF8String,
			Unsigned32Type:       DecodeUnsigned32,
			Unsigned64Type:       DecodeUnsigned64,
		},
		custom: make(map[TypeID]DecoderFunc),
		names:  make(map[string]TypeID),
		ids:    make(map[TypeID]string),
	}
	for id, fn := range t.builtin {
		if fn == nil {
			panic("datatype: missing built-in decoder")
		}
		t.names[typeNames[id]] = TypeID(id)
		t.ids[TypeID(id)] = typeNames[id]
	}
	return t
}()

// BuiltinDecoders returns the unmodified registry.
func BuiltinDecoders() DecoderRegistry { return DecoderRegistry{} }

func (r DecoderRegistry) entries() *decoderTable {
	if r.table == nil {
		return builtins
	}
	return r.table
}

func (r DecoderRegistry) clone() *decoderTable {
	t := *r.entries()
	t.custom = maps.Clone(t.custom)
	t.names = maps.Clone(t.names)
	t.ids = maps.Clone(t.ids)
	return &t
}

// WithDecoder adds or replaces a decoder without changing its name.
func (r DecoderRegistry) WithDecoder(id TypeID, fn DecoderFunc) (DecoderRegistry, error) {
	if id < 0 || fn == nil {
		return r, fmt.Errorf("datatype: invalid decoder for TypeID %d", id)
	}
	t := r.clone()
	if id < maxTypeID {
		t.builtin[id] = fn
	}
	t.custom[id] = fn
	return DecoderRegistry{t}, nil
}

// WithType adds a new dictionary name and decoder. Use WithDecoder to replace one.
func (r DecoderRegistry) WithType(id TypeID, name string, fn DecoderFunc) (DecoderRegistry, error) {
	if strings.TrimSpace(name) == "" {
		return r, errors.New("datatype: empty type name")
	}
	if _, ok := r.Resolve(name); ok {
		return r, fmt.Errorf("datatype: duplicate type name %q", name)
	}
	if _, ok := r.Lookup(id); ok {
		return r, fmt.Errorf("datatype: duplicate TypeID %d", id)
	}
	next, err := r.WithDecoder(id, fn)
	if err != nil {
		return r, err
	}
	next.table.names[name] = id
	next.table.ids[id] = name
	return next, nil
}

// ErrCannotUnregisterBuiltin indicates that there is no override to restore.
var ErrCannotUnregisterBuiltin = errors.New("datatype: cannot unregister a built-in TypeID")

// WithoutDecoder removes a custom type or restores the original built-in.
func (r DecoderRegistry) WithoutDecoder(id TypeID) (DecoderRegistry, error) {
	if id < 0 {
		return r, fmt.Errorf("datatype: negative TypeID %d", id)
	}
	if r.entries().custom[id] == nil {
		if id < maxTypeID {
			return r, ErrCannotUnregisterBuiltin
		}
		return r, nil
	}
	t := r.clone()
	delete(t.custom, id)
	if id < maxTypeID {
		t.builtin[id] = builtins.builtin[id]
	} else {
		delete(t.names, t.ids[id])
		delete(t.ids, id)
	}
	return DecoderRegistry{t}, nil
}

// Lookup returns the decoder for id.
func (r DecoderRegistry) Lookup(id TypeID) (DecoderFunc, bool) {
	t := r.entries()
	if uint(id) < uint(maxTypeID) {
		return t.builtin[id], true
	}
	fn, ok := t.custom[id]
	return fn, ok
}

// Resolve looks up a case-sensitive type name.
func (r DecoderRegistry) Resolve(name string) (TypeID, bool) {
	id, ok := r.entries().names[name]
	return id, ok
}

// TypeName returns the registered name, if any.
func (r DecoderRegistry) TypeName(id TypeID) (string, bool) {
	name, ok := r.entries().ids[id]
	return name, ok
}

// TypeNames returns an independent copy of the name index.
func (r DecoderRegistry) TypeNames() map[string]TypeID { return maps.Clone(r.entries().names) }

// Decode dispatches a payload using this registry.
func (r DecoderRegistry) Decode(id TypeID, b []byte) (Type, error) {
	t := r.entries()
	if uint(id) < uint(maxTypeID) {
		return t.builtin[id](b)
	}
	if fn, ok := t.custom[id]; ok {
		return fn(b)
	}
	return nil, fmt.Errorf("unknown data type: %d", id)
}

// Decode uses only the built-in decoders.
func Decode(id TypeID, b []byte) (Type, error) { return BuiltinDecoders().Decode(id, b) }

// IsCustom reports whether id uses a user-supplied decoder.
func (r DecoderRegistry) IsCustom(id TypeID) bool { return r.entries().custom[id] != nil }
