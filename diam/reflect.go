// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package diam

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"time"

	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
)

// parseAvpTag returns the AVP name in an avp struct tag and whether its
// omitempty option is set. Options follow the name as a comma-separated list
// and match exactly, as in encoding/json.
func parseAvpTag(tag reflect.StructTag) (string, bool) {
	avpName, opts, _ := strings.Cut(tag.Get("avp"), ",")
	for opts != "" {
		var opt string
		opt, opts, _ = strings.Cut(opts, ",")
		if opt == "omitempty" {
			return avpName, true
		}
	}
	return avpName, false
}

func isEmptyValue(v reflect.Value) bool {
	if v.CanInterface() {
		switch {
		case v.Type().ConvertibleTo(reflect.TypeFor[datatype.Address]()):
			address := v.Convert(reflect.TypeFor[datatype.Address]()).Interface().(datatype.Address)
			return address.Family == 0 && len(address.Value) == 0
		case v.Type().ConvertibleTo(reflect.TypeFor[netip.Addr]()):
			return !v.Convert(reflect.TypeFor[netip.Addr]()).Interface().(netip.Addr).IsValid()
		}
	}
	switch v.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return v.Len() == 0
	case reflect.Bool:
		return !v.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return v.Uint() == 0
	case reflect.Float32, reflect.Float64:
		return v.Float() == 0
	case reflect.Interface, reflect.Pointer:
		return v.IsNil()
	}
	return false
}

// Marshal encodes struct into AVPs. Address fields support datatype.Address,
// net.IP, netip.Addr, and named types with the same underlying types.
func (m *Message) Marshal(src interface{}) error {
	v := reflect.ValueOf(src)
	if v.Kind() != reflect.Pointer || v.IsNil() {
		return errors.New("src is not a pointer to struct")
	}
	avps, err := marshalStruct(m, m.DictionarySnapshot(), v, nil)
	if err != nil {
		return err
	}
	m.AVP = avps
	m.Header.MessageLength = uint32(m.Len())
	return nil
}

type marshalVisit struct {
	ptr    uintptr
	length int
	typ    reflect.Type
}

func marshalStruct(m *Message, snapshot *dict.Snapshot, field reflect.Value, seen map[marshalVisit]bool) ([]*AVP, error) {
	var err error
	var dictAVP *dict.AVP
	var avps []*AVP

	if field.Kind() == reflect.Pointer {
		if field.IsNil() {
			return nil, errors.New("src is not a pointer to struct")
		}
		visit := marshalVisit{ptr: field.Pointer(), typ: field.Type()}
		if seen != nil && seen[visit] {
			return nil, fmt.Errorf("cyclic pointer in %s", field.Type())
		}
		if seen == nil {
			seen = make(map[marshalVisit]bool, 4)
		}
		seen[visit] = true
		defer delete(seen, visit)
	}
	base := reflect.Indirect(field)
	if !base.IsValid() || base.Kind() != reflect.Struct {
		return nil, errors.New("src is not a pointer to struct")
	}

	for n := 0; n < base.NumField(); n++ {
		f := base.Field(n)
		bt := base.Type().Field(n)

		if bt.Anonymous && bt.Type.Kind() == reflect.Struct && len(bt.Tag) == 0 {
			embeddedAvps, err := marshalStruct(m, snapshot, f, seen)
			if err != nil {
				return nil, err
			}
			avps = append(avps, embeddedAvps...)
			continue
		}

		avpName, omitEmpty := parseAvpTag(bt.Tag)
		if len(avpName) == 0 || (omitEmpty && isEmptyValue(f)) {
			// TODO: check the required attribute in AVP rule?
			continue
		}
		if !bt.IsExported() {
			return nil, fmt.Errorf("cannot marshal unexported field %s for AVP %s", bt.Name, avpName)
		}

		// Lookup the AVP name (tag) in the dictionary, the dictionary AVP has the code.
		dictAVP, err = snapshot.FindAVPByName(m.Header.ApplicationID, avpName)
		if err != nil {
			return nil, err
		}

		avpList, err := marshal(m, snapshot, f, dictAVP, seen)
		if err != nil {
			return nil, err
		}
		avps = append(avps, avpList...)
	}

	return avps, nil
}

// marshal returns AVPs encoded from field using fieldAVP's dictionary definition.
func marshal(m *Message, snapshot *dict.Snapshot, field reflect.Value, fieldAVP *dict.AVP, seen map[marshalVisit]bool) ([]*AVP, error) {
	var data datatype.Type
	var avps []*AVP
	fieldType := field.Type()

	// Allow raw AVP / *AVP / []AVP / []*AVP fields for any dictionary type.
	switch fieldType {
	case reflect.TypeFor[*AVP]():
		if field.IsNil() {
			return avps, nil
		}
		return append(avps, field.Interface().(*AVP)), nil
	case reflect.TypeFor[AVP]():
		copied := field.Interface().(AVP)
		return append(avps, &copied), nil
	case reflect.TypeFor[[]*AVP]():
		for _, item := range field.Interface().([]*AVP) {
			if item != nil {
				avps = append(avps, item)
			}
		}
		return avps, nil
	case reflect.TypeFor[[]AVP]():
		for _, item := range field.Interface().([]AVP) {
			copied := item
			avps = append(avps, &copied)
		}
		return avps, nil
	}

	switch field.Kind() {
	case reflect.Slice:
		// Byte slices (including net.IP, datatype.IPv4, datatype.IPv6, datatype.Grouped)
		// represent a single AVP payload rather than repeated AVPs.
		if fieldType.Elem().Kind() == reflect.Uint8 {
			break
		}
		if field.Len() > 0 {
			visit := marshalVisit{ptr: field.Pointer(), length: field.Len(), typ: fieldType}
			if seen != nil && seen[visit] {
				return nil, fmt.Errorf("%s: cyclic slice in %s", fieldAVP.Name, fieldType)
			}
			if seen == nil {
				seen = make(map[marshalVisit]bool, 4)
			}
			seen[visit] = true
			defer delete(seen, visit)
		}
		for n := 0; n < field.Len(); n++ {
			itemAVPs, err := marshal(m, snapshot, field.Index(n), fieldAVP, seen)
			if err != nil {
				return nil, err
			}
			avps = append(avps, itemAVPs...)
		}
		return avps, nil

	case reflect.Pointer:
		if field.IsNil() {
			return avps, nil // skip optional AVP
		}
		visit := marshalVisit{ptr: field.Pointer(), typ: fieldType}
		if seen != nil && seen[visit] {
			return nil, fmt.Errorf("%s: cyclic pointer in %s", fieldAVP.Name, fieldType)
		}
		if seen == nil {
			seen = make(map[marshalVisit]bool, 4)
		}
		seen[visit] = true
		defer delete(seen, visit)
		return marshal(m, snapshot, field.Elem(), fieldAVP, seen)

	case reflect.Interface:
		if field.IsNil() {
			return avps, nil // skip optional AVP
		}
		return marshal(m, snapshot, field.Elem(), fieldAVP, seen)
	}

	switch fieldAVP.Data.Type {
	case datatype.AddressType:
		address, err := marshalAddress(field)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", fieldAVP.Name, err)
		}
		data = address
	case datatype.GroupedType:
		if field.Kind() == reflect.Struct {
			gAVP := &GroupedAVP{}
			for n := 0; n < field.NumField(); n++ {
				f := field.Field(n)
				bt := field.Type().Field(n)
				if bt.Anonymous && bt.Type.Kind() == reflect.Struct && len(bt.Tag) == 0 {
					embedded, err := marshalStruct(m, snapshot, f, seen)
					if err != nil {
						return nil, err
					}
					gAVP.AVP = append(gAVP.AVP, embedded...)
					continue
				}
				avpname, omitEmpty := parseAvpTag(bt.Tag)
				if len(avpname) == 0 || (omitEmpty && isEmptyValue(f)) {
					continue
				}
				if !bt.IsExported() {
					return nil, fmt.Errorf("cannot marshal unexported field %s for AVP %s", bt.Name, avpname)
				}
				d, err := snapshot.FindAVPByName(m.Header.ApplicationID, avpname)
				if err != nil {
					return nil, err
				}
				childAVPs, err := marshal(m, snapshot, f, d, seen)
				if err != nil {
					return nil, err
				}
				gAVP.AVP = append(gAVP.AVP, childAVPs...)
			}
			data = gAVP
		} else if field.Kind() == reflect.Slice && fieldType.Elem().Kind() == reflect.Uint8 {
			g := datatype.Grouped(bytesFromSliceValue(field))
			if err := g.Valid(); err != nil {
				return nil, fmt.Errorf("%s: %w", fieldAVP.Name, err)
			}
			data = g
		} else {
			return nil, fmt.Errorf("%s: cannot marshal %s as Grouped AVP", fieldAVP.Name, fieldType)
		}
	default:
		var err error
		data, err = marshalScalar(field, fieldAVP)
		if err != nil {
			return nil, err
		}
	}

	var avpFlags uint8
	if flagListed(fieldAVP.Must, "M") {
		avpFlags |= avp.Mbit
	}
	if flagListed(fieldAVP.Must, "P") {
		avpFlags |= avp.Pbit
	}
	return append(avps, NewAVP(fieldAVP.Code, avpFlags, fieldAVP.VendorID, data)), nil
}

func marshalScalar(field reflect.Value, fieldAVP *dict.AVP) (datatype.Type, error) {
	ft := field.Type()
	switch fieldAVP.Data.Type {
	case datatype.Integer32Type:
		v, err := toInt32(field, fieldAVP.Name)
		if err != nil {
			return nil, err
		}
		return datatype.Integer32(v), nil
	case datatype.EnumeratedType:
		v, err := toInt32(field, fieldAVP.Name)
		if err != nil {
			return nil, err
		}
		return datatype.Enumerated(v), nil
	case datatype.Integer64Type:
		v, err := toInt64(field, fieldAVP.Name)
		if err != nil {
			return nil, err
		}
		return datatype.Integer64(v), nil
	case datatype.Unsigned32Type:
		v, err := toUint32(field, fieldAVP.Name)
		if err != nil {
			return nil, err
		}
		return datatype.Unsigned32(v), nil
	case datatype.Unsigned64Type:
		v, err := toUint64(field, fieldAVP.Name)
		if err != nil {
			return nil, err
		}
		return datatype.Unsigned64(v), nil
	case datatype.Float32Type:
		v, err := toFloat32(field, fieldAVP.Name)
		if err != nil {
			return nil, err
		}
		return datatype.Float32(v), nil
	case datatype.Float64Type:
		v, err := toFloat64(field, fieldAVP.Name)
		if err != nil {
			return nil, err
		}
		return datatype.Float64(v), nil
	case datatype.OctetStringType:
		s, err := toStringOrBytes(field, fieldAVP.Name)
		if err != nil {
			return nil, err
		}
		return datatype.OctetString(s), nil
	case datatype.UTF8StringType:
		s, err := toStringOrBytes(field, fieldAVP.Name)
		if err != nil {
			return nil, err
		}
		return datatype.UTF8String(s), nil
	case datatype.DiameterIdentityType:
		s, err := toStringOrBytes(field, fieldAVP.Name)
		if err != nil {
			return nil, err
		}
		return datatype.DiameterIdentity(s), nil
	case datatype.DiameterURIType:
		s, err := toStringOrBytes(field, fieldAVP.Name)
		if err != nil {
			return nil, err
		}
		return datatype.DiameterURI(s), nil
	case datatype.IPFilterRuleType:
		s, err := toStringOrBytes(field, fieldAVP.Name)
		if err != nil {
			return nil, err
		}
		return datatype.IPFilterRule(s), nil
	case datatype.QoSFilterRuleType:
		s, err := toStringOrBytes(field, fieldAVP.Name)
		if err != nil {
			return nil, err
		}
		return datatype.QoSFilterRule(s), nil
	case datatype.IPv4Type:
		if field.Kind() == reflect.Slice && ft.Elem().Kind() == reflect.Uint8 {
			v := datatype.IPv4(bytesFromSliceValue(field))
			if err := v.Valid(); err != nil {
				return nil, fmt.Errorf("%s: %w", fieldAVP.Name, err)
			}
			return v, nil
		}
		return nil, fmt.Errorf("%s: cannot marshal %s as IPv4", fieldAVP.Name, ft)
	case datatype.IPv6Type:
		if field.Kind() == reflect.Slice && ft.Elem().Kind() == reflect.Uint8 {
			v := datatype.IPv6(bytesFromSliceValue(field))
			if err := v.Valid(); err != nil {
				return nil, fmt.Errorf("%s: %w", fieldAVP.Name, err)
			}
			return v, nil
		}
		return nil, fmt.Errorf("%s: cannot marshal %s as IPv6", fieldAVP.Name, ft)
	case datatype.TimeType:
		switch {
		case ft == reflect.TypeFor[datatype.Time]():
			t := field.Interface().(datatype.Time)
			if err := t.Valid(); err != nil {
				return nil, fmt.Errorf("%s: %w", fieldAVP.Name, err)
			}
			return t, nil
		case ft.ConvertibleTo(reflect.TypeFor[time.Time]()):
			t := datatype.Time(field.Convert(reflect.TypeFor[time.Time]()).Interface().(time.Time))
			if err := t.Valid(); err != nil {
				return nil, fmt.Errorf("%s: %w", fieldAVP.Name, err)
			}
			return t, nil
		default:
			return nil, fmt.Errorf("%s: cannot marshal %s as Time", fieldAVP.Name, ft)
		}
	default:
		if field.CanInterface() {
			if dt, ok := field.Interface().(datatype.Type); ok && dt.Type() == fieldAVP.Data.Type {
				return dt, nil
			}
		}
		return nil, fmt.Errorf("%s: unsupported AVP datatype %s for %s", fieldAVP.Name, fieldAVP.Data.TypeName, ft)
	}
}

func toInt32(v reflect.Value, name string) (int32, error) {
	switch v.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n := v.Int()
		if n < math.MinInt32 || n > math.MaxInt32 {
			return 0, fmt.Errorf("%s: value %d overflows int32", name, n)
		}
		return int32(n), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		n := v.Uint()
		if n > math.MaxInt32 {
			return 0, fmt.Errorf("%s: value %d overflows int32", name, n)
		}
		return int32(n), nil
	default:
		return 0, fmt.Errorf("%s: cannot convert %s to int32", name, v.Type())
	}
}

func toInt64(v reflect.Value, name string) (int64, error) {
	switch v.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int(), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		n := v.Uint()
		if n > math.MaxInt64 {
			return 0, fmt.Errorf("%s: value %d overflows int64", name, n)
		}
		return int64(n), nil
	default:
		return 0, fmt.Errorf("%s: cannot convert %s to int64", name, v.Type())
	}
}

func toUint32(v reflect.Value, name string) (uint32, error) {
	switch v.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n := v.Int()
		if n < 0 || n > math.MaxUint32 {
			return 0, fmt.Errorf("%s: value %d out of range for uint32", name, n)
		}
		return uint32(n), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		n := v.Uint()
		if n > math.MaxUint32 {
			return 0, fmt.Errorf("%s: value %d overflows uint32", name, n)
		}
		return uint32(n), nil
	default:
		return 0, fmt.Errorf("%s: cannot convert %s to uint32", name, v.Type())
	}
}

func toUint64(v reflect.Value, name string) (uint64, error) {
	switch v.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n := v.Int()
		if n < 0 {
			return 0, fmt.Errorf("%s: negative value %d out of range for uint64", name, n)
		}
		return uint64(n), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return v.Uint(), nil
	default:
		return 0, fmt.Errorf("%s: cannot convert %s to uint64", name, v.Type())
	}
}

func toFloat32(v reflect.Value, name string) (float32, error) {
	switch v.Kind() {
	case reflect.Float32:
		return float32(v.Float()), nil
	case reflect.Float64:
		f := v.Float()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return float32(f), nil
		}
		if math.Abs(f) > math.MaxFloat32 {
			return 0, fmt.Errorf("%s: value %g overflows float32", name, f)
		}
		return float32(f), nil
	default:
		return 0, fmt.Errorf("%s: cannot convert %s to float32", name, v.Type())
	}
}

func toFloat64(v reflect.Value, name string) (float64, error) {
	switch v.Kind() {
	case reflect.Float32, reflect.Float64:
		return v.Float(), nil
	default:
		return 0, fmt.Errorf("%s: cannot convert %s to float64", name, v.Type())
	}
}

func toStringOrBytes(v reflect.Value, name string) (string, error) {
	switch v.Kind() {
	case reflect.String:
		return v.String(), nil
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return string(bytesFromSliceValue(v)), nil
		}
	}
	return "", fmt.Errorf("%s: cannot convert %s to string", name, v.Type())
}

// bytesFromSliceValue extracts bytes from any slice whose element kind is
// reflect.Uint8, including slices of named uint8 types (e.g. type Octet uint8)
// that are not directly convertible to []byte.
func bytesFromSliceValue(v reflect.Value) []byte {
	if v.Type().ConvertibleTo(reflect.TypeFor[[]byte]()) {
		return v.Convert(reflect.TypeFor[[]byte]()).Bytes()
	}
	n := v.Len()
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = byte(v.Index(i).Uint())
	}
	return out
}

func setByteSliceValue(f reflect.Value, src []byte) {
	ft := f.Type()
	if reflect.TypeFor[[]byte]().ConvertibleTo(ft) {
		cp := make([]byte, len(src))
		copy(cp, src)
		f.Set(reflect.ValueOf(cp).Convert(ft))
		return
	}
	out := reflect.MakeSlice(ft, len(src), len(src))
	for i, b := range src {
		out.Index(i).SetUint(uint64(b))
	}
	f.Set(out)
}

// Unmarshal stores the result of a diameter message in the struct
// pointed to by dst.
//
// Unmarshal can not only decode AVPs into the struct, but also their
// Go equivalent data types, directly.
//
// For example:
//
//	type CER struct {
//		OriginHost  AVP    `avp:"Origin-Host"`
//		.. or
//		OriginHost  *AVP   `avp:"Origin-Host"`
//		.. or
//		OriginHost  string `avp:"Origin-Host"`
//	}
//	var d CER
//	err := diam.Unmarshal(&d)
//
// This decodes the Origin-Host AVP as three different types. The first, AVP,
// makes a copy of the AVP in the message and stores in the struct. The
// second, *AVP, stores a pointer to the original AVP in the message. If you
// change the values of it, you're actually changing the message.
// The third decodes the inner contents of AVP.Data, which in this case is
// a format.DiameterIdentity, and stores the value of it in the struct.
//
// Unmarshal supports all the basic Go types, including slices, for multiple
// AVPs of the same type) and structs, for grouped AVPs.
//
// Slices:
//
//	type CER struct {
//		Vendors  []*AVP `avp:"Supported-Vendor-Id"`
//	}
//	var d CER
//	err := diam.Unmarshal(&d)
//
// Slices have the same principles of other types. If they're of type
// []*AVP it'll store references in the struct, while []AVP makes
// shallow copies and []int (or []string, etc) decodes the AVP data for you.
// Raw AVP fields accept any Data, including undecoded datatype.Unknown values.
// Pointer fields refer to the original AVPs for every data type; value fields
// copy the AVP struct but share its Data storage.
//
// Grouped AVPs:
//
//	type VSA struct {
//		AuthAppID int `avp:"Auth-Application-Id"`
//		VendorID  int `avp:"Vendor-Id"`
//	}
//	type CER struct {
//		VSA VSA  `avp:"Vendor-Specific-Application-Id"`
//		.. or
//		VSA *VSA `avp:"Vendor-Specific-Application-Id"`
//		.. or
//		VSA struct {
//			AuthAppID int `avp:"Auth-Application-Id"`
//			VendorID  int `avp:"Vendor-Id"`
//		} `avp:"Vendor-Specific-Application-Id"`
//	}
//	var d CER
//	err := m.Unmarshal(&d)
//
// Address AVPs require valid datatype.Address data. Address fields support
// datatype.Address, net.IP, netip.Addr, and named types with the same underlying
// types. Named byte slices are interpreted as IP addresses; unnamed []byte and
// other unsupported field types return an error.
//
// Other types are supported as well, such as net.IP, netip.Addr and time.Time where
// applicable. See the format sub-package for details. Usually, you want
// to decode values to their native Go type when the AVPs don't have to be
// re-used in an answer, such as Origin-Host and friends. The ones that are
// usually added to responses, such as Origin-State-Id are better decoded to
// just AVP or *AVP, making it easier to re-use them in the answer.
//
// Note that decoding values to *AVP is much faster and more efficient than
// decoding to AVP or the native Go types.
func (m *Message) Unmarshal(dst interface{}) error {
	v := reflect.ValueOf(dst)
	if v.Kind() != reflect.Pointer || v.IsNil() {
		return errors.New("dst is not a pointer to struct")
	}
	return scanStruct(m, m.DictionarySnapshot(), v, m.AVP)
}

// avpKey identifies an AVP by the Code and Vendor-ID pair (RFC 6733 §4.1).
type avpKey struct {
	Code     uint32
	VendorID uint32
}

// newIndex returns a map of AVPs indexed by Code and Vendor-ID.
func newIndex(avps []*AVP) map[avpKey][]*AVP {
	idx := make(map[avpKey][]*AVP, len(avps))
	for _, a := range avps {
		if a == nil {
			continue
		}
		key := avpKey{a.Code, a.VendorID}
		idx[key] = append(idx[key], a)
	}
	return idx
}

func scanStruct(m *Message, snapshot *dict.Snapshot, field reflect.Value, avps []*AVP) error {
	base := reflect.Indirect(field)
	if !base.IsValid() || base.Kind() != reflect.Struct {
		return errors.New("dst is not a pointer to struct")
	}
	idx := newIndex(avps)
	return scanStructIndexed(m, snapshot, base, idx)
}

func scanStructIndexed(m *Message, snapshot *dict.Snapshot, base reflect.Value, idx map[avpKey][]*AVP) error {
	for n := 0; n < base.NumField(); n++ {
		f := base.Field(n)
		bt := base.Type().Field(n)

		if bt.Anonymous && bt.Type.Kind() == reflect.Struct && len(bt.Tag) == 0 {
			if err := scanStructIndexed(m, snapshot, f, idx); err != nil {
				return err
			}
			continue
		}

		avpname, _ := parseAvpTag(bt.Tag)
		if len(avpname) == 0 {
			continue
		}
		// Lookup the AVP name (tag) in the dictionary.
		// The dictionary AVP has the code.
		d, err := snapshot.FindAVPByName(m.Header.ApplicationID, avpname)
		if err != nil {
			return err
		}
		// See if this AVP exists in the message.
		matched, exists := idx[avpKey{d.Code, d.VendorID}]
		if !exists {
			continue
		}
		if err := unmarshal(m, snapshot, f, matched, d.Data.Type, avpname); err != nil {
			return err
		}
	}
	return nil
}

func unmarshal(m *Message, snapshot *dict.Snapshot, f reflect.Value, avps []*AVP, expected datatype.TypeID, avpName string) error {
	fieldType := f.Type()
	if !f.CanSet() {
		return fmt.Errorf("%s: cannot set AVP field %s", avpName, fieldType)
	}
	if unmarshalRawAVP(f, avps) {
		return nil
	}
	if len(avps) == 0 || avps[0] == nil || avps[0].Data == nil {
		return fmt.Errorf("%s: missing AVP data", avpName)
	}
	// Detect recursive pointer/slice destination wrappers (e.g. type Loop []Loop)
	// that would repeatedly process the same AVP without consuming input.
	if fieldType.Kind() == reflect.Pointer || (fieldType.Kind() == reflect.Slice && fieldType.Elem().Kind() != reflect.Uint8) {
		elem := fieldType.Elem()
		if elem == fieldType {
			return fmt.Errorf("%s: cannot unmarshal into recursive type %s", avpName, fieldType)
		}
		if elem.Kind() == reflect.Pointer || (elem.Kind() == reflect.Slice && elem.Elem().Kind() != reflect.Uint8) {
			seen := map[reflect.Type]bool{fieldType: true}
			for leaf := elem; leaf.Kind() == reflect.Pointer || (leaf.Kind() == reflect.Slice && leaf.Elem().Kind() != reflect.Uint8); leaf = leaf.Elem() {
				if seen[leaf] {
					return fmt.Errorf("%s: cannot unmarshal into recursive type %s", avpName, fieldType)
				}
				seen[leaf] = true
			}
		}
	}
	var addressData bool
	switch avps[0].Data.(type) {
	case datatype.Address:
		addressData = true
	case *datatype.Address:
		if avps[0].Data.(*datatype.Address) == nil {
			return fmt.Errorf("%s: missing AVP data", avpName)
		}
		addressData = true
	default:
		if isNilDatatype(avps[0].Data) {
			return fmt.Errorf("%s: missing AVP data", avpName)
		}
	}
	if expected == datatype.AddressType || addressData || fieldType.ConvertibleTo(reflect.TypeFor[datatype.Address]()) {
		return unmarshalAddress(f, avps)
	}
	switch f.Kind() {
	case reflect.Slice:
		if fieldType.Elem().Kind() == reflect.Uint8 {
			return assignByteSlice(f, avps[0].Data, avpName)
		}
		// Allocate new slice and unmarshal each AVP element.
		slice := reflect.MakeSlice(fieldType, len(avps), len(avps))
		for n := 0; n < len(avps); n++ {
			if err := unmarshal(m, snapshot, slice.Index(n), avps[n:n+1], expected, avpName); err != nil {
				return err
			}
		}
		f.Set(slice)
		return nil

	case reflect.Pointer:
		if !f.IsNil() {
			// Preserve existing pointer identity and pre-populated fields while
			// keeping failed unmarshals transactional.
			tmp := reflect.New(fieldType.Elem())
			tmp.Elem().Set(f.Elem())
			if err := unmarshal(m, snapshot, tmp.Elem(), avps, expected, avpName); err != nil {
				return err
			}
			f.Elem().Set(tmp.Elem())
			return nil
		}
		ptr := reflect.New(fieldType.Elem())
		if err := unmarshal(m, snapshot, ptr.Elem(), avps, expected, avpName); err != nil {
			return err
		}
		f.Set(ptr)
		return nil

	case reflect.Interface:
		return assignInterface(f, avps[0], avpName)

	case reflect.Struct:
		dv := reflect.ValueOf(avps[0].Data)
		if dv.Type().AssignableTo(fieldType) {
			f.Set(dv)
			return nil
		}
		if t, ok := avps[0].Data.(datatype.Time); ok && fieldType.ConvertibleTo(reflect.TypeFor[time.Time]()) {
			f.Set(reflect.ValueOf(time.Time(t)).Convert(fieldType))
			return nil
		}
		if group, ok := avps[0].Data.(*GroupedAVP); ok && group != nil {
			// Initialize transactional copy from f so untagged fields and
			// pre-existing defaults for absent optional AVPs survive.
			tmp := reflect.New(fieldType)
			tmp.Elem().Set(f)
			if err := scanStruct(m, snapshot, tmp, group.AVP); err != nil {
				return err
			}
			f.Set(tmp.Elem())
			return nil
		}
		return fmt.Errorf("%s: cannot unmarshal %T into struct %s", avpName, avps[0].Data, fieldType)

	default:
		return assignScalar(f, avps[0].Data, avpName)
	}
}

func assignInterface(f reflect.Value, a *AVP, avpName string) error {
	ft := f.Type()
	dv := reflect.ValueOf(a.Data)
	if dv.Type().AssignableTo(ft) {
		f.Set(dv)
		return nil
	}
	av := reflect.ValueOf(a)
	if av.Type().AssignableTo(ft) {
		f.Set(av)
		return nil
	}
	return fmt.Errorf("%s: cannot unmarshal %T into interface %s", avpName, a.Data, ft)
}

func assignByteSlice(f reflect.Value, data datatype.Type, avpName string) error {
	ft := f.Type()
	dv := reflect.ValueOf(data)
	switch {
	case dv.Kind() == reflect.Slice && dv.Type().Elem().Kind() == reflect.Uint8:
		setByteSliceValue(f, bytesFromSliceValue(dv))
		return nil
	case dv.Kind() == reflect.String:
		setByteSliceValue(f, []byte(dv.String()))
		return nil
	default:
		return fmt.Errorf("%s: cannot unmarshal %T into %s", avpName, data, ft)
	}
}

func assignScalar(f reflect.Value, data datatype.Type, avpName string) error {
	ft := f.Type()
	dv := reflect.ValueOf(data)
	if dv.Type().AssignableTo(ft) {
		f.Set(dv)
		return nil
	}
	switch f.Kind() {
	case reflect.String:
		switch dv.Kind() {
		case reflect.String:
			f.SetString(dv.String())
			return nil
		case reflect.Slice:
			if dv.Type().Elem().Kind() == reflect.Uint8 {
				f.SetString(string(bytesFromSliceValue(dv)))
				return nil
			}
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		switch dv.Kind() {
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			n := dv.Int()
			if f.OverflowInt(n) {
				return fmt.Errorf("%s: value %d overflows %s", avpName, n, ft)
			}
			f.SetInt(n)
			return nil
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
			n := dv.Uint()
			if n > math.MaxInt64 || f.OverflowInt(int64(n)) {
				return fmt.Errorf("%s: value %d overflows %s", avpName, n, ft)
			}
			f.SetInt(int64(n))
			return nil
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		switch dv.Kind() {
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
			n := dv.Uint()
			if f.OverflowUint(n) {
				return fmt.Errorf("%s: value %d overflows %s", avpName, n, ft)
			}
			f.SetUint(n)
			return nil
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			n := dv.Int()
			if n < 0 || f.OverflowUint(uint64(n)) {
				return fmt.Errorf("%s: value %d out of range for %s", avpName, n, ft)
			}
			f.SetUint(uint64(n))
			return nil
		}
	case reflect.Float32, reflect.Float64:
		switch dv.Kind() {
		case reflect.Float32, reflect.Float64:
			v := dv.Float()
			if !math.IsNaN(v) && !math.IsInf(v, 0) && f.OverflowFloat(v) {
				return fmt.Errorf("%s: value %g overflows %s", avpName, v, ft)
			}
			f.SetFloat(v)
			return nil
		}
	}
	return fmt.Errorf("%s: cannot unmarshal %T into %s", avpName, data, ft)
}

// Raw AVP fields preserve undecoded data, including Failed-AVP evidence.
func unmarshalRawAVP(f reflect.Value, avps []*AVP) bool {
	switch f.Type() {
	case reflect.TypeFor[AVP]():
		f.Set(reflect.ValueOf(*avps[0]))
	case reflect.TypeFor[*AVP]():
		f.Set(reflect.ValueOf(avps[0]))
	case reflect.TypeFor[[]AVP](), reflect.TypeFor[[]*AVP]():
		values := reflect.MakeSlice(f.Type(), len(avps), len(avps))
		for i := range avps {
			unmarshalRawAVP(values.Index(i), avps[i:i+1])
		}
		f.Set(values)
	default:
		return false
	}
	return true
}

// Named byte slices (including net.IP) represent IP addresses. An unnamed
// []byte is deliberately not an Address field: it would lose the family.
func isAddressIPType(t reflect.Type) bool {
	return t.Name() != "" && t.Kind() == reflect.Slice && t.ConvertibleTo(reflect.TypeFor[net.IP]())
}

func marshalAddress(field reflect.Value) (datatype.Address, error) {
	t := field.Type()
	if t.ConvertibleTo(reflect.TypeFor[datatype.Address]()) {
		address := field.Convert(reflect.TypeFor[datatype.Address]()).Interface().(datatype.Address)
		if err := address.Valid(); err != nil {
			return datatype.Address{}, err
		}
		return address.Clone(), nil
	}
	var ip netip.Addr
	switch {
	case t.ConvertibleTo(reflect.TypeFor[netip.Addr]()):
		ip = field.Convert(reflect.TypeFor[netip.Addr]()).Interface().(netip.Addr)
	case isAddressIPType(t):
		ip, _ = netip.AddrFromSlice(field.Convert(reflect.TypeFor[net.IP]()).Interface().(net.IP))
	default:
		return datatype.Address{}, fmt.Errorf("cannot marshal %s as Address", t)
	}
	if !ip.IsValid() {
		return datatype.Address{}, errors.New("invalid IP address")
	}
	return datatype.AddressFromIP(ip), nil
}

func unmarshalAddress(f reflect.Value, avps []*AVP) error {
	t := f.Type()
	if !f.CanSet() {
		return fmt.Errorf("cannot set Address field %s", t)
	}
	if unmarshalRawAVP(f, avps) {
		return nil
	}
	seen := make(map[reflect.Type]bool)
	for leaf := t; leaf.Kind() == reflect.Pointer || (leaf.Kind() == reflect.Slice && leaf.Elem().Kind() != reflect.Uint8); leaf = leaf.Elem() {
		if seen[leaf] {
			return fmt.Errorf("cannot unmarshal Address into recursive type %s", t)
		}
		seen[leaf] = true
	}
	if t.Kind() == reflect.Slice && t.Elem().Kind() != reflect.Uint8 {
		values := reflect.MakeSlice(t, len(avps), len(avps))
		for i := range avps {
			if err := unmarshalAddress(values.Index(i), avps[i:i+1]); err != nil {
				return err
			}
		}
		f.Set(values)
		return nil
	}
	address, ok := avps[0].Data.(datatype.Address)
	if !ok {
		return fmt.Errorf("cannot unmarshal %T as Address into %s", avps[0].Data, t)
	}
	if err := address.Valid(); err != nil {
		return err
	}
	if t.Kind() == reflect.Pointer {
		if !f.IsNil() {
			tmp := reflect.New(t.Elem())
			tmp.Elem().Set(f.Elem())
			if err := unmarshalAddress(tmp.Elem(), avps); err != nil {
				return err
			}
			f.Elem().Set(tmp.Elem())
			return nil
		}
		value := reflect.New(t.Elem())
		if err := unmarshalAddress(value.Elem(), avps); err != nil {
			return err
		}
		f.Set(value)
		return nil
	}
	switch {
	case t.ConvertibleTo(reflect.TypeFor[datatype.Address]()):
		f.Set(reflect.ValueOf(address.Clone()).Convert(t))
	case isAddressIPType(t), t.ConvertibleTo(reflect.TypeFor[netip.Addr]()):
		ip, valid := address.IP()
		if !valid {
			return fmt.Errorf("cannot unmarshal Address family %d into %s", address.Family, t)
		}
		if isAddressIPType(t) {
			f.Set(reflect.ValueOf(net.IP(ip.AsSlice())).Convert(t))
		} else {
			f.Set(reflect.ValueOf(ip).Convert(t))
		}
	default:
		return fmt.Errorf("cannot unmarshal Address into %s", t)
	}
	return nil
}
