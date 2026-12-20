// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package datatype

import (
	"bytes"
	"testing"
)

func TestDecodeCustomDecoderFallback(t *testing.T) {
	t.Parallel()
	const customType TypeID = maxTypeID + 1
	want := []byte{0xde, 0xad, 0xbe, 0xef}
	r, err := BuiltinDecoders().WithDecoder(customType, DecodeOctetString)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Decode(customType, want)
	if err != nil {
		t.Fatalf("Decode returned error for custom TypeID: %v", err)
	}
	if !bytes.Equal(got.Serialize(), want) {
		t.Fatalf("custom decoder not invoked. want %x, have %x", want, got.Serialize())
	}
}

// TestDecodeBuiltinFastPath verifies that a built-in TypeID still dispatches
// through the array fast path and returns the correct data type.
func TestDecodeBuiltinFastPath(t *testing.T) {
	b := []byte{0x00, 0x00, 0x00, 0x2a}
	got, err := Decode(Unsigned32Type, b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type() != Unsigned32Type {
		t.Fatalf("unexpected type. want %d, have %d", Unsigned32Type, got.Type())
	}
	if n := uint32(got.(Unsigned32)); n != 42 {
		t.Fatalf("unexpected value. want 42, have %d", n)
	}
}

// TestDecodeUnknownTypeID verifies that an unregistered TypeID returns an
// error rather than silently dispatching.
func TestDecodeUnknownTypeID(t *testing.T) {
	const unknownType TypeID = maxTypeID + 99
	if _, ok := BuiltinDecoders().Lookup(unknownType); ok {
		t.Fatalf("precondition failed: TypeID %d is registered", unknownType)
	}
	if _, err := Decode(unknownType, nil); err == nil {
		t.Fatal("expected error for unregistered TypeID, got nil")
	}
}

func TestRegistryIsolation(t *testing.T) {
	t.Parallel()
	var zero DecoderRegistry
	for id := range maxTypeID {
		if fn, ok := zero.Lookup(id); !ok || fn == nil {
			t.Fatalf("missing slot %d", id)
		}
		name, ok := zero.TypeName(id)
		if !ok || name != TypeName(id) {
			t.Fatalf("name for %d = %q", id, name)
		}
		if got, ok := zero.Resolve(name); !ok || got != id {
			t.Fatal(name)
		}
		if _, err := zero.WithoutDecoder(id); err != ErrCannotUnregisterBuiltin {
			t.Fatalf("remove %d: %v", id, err)
		}
	}
	r, err := zero.WithType(100, "Counter", DecodeUnsigned32)
	if err != nil {
		t.Fatal(err)
	}
	names := r.TypeNames()
	delete(names, "Counter")
	if _, ok := zero.Resolve("Counter"); ok {
		t.Fatal("modified original")
	}
	if id, ok := r.Resolve("Counter"); !ok || id != 100 {
		t.Fatal("lost name")
	}
	for _, id := range []TypeID{100, Unsigned32Type} {
		next, err := r.WithDecoder(id, DecodeOctetString)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := next.Decode(id, nil); err != nil || got.Type() != OctetStringType {
			t.Fatal(got, err)
		}
		restored, err := next.WithoutDecoder(id)
		if err != nil {
			t.Fatal(err)
		}
		if id == 100 {
			if _, ok := restored.Lookup(id); ok {
				t.Fatal("retained decoder")
			}
			if _, ok := restored.Resolve("Counter"); ok {
				t.Fatal("retained name")
			}
			if _, ok := restored.TypeName(id); ok {
				t.Fatal("retained ID")
			}
		} else if got, err := restored.Decode(id, []byte{0, 0, 0, 1}); err != nil || got != Unsigned32(1) {
			t.Fatal(got, err)
		}
		if got, err := r.Decode(id, []byte{0, 0, 0, 2}); err != nil || got != Unsigned32(2) {
			t.Fatal(got, err)
		}
	}
	for _, tc := range []struct {
		id   TypeID
		name string
		fn   DecoderFunc
	}{
		{-1, "Invalid", DecodeUnsigned32}, {101, "", DecodeUnsigned32}, {101, " \t", DecodeUnsigned32}, {101, "Nil", nil},
		{101, "Counter", DecodeUnsigned32}, {100, "Another", DecodeUnsigned32}, {101, "Address", DecodeUnsigned32}, {AddressType, "Other", DecodeUnsigned32},
	} {
		if _, err := r.WithType(tc.id, tc.name, tc.fn); err == nil {
			t.Errorf("accepted %d %q", tc.id, tc.name)
		}
	}
	if _, err := r.WithDecoder(-1, DecodeUnsigned32); err == nil {
		t.Fatal("negative ID")
	}
	if _, err := r.WithDecoder(1, nil); err == nil {
		t.Fatal("nil decoder")
	}
	if _, err := r.WithoutDecoder(-1); err == nil {
		t.Fatal("negative removal")
	}
}

func TestRegistryDispatchAllocations(t *testing.T) {
	r, err := BuiltinDecoders().WithType(100, "Extra", DecodeOctetString)
	if err != nil {
		t.Fatal(err)
	}
	b := []byte{0, 0, 0, 1}
	if n := testing.AllocsPerRun(1000, func() {
		v, err := r.Decode(Unsigned32Type, b)
		if err != nil || v != Unsigned32(1) {
			t.Fatal(v, err)
		}
	}); n != 0 {
		t.Fatalf("dispatch allocated %v times", n)
	}
}
