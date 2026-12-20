package dict

import (
	"fmt"
	"io"
	"maps"

	"github.com/gomaja/go-diameter/diam/datatype"
)

// Update replaces XML and decoders together. A zero registry selects built-ins.
type Update struct {
	Decoders datatype.DecoderRegistry
	Files    []io.Reader
}

// ReplaceProfile publishes a complete profile, retaining registrations and policy.
func (p *Parser) ReplaceProfile(u Update) error {
	files, err := readFiles(u.Files)
	if err != nil {
		return err
	}
	return p.update(func(cur *Snapshot) (*Snapshot, error) { return cur.replace(files, u.Decoders) })
}

// Decoders returns the parser's current immutable registry.
func (p *Parser) Decoders() datatype.DecoderRegistry { return p.Snapshot().Decoders() }

// Decoders returns the registry pinned to this revision.
func (s *Snapshot) Decoders() datatype.DecoderRegistry { return s.decoders }

// SetDecoders replaces the registry if all existing type bindings still agree.
func (p *Parser) SetDecoders(r datatype.DecoderRegistry) error {
	return p.update(func(cur *Snapshot) (*Snapshot, error) { return cur.withDecoders(r, nil) })
}

// RegisterDecoder installs a parser-local decoder.
func (p *Parser) RegisterDecoder(id datatype.TypeID, fn datatype.DecoderFunc) error {
	return p.update(func(cur *Snapshot) (*Snapshot, error) { return cur.withDecoders(cur.decoders.WithDecoder(id, fn)) })
}

// RegisterType adds a parser-local dictionary type.
func (p *Parser) RegisterType(id datatype.TypeID, name string, fn datatype.DecoderFunc) error {
	return p.update(func(cur *Snapshot) (*Snapshot, error) { return cur.withDecoders(cur.decoders.WithType(id, name, fn)) })
}

func (s *Snapshot) withDecoders(r datatype.DecoderRegistry, err error) (*Snapshot, error) {
	if err != nil {
		return nil, err
	}
	next := *s
	next.decoders = r
	return next.rebuild()
}

func (s *Snapshot) checkType(a *AVP) error {
	if id, ok := s.decoders.Resolve(a.Data.TypeName); !ok || id != a.Data.Type {
		return fmt.Errorf("dict: AVP %s requires %q with TypeID %d", a.Name, a.Data.TypeName, a.Data.Type)
	}
	return nil
}

// AVPKey identifies an exact application and wire AVP (RFC 6733 §4.1).
type AVPKey struct{ ApplicationID, VendorID, Code uint32 }

// RegisterAVPDecoder overrides one scalar definition in the selected application.
// The definition may be inherited. The override itself is never inherited.
func (p *Parser) RegisterAVPDecoder(key AVPKey, fn datatype.DecoderFunc) error {
	if fn == nil {
		return fmt.Errorf("dict: nil AVP decoder")
	}
	return p.update(func(cur *Snapshot) (*Snapshot, error) {
		next := *cur
		next.overrides = maps.Clone(cur.overrides)
		if next.overrides == nil {
			next.overrides = make(map[AVPKey]datatype.DecoderFunc)
		}
		next.overrides[key] = fn
		return next.rebuild()
	})
}

// Compile after inheritance so shared XML and parent definitions stay untouched.
func (s *Snapshot) compileDecoders() error {
	if s.decoders.IsCustom(datatype.GroupedType) {
		return fmt.Errorf("dict: cannot override Grouped decoder")
	}
	if s.decoders == datatype.BuiltinDecoders() {
		return s.compileOverrides()
	}
	for idx, a := range s.avpcode {
		if s.decoders.IsCustom(a.Data.Type) {
			copy := *a
			copy.decoder, _ = s.decoders.Lookup(a.Data.Type)
			s.avpcode[idx] = &copy
		}
	}
	return s.compileOverrides()
}

func (s *Snapshot) compileOverrides() error {
	for k, fn := range s.overrides {
		a, err := s.FindAVP(k.ApplicationID, k.Code, k.VendorID)
		if err != nil {
			return err
		}
		if a.Data.Type == datatype.GroupedType {
			return fmt.Errorf("dict: cannot override Grouped AVP %s", a.Name)
		}
		copy := *a
		copy.decoder = fn
		if k.ApplicationID == 0 {
			copy.fallback = a
		}
		s.avpcode[codeIdx{k.ApplicationID, k.Code, k.VendorID}] = &copy
	}
	return nil
}

// Decode uses this snapshot's datatype registry.
func (s *Snapshot) Decode(id datatype.TypeID, b []byte) (datatype.Type, error) {
	return s.decoders.Decode(id, b)
}

// DecodeAVP decodes a scalar definition returned by this snapshot.
// Grouped recursion belongs to the depth-bounded message decoder (RFC 6733 §4.4).
func (s *Snapshot) DecodeAVP(a *AVP, b []byte) (datatype.Type, error) {
	if a.decoder != nil {
		return a.decoder(b)
	}
	if a.Data.Type == datatype.GroupedType {
		return nil, fmt.Errorf("dict: Grouped requires message decoding")
	}
	fn, ok := s.decoders.Lookup(a.Data.Type)
	if !ok {
		return nil, fmt.Errorf("dict: unknown data type %d", a.Data.Type)
	}
	return fn(b)
}

// CustomDecoder returns the compiled scalar override for detached AVP copies.
func (a *AVP) CustomDecoder() datatype.DecoderFunc { return a.decoder }
