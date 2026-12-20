// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Dictionary parser.  Part of go-diameter.

package dict

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"

	"github.com/gomaja/go-diameter/diam/datatype"
)

// Parser is the root element for dictionaries and supports multiple XML
// dictionary files loaded together. Diameter applications use dictionaries
// to parse messages received from peers as well as to encode crafted
// messages before sending them over the wire.
//
// Parser can load multiple XML dictionary files, which in turn support
// multiple applications that are composed by multiple AVPs. AVPs can also
// be registered without XML, see Register.
//
// All methods of Parser are safe for concurrent use, so definitions may be
// added while other goroutines decode messages with the same Parser. Each
// change is published as a new Snapshot that replaces the previous one
// atomically: a lookup sees the definitions as they were before a change or
// after it, never part of it, and lookups take no lock. Changes are
// serialized and each rebuilds the Parser's index, so it costs time
// proportional to the size of the dictionaries; changes are meant for
// configuration, not for every message.
//
// The zero Parser is empty and ready to use, like the one NewParser returns.
// A Parser must not be copied after first use.
type Parser struct {
	mu  sync.Mutex               // Serializes changes
	cur atomic.Pointer[Snapshot] // Published state; nil means emptySnapshot
}

// DefaultMaxGroupedDepth is the Grouped AVP nesting limit used unless
// Parser.SetMaxGroupedDepth sets another. The named rules of the shipped
// dictionaries nest at most 8 levels. A *[ AVP ] wildcard admits any AVP,
// including the Grouped AVP that contains it, so the grammar does not bound
// nesting; the limit is a decoding policy with room above the named rules.
const DefaultMaxGroupedDepth = 32

type codeIdx struct {
	appID    uint32
	code     uint32
	vendorID uint32
}

type appNameIdx struct {
	appID uint32
	name  string
}

type commandIdx struct {
	appID uint32
	code  uint32
}

type appIdTypeIdx struct {
	appID uint32
	typ   string
}

// NewParser allocates a new Parser optionally loading dictionary XML files.
// The files are loaded together: if one fails to load, NewParser returns
// the error and no Parser. See Load for replacement and rule validation.
func NewParser(filenames ...string) (*Parser, error) {
	return NewParserWithDecoders(datatype.BuiltinDecoders(), filenames...)
}

// NewParserWithDecoders loads files using registry from the first revision.
func NewParserWithDecoders(registry datatype.DecoderRegistry, filenames ...string) (*Parser, error) {
	p := new(Parser)
	initial := &Snapshot{strict: true, decoders: registry}
	if err := initial.compileDecoders(); err != nil {
		return nil, err
	}
	p.cur.Store(initial)
	if err := p.LoadFile(filenames...); err != nil {
		return nil, err
	}
	return p, nil
}

// LoadFile loads dictionary XML files together as one atomic change. Files
// may depend on definitions in later files. See Load. No filenames is a no-op.
func (p *Parser) LoadFile(filenames ...string) error {
	files := make([]*File, 0, len(filenames))
	for _, name := range filenames {
		f, err := parseFileNamed(name)
		if err != nil {
			return err
		}
		files = append(files, f)
	}
	return p.add(files...)
}

// Load loads XML streams together as one atomic change. Streams may depend
// on definitions in later streams. No readers is a no-op.
//
// Each non-base inherits parent must be declared in this load or an earlier
// one; an undeclared parent returns an error wrapping ErrNotFound that names
// the child and the parent. Base 0 is always a valid parent, even without a
// base dictionary, and remains the last fallback. Relay (0xffffffff, RFC 6733
// (October 2012) §2.4) cannot be a parent, even if declared. Parent cycles
// return ErrParentCycle.
//
// A definition replaces an earlier loaded definition in the same application
// with the same code and vendor, removing the earlier name if it changes.
// Own names must be unique in the final state of the load: a replacement may
// rename an AVP and another definition may reuse its former name in either
// order. A remaining own-name clash is refused with ErrAVPConflict. For each
// name the child does not define in its own loaded or registered AVPs, its
// non-base direct parents that resolve the name must agree on its code/vendor.
// Each parent's final view includes ancestors and base fallback. Disagreement
// returns ErrAVPConflict naming the child, name, both parents and identities.
// Base is not compared as a separate parent, whether explicit or implicit.
// Code/vendor precedence stays breadth-first; single-chain name shadowing
// remains allowed (for example Sh and Cx User-Data).
//
// Every command request/answer rule and Grouped member rule must resolve by
// name after replacements and inheritance, except the AVP wildcard (RFC 6733
// (October 2012) §§3.2, 4.4). An unresolved rule returns an error wrapping
// ErrAVPConflict and ErrNotFound. Member prohibitions allow only M/P and must
// not contradict resolved members' required flags; contradictions return
// ErrAVPConflict. A dictionary that changes a registered definition is
// refused with ErrAVPConflict. Duplicate commands in one application are
// refused as well. Load either publishes all streams or, on any error,
// nothing.
func (p *Parser) Load(readers ...io.Reader) error {
	files, err := readFiles(readers)
	if err != nil {
		return err
	}
	return p.add(files...)
}

// ReplaceFile replaces all loaded dictionary XML files atomically with the
// given files, discarding previously loaded XML sources while retaining
// recorded programmatic AVP registrations and parser policy (Strict,
// MaxGroupedDepth). As documented on RegisterAVP, a registration call whose
// definition was already identically supplied by the prior XML files was
// ignored as a no-op and is therefore governed by the replacement XML files.
func (p *Parser) ReplaceFile(filenames ...string) error {
	files := make([]*File, 0, len(filenames))
	for _, name := range filenames {
		f, err := parseFileNamed(name)
		if err != nil {
			return err
		}
		files = append(files, f)
	}
	return p.replace(files...)
}

// Replace replaces all loaded dictionary XML streams atomically with the given
// readers, discarding previously loaded XML sources while retaining recorded
// programmatic AVP registrations and parser policy (Strict, MaxGroupedDepth).
// As documented on RegisterAVP, a registration call whose definition was
// already identically supplied by the prior XML files was ignored as a no-op
// and is therefore governed by the replacement XML files.
func (p *Parser) Replace(readers ...io.Reader) error {
	files, err := readFiles(readers)
	if err != nil {
		return err
	}
	return p.replace(files...)
}

func (p *Parser) replace(files ...*File) error {
	return p.update(func(cur *Snapshot) (*Snapshot, error) {
		return cur.replace(files, cur.decoders)
	})
}

func (p *Parser) add(files ...*File) error {
	if len(files) == 0 {
		return nil
	}
	return p.update(func(cur *Snapshot) (*Snapshot, error) {
		if err := resolveFiles(files, cur.decoders); err != nil {
			return nil, err
		}
		return cur.with(files, nil)
	})
}

func parseFileNamed(filename string) (*File, error) {
	fd, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	f, err := readXML(fd)
	if closeErr := fd.Close(); err == nil {
		err = closeErr
	}
	return f, err
}

// parseFile validates shared embedded dictionaries once with built-in types.
func parseFile(r io.Reader) (*File, error) {
	f, err := readXML(r)
	if err != nil {
		return nil, err
	}
	return f, resolveFiles([]*File{f}, datatype.BuiltinDecoders())
}

func readFiles(readers []io.Reader) ([]*File, error) {
	files := make([]*File, 0, len(readers))
	for _, r := range readers {
		f, err := readXML(r)
		if err != nil {
			return nil, err
		}
		files = append(files, f)
	}
	return files, nil
}

// readXML finishes all reader I/O before taking the parser writer lock.
func readXML(r io.Reader) (*File, error) {
	if r == nil {
		return nil, fmt.Errorf("dict: nil XML reader")
	}
	f := new(File)
	d := xml.NewTokenDecoder(&strictDictionaryXML{source: xml.NewDecoder(r)})
	if err := d.Decode(f); err != nil {
		return nil, err
	}
	// Decode stops at the closing root. Read the rest so a second document,
	// malformed trailing XML, or an I/O error cannot be ignored by Load.
	for {
		_, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	const maxCommandCode = 1<<24 - 1
	for _, app := range f.App {
		for _, cmd := range app.Command {
			if cmd.Code > maxCommandCode {
				return nil, fmt.Errorf("command %s code %d exceeds 24-bit maximum %d (RFC 6733 §3)", cmd.Name, cmd.Code, maxCommandCode)
			}
			if err := validateRuleList(cmd.Request.Rule); err != nil {
				return nil, fmt.Errorf("command %s (%d) request: %w", cmd.Name, cmd.Code, err)
			}
			if err := validateRuleList(cmd.Answer.Rule); err != nil {
				return nil, fmt.Errorf("command %s (%d) answer: %w", cmd.Name, cmd.Code, err)
			}
		}
	}
	return f, nil
}

// resolveFiles only writes to unpublished files owned by this transaction.
func resolveFiles(files []*File, registry datatype.DecoderRegistry) error {
	for _, f := range files {
		for _, app := range f.App {
			for _, avp := range app.AVP {
				// Link AVP to its Application
				avp.App = app
				if err := updateType(avp, registry); err != nil {
					return err
				}
				if err := validateAVPDefinition(avp); err != nil {
					return fmt.Errorf("AVP %s (code %d, vendor %d) in application %d: %w", avp.Name, avp.Code, avp.VendorID, app.ID, err)
				}
			}
		}
	}
	return nil
}

func validateAVPDefinition(a *AVP) error {
	switch {
	case !isXMLAVPName(a.Name):
		return fmt.Errorf("name %q is not a valid AVP identifier (RFC 6733 §4.4)", a.Name)
	case a.Name == "AVP":
		return fmt.Errorf("name AVP stands for any AVP in rules (RFC 6733 §3.2)")
	case a.Code == 0:
		return fmt.Errorf("AVP code 0 is not used (RFC 6733 §11.1.1)")
	}
	if len(a.Data.Enum) > 0 && a.Data.Type != datatype.EnumeratedType {
		return fmt.Errorf("enumerated items need type Enumerated")
	}
	if len(a.Data.Rule) > 0 && a.Data.Type != datatype.GroupedType {
		return fmt.Errorf("member rules need type Grouped")
	}
	must, err := parseFlags(a.Must)
	if err != nil {
		return fmt.Errorf("must flags: %w", err)
	}
	if _, err := parseFlags(a.May); err != nil {
		return fmt.Errorf("may flags: %w", err)
	}
	mustNot, err := parseFlags(a.MustNot)
	if err != nil {
		return fmt.Errorf("must-not flags: %w", err)
	}
	if must&mustNot != 0 {
		return fmt.Errorf("a flag is both required and forbidden")
	}
	// RFC 6733 §4.1: V marks the presence of the Vendor-Id field.
	if a.VendorID == 0 && must&flagV != 0 {
		return fmt.Errorf("the V flag is required but the AVP has no vendor (RFC 6733 §4.1)")
	}
	if a.VendorID != 0 && mustNot&flagV != 0 {
		return fmt.Errorf("the V flag is forbidden but the AVP has a vendor (RFC 6733 §4.1)")
	}
	return validateRuleList(a.Data.Rule)
}

func validateRuleList(rules []*Rule) error {
	seen := make(map[string]bool, len(rules))
	for _, rule := range rules {
		switch {
		case rule == nil:
			return fmt.Errorf("nil member rule")
		case rule.AVP != "AVP" && !isXMLAVPName(rule.AVP):
			return fmt.Errorf("member %q is not an AVP name (RFC 6733 §3.2)", rule.AVP)
		case seen[rule.AVP]:
			return fmt.Errorf("member %s has more than one rule", rule.AVP)
		case rule.Min < 0 || rule.Max < 0:
			return fmt.Errorf("member %s has a negative occurrence bound", rule.AVP)
		case (rule.MaxSet || rule.Max > 0) && rule.Max < max(rule.Min, boolInt(rule.Required)):
			return fmt.Errorf("member %s has a maximum below its minimum", rule.AVP)
		}
		if _, err := parseMemberProhibitions(rule.MustNot); err != nil {
			return fmt.Errorf("member %s must-not flags: %w", rule.AVP, err)
		}
		seen[rule.AVP] = true
	}
	return nil
}

// isXMLAVPName reports whether name is a valid XML AVP identifier:
// (ALPHA / DIGIT) *(ALPHA / DIGIT / "-"). Standard 3GPP XML dictionaries
// define AVP names starting with a digit (e.g., 3GPP2-BSID, 5GMM-Cause).
func isXMLAVPName(name string) bool {
	for i, c := range []byte(name) {
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9':
		case i > 0 && c == '-':
		default:
			return false
		}
	}
	return name != ""
}

func updateType(a *AVP, registry datatype.DecoderRegistry) error {
	id, exists := registry.Resolve(a.Data.TypeName)
	if !exists || id == datatype.UnknownType {
		return fmt.Errorf("unsupported data type: %s", a.Data.TypeName)
	}
	a.Data.Type = id
	return nil
}

// Snapshot returns the Parser's current state. Lookups through the
// returned Snapshot keep answering from that state while the Parser
// changes, so a sequence of lookups that must agree, such as decoding one
// message, should use one Snapshot.
func (p *Parser) Snapshot() *Snapshot {
	if s := p.cur.Load(); s != nil {
		return s
	}
	return emptySnapshot
}

// update applies change to the current Snapshot and publishes the result.
// change returns nil and no error when there is nothing to publish.
func (p *Parser) update(change func(cur *Snapshot) (*Snapshot, error)) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	next, err := change(p.Snapshot())
	if err != nil {
		return err
	}
	if next != nil {
		p.cur.Store(next)
	}
	return nil
}

// Version returns the monotonic revision number of the Parser's current Snapshot.
func (p *Parser) Version() uint64 { return p.Snapshot().Version() }

// SetStrict sets whether ReadMessage returns an error when one or more AVPs
// are invalid or empty and cannot be properly decoded. A new Parser is
// strict. When it is not, the decoding errors found are stored in the
// Message's DecodeErr field, which is accessible from a request handler.
//
// A message decode uses the setting in effect when it starts.
func (p *Parser) SetStrict(strict bool) {
	_ = p.update(func(cur *Snapshot) (*Snapshot, error) {
		if cur.strict == strict {
			return nil, nil
		}
		next := *cur
		next.strict = strict
		next.version = cur.version + 1
		return &next, nil
	})
}

// Strict reports the setting made by SetStrict.
func (p *Parser) Strict() bool { return p.Snapshot().Strict() }

// SetMaxGroupedDepth sets how many levels of Grouped AVPs the decoder
// descends into, counting the outermost Grouped AVP as level 1. A Grouped
// AVP nested deeper keeps its payload as datatype.Unknown and the decode
// returns a DecodeError. Zero or a negative value restores
// DefaultMaxGroupedDepth; no value turns the limit off.
//
// Raise it only for a custom dictionary that nests deeper than the default:
// decoding cost grows quadratically with depth, and the limit is what
// bounds it for messages from untrusted peers, so a very high value gives
// that protection up. A message decode uses the limit in effect when it
// starts.
func (p *Parser) SetMaxGroupedDepth(depth int) {
	depth = max(depth, 0)
	_ = p.update(func(cur *Snapshot) (*Snapshot, error) {
		if cur.maxGroupedDepth == depth {
			return nil, nil
		}
		next := *cur
		next.maxGroupedDepth = depth
		next.version = cur.version + 1
		return &next, nil
	})
}

// MaxGroupedDepth returns the Grouped AVP nesting limit the decoder applies.
func (p *Parser) MaxGroupedDepth() int { return p.Snapshot().MaxGroupedDepth() }

// String returns the Parser represented in a human readable form.
func (p *Parser) String() string { return p.Snapshot().String() }

// String returns the Snapshot represented in a human readable form.
func (s *Snapshot) String() string {
	var b bytes.Buffer
	for _, f := range s.files {
		for _, app := range f.App {
			writef(&b, "Application Id: %d\n", app.ID)
			writef(&b, "\tVendors:\n")
			for _, vendor := range app.Vendor {
				writef(&b, "\t\tId=%d Name=%s\n", vendor.ID, vendor.Name)
			}
			writef(&b, "\tCommands:\n")
			for _, cmd := range app.Command {
				printCommand(&b, cmd)
			}
			writef(&b, "\tAVPs:\n")
			for _, avp := range app.AVP {
				printAVP(&b, avp)
			}
		}
	}
	for _, r := range s.regs {
		writef(&b, "Registered in Application Id: %d\n", r.app)
		printAVP(&b, r.avp)
	}
	return b.String()
}

func writef(w io.Writer, format string, args ...interface{}) {
	if _, err := fmt.Fprintf(w, format, args...); err != nil {
		panic(err)
	}
}

func printCommand(w io.Writer, cmd *Command) {
	writef(w, "\t\t%-4d %s-Request (%sR)\n", cmd.Code, cmd.Name, cmd.Short)
	printCommandRules(w, cmd.Request.Rule)
	writef(w, "\t\t%-4d %s-Answer (%sA)\n", cmd.Code, cmd.Name, cmd.Short)
	printCommandRules(w, cmd.Answer.Rule)
}

func printCommandRules(w io.Writer, rules []*Rule) {
	for _, rule := range rules {
		// Print the effective minimum without changing the shared rule.
		min := rule.Min
		if rule.Required && min == 0 {
			min = 1
		}
		writef(w, "\t\t\t% -40s required=%-5t min=%d max=%d must-not=%q\n",
			rule.AVP, rule.Required, min, rule.Max, rule.MustNot)
	}
}

func printAVP(w io.Writer, avp *AVP) {
	writef(w, "\t%-4d %s: %s\n",
		avp.Code, avp.Name, avp.Data.TypeName)
	if avp.VendorID != 0 {
		writef(w, "\t\tVendorID: %d\n", avp.VendorID)
	}
	// Enumerated
	if len(avp.Data.Enum) > 0 {
		writef(w, "\t\tItems:\n")
		for _, item := range avp.Data.Enum {
			writef(w, "\t\t\t% -2d %s\n", item.Code, item.Name)
		}
	}
	// Grouped AVPs
	if len(avp.Data.Rule) > 0 {
		writef(w, "\t\tRules:\n")
		for _, rule := range avp.Data.Rule {
			writef(w, "\t\t\t% -40s required=%-5t min=%d max=%d must-not=%q\n",
				rule.AVP, rule.Required, rule.Min, rule.Max, rule.MustNot)
		}
	}
}
