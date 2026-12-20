package base

import (
	"reflect"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
)

type copyContext struct {
	snapshot *dict.Snapshot
	appID    uint32
}

// CloneAVP copies an AVP and its data, including nested Grouped AVPs.
// Typed nil pointers are preserved without panicking, and pointer cycles in
// malformed Grouped AVPs are broken by omitting back-edge references so the
// cloned graph is always acyclic.
func CloneAVP(a *diam.AVP) *diam.AVP {
	if a == nil {
		return nil
	}
	return copyContext{}.cloneAVP(a, make(map[*diam.AVP]bool), make(map[*diam.GroupedAVP]bool))
}

func (c copyContext) cloneAVP(a *diam.AVP, visitingAVP map[*diam.AVP]bool, visitingGroup map[*diam.GroupedAVP]bool) *diam.AVP {
	if a == nil || visitingAVP[a] {
		return nil
	}
	copied := *a
	if a.Data == nil {
		return &copied
	}
	// Preserve typed nil datatype pointers (e.g. (*datatype.Unsigned32)(nil))
	// without invoking value-receiver methods like Serialize() that would panic.
	if v := reflect.ValueOf(a.Data); v.Kind() == reflect.Pointer && v.IsNil() {
		return &copied
	}
	switch data := a.Data.(type) {
	case datatype.Address:
		copied.Data = data.Clone()
		return &copied
	case *datatype.Address:
		if data != nil {
			cloned := data.Clone()
			copied.Data = &cloned
		}
		return &copied
	case *diam.GroupedAVP:
		if data == nil {
			copied.Data = (*diam.GroupedAVP)(nil)
		} else if visitingGroup[data] {
			return nil
		} else {
			visitingAVP[a] = true
			visitingGroup[data] = true
			copied.Data = &diam.GroupedAVP{AVP: c.cloneAVPs(data.AVP, visitingAVP, visitingGroup)}
			delete(visitingGroup, data)
			delete(visitingAVP, a)
		}
		return &copied
	}
	copied.Data = a.CloneScalarData(c.snapshot, c.appID)
	return &copied
}

// CloneAVPs copies a slice and every AVP reachable through it.
func CloneAVPs(avps []*diam.AVP) []*diam.AVP {
	if avps == nil {
		return nil
	}
	return copyContext{}.cloneAVPs(avps, make(map[*diam.AVP]bool), make(map[*diam.GroupedAVP]bool))
}

func (c copyContext) cloneAVPs(avps []*diam.AVP, visitingAVP map[*diam.AVP]bool, visitingGroup map[*diam.GroupedAVP]bool) []*diam.AVP {
	if avps == nil {
		return nil
	}
	copied := make([]*diam.AVP, 0, len(avps))
	for _, a := range avps {
		if a == nil {
			copied = append(copied, nil)
			continue
		}
		if cloned := c.cloneAVP(a, visitingAVP, visitingGroup); cloned != nil {
			copied = append(copied, cloned)
		}
	}
	return copied
}

// CloneAddresses copies a slice and each address value.
func CloneAddresses(addresses []datatype.Address) []datatype.Address {
	if addresses == nil {
		return nil
	}
	cloned := make([]datatype.Address, len(addresses))
	for i, address := range addresses {
		cloned[i] = address.Clone()
	}
	return cloned
}

// CloneMessageAVPs copies a message tree using one dictionary revision.
func CloneMessageAVPs(m *diam.Message) []*diam.AVP {
	c := copyContext{snapshot: m.DictionarySnapshot()}
	if m.Header != nil {
		c.appID = m.Header.ApplicationID
	}
	return c.cloneAVPs(m.AVP, make(map[*diam.AVP]bool), make(map[*diam.GroupedAVP]bool))
}
