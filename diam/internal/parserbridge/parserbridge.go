// Package parserbridge lets protocol adapters use smparser's private
// conversions. smparser registers them during initialization to avoid a cycle.
package parserbridge

import (
	"sync"
	"sync/atomic"

	"github.com/gomaja/go-diameter/diam/internal/base"
)

type conversion struct {
	once sync.Once
	fn   atomic.Value
}

var cer, cea conversion

// RegisterCER installs the first validated CER conversion.
func RegisterCER[T any](fn func(*base.CER, []uint32) T) {
	if fn == nil {
		panic("parserbridge: nil CER conversion")
	}
	cer.once.Do(func() { cer.fn.Store(fn) })
}

// RegisterCEA installs the first validated CEA conversion.
func RegisterCEA[T any](fn func(*base.CEA, []uint32, error) (T, error)) {
	if fn == nil {
		panic("parserbridge: nil CEA conversion")
	}
	cea.once.Do(func() { cea.fn.Store(fn) })
}

// CER returns the conversion for an already validated CER.
func CER[T any]() func(*base.CER, []uint32) T {
	return lookup[func(*base.CER, []uint32) T](&cer, "CER")
}

// CEA returns the conversion for an already validated CEA.
func CEA[T any]() func(*base.CEA, []uint32, error) (T, error) {
	return lookup[func(*base.CEA, []uint32, error) (T, error)](&cea, "CEA")
}

func lookup[F any](c *conversion, name string) F {
	v := c.fn.Load()
	if v == nil {
		panic("parserbridge: " + name + " conversion not registered")
	}
	fn, ok := v.(F)
	if !ok {
		panic("parserbridge: " + name + " conversion type mismatch")
	}
	return fn
}
