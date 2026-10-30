package sm

import (
	"sync"
)

// sync.Map, but with generics (and a limited set of methods)
// see also:
// - https://github.com/golang/go/issues/71076
// - https://github.com/golang/go/issues/47657
type Map[K comparable, V any] struct {
	m sync.Map
}

func (m *Map[K, V]) LoadOrStore(key K, value V) (V, bool) {
	actual, loaded := m.m.LoadOrStore(key, value)
	return actual.(V), loaded
}

func (m *Map[K, V]) Load(key K) (V, bool) {
	actual, ok := m.m.Load(key)
	// the comma-ok form matters when V is an interface type: a stored nil interface value comes back out of sync.Map as an untyped nil "any", which a plain actual.(V) would panic on (and the zero value is exactly what was stored)
	v, _ := actual.(V)
	return v, ok
}

func (m *Map[K, V]) Store(key K, value V) {
	m.m.Store(key, value)
}
