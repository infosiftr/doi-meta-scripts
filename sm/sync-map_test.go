package sm_test

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/docker-library/meta-scripts/sm"
)

func TestMapLoadOrStore(t *testing.T) {
	t.Parallel()

	var m sm.Map[string, int]

	if v, loaded := m.LoadOrStore("a", 1); loaded || v != 1 {
		t.Errorf("first store: got (%d, %v), want (1, false)", v, loaded)
	}
	if v, loaded := m.LoadOrStore("a", 2); !loaded || v != 1 {
		t.Errorf("second store: got (%d, %v), want (1, true)", v, loaded)
	}
	if v, loaded := m.LoadOrStore("b", 3); loaded || v != 3 {
		t.Errorf("different key: got (%d, %v), want (3, false)", v, loaded)
	}
}

func TestMapLoadOrStorePointer(t *testing.T) {
	t.Parallel()

	var m sm.Map[string, *sync.Mutex]

	first := &sync.Mutex{}
	if v, loaded := m.LoadOrStore("a", first); loaded || v != first {
		t.Errorf("first store: got (%p, %v), want (%p, false)", v, loaded, first)
	}
	if v, loaded := m.LoadOrStore("a", &sync.Mutex{}); !loaded || v != first {
		t.Errorf("second store: got (%p, %v), want (%p, true)", v, loaded, first)
	}
}

func TestMapLoadStore(t *testing.T) {
	t.Parallel()

	var m sm.Map[string, int]

	if v, ok := m.Load("a"); ok || v != 0 {
		t.Errorf("load missing: got (%d, %v), want (0, false)", v, ok)
	}

	m.Store("a", 1)
	if v, ok := m.Load("a"); !ok || v != 1 {
		t.Errorf("load after store: got (%d, %v), want (1, true)", v, ok)
	}
	if v, ok := m.Load("b"); ok || v != 0 {
		t.Errorf("load different key: got (%d, %v), want (0, false)", v, ok)
	}

	m.Store("a", 2)
	if v, ok := m.Load("a"); !ok || v != 2 {
		t.Errorf("load after overwrite: got (%d, %v), want (2, true)", v, ok)
	}

	// LoadOrStore must see what Store put there (and not replace it)
	if v, loaded := m.LoadOrStore("a", 3); !loaded || v != 2 {
		t.Errorf("LoadOrStore after Store: got (%d, %v), want (2, true)", v, loaded)
	}
}

func TestMapLoadStoreNilInterface(t *testing.T) {
	t.Parallel()

	// a nil interface value is a perfectly valid thing to have stored (and "ok" is how we tell it apart from a miss)
	var m sm.Map[string, error]

	m.Store("a", nil)
	if v, ok := m.Load("a"); !ok || v != nil {
		t.Errorf("load stored nil: got (%v, %v), want (<nil>, true)", v, ok)
	}
	if v, ok := m.Load("b"); ok || v != nil {
		t.Errorf("load missing: got (%v, %v), want (<nil>, false)", v, ok)
	}
}

func TestMapLoadStoreConcurrent(t *testing.T) {
	t.Parallel()

	const goroutines = 100

	var (
		m  sm.Map[int, int]
		wg sync.WaitGroup
	)
	for i := 0; i < goroutines; i++ {
		i := i // https://github.com/golang/go/issues/60078 (go.mod is still "go 1.21")
		wg.Add(1)
		go func() {
			defer wg.Done()

			m.Store(i, i*2)
			if v, ok := m.Load(i); !ok || v != i*2 {
				t.Errorf("key %d: got (%d, %v), want (%d, true)", i, v, ok, i*2)
			}
		}()
	}
	wg.Wait()
}

func TestMapLoadOrStoreConcurrent(t *testing.T) {
	t.Parallel()

	const goroutines = 100

	var (
		m      sm.Map[string, int]
		wg     sync.WaitGroup
		stored atomic.Int32
		values [goroutines]int
	)
	for i := 0; i < goroutines; i++ {
		i := i // https://github.com/golang/go/issues/60078 (go.mod is still "go 1.21")
		wg.Add(1)
		go func() {
			defer wg.Done()

			v, loaded := m.LoadOrStore("a", i)
			if !loaded {
				stored.Add(1)
			}
			values[i] = v
		}()
	}
	wg.Wait()

	if got := stored.Load(); got != 1 {
		t.Errorf("expected exactly one goroutine to store, got %d", got)
	}
	for i, v := range values {
		if v != values[0] {
			t.Errorf("goroutine %d saw %d, but goroutine 0 saw %d", i, v, values[0])
		}
	}
}
