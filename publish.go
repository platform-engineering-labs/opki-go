package opki

import (
	"context"
	"maps"
	"slices"
	"strings"
	"sync"
)

// Change is one change to a provider's zone. Providers change whole record
// sets, so that is the unit.
type Change struct {
	// Name is the record set's name.
	Name string
	// Upsert, when set, creates the record set or replaces it. When nil, the
	// change deletes the TXT record set at Name.
	Upsert *TXTRRset
}

// IsDelete reports whether the change removes a record set.
func (c Change) IsDelete() bool { return c.Upsert == nil }

// UpsertChange returns a change that creates or replaces a record set.
func UpsertChange(set TXTRRset) Change { return Change{Name: set.Name, Upsert: &set} }

// DeleteChange returns a change that removes the TXT record set at name.
func DeleteChange(name string) Change { return Change{Name: name} }

// TXTBackend is the abstraction over DNS providers: read and write TXT record
// sets.
//
// Names are fully qualified, lowercase, without a trailing dot. Values are
// logical TXT contents; splitting them into 255-byte strings and any quoting
// the provider wants is the backend's job.
type TXTBackend interface {
	// MaxValueLen is the most characters one value may hold.
	MaxValueLen() int
	// MaxRRsetLen is the most characters all values of one record set may
	// hold together.
	MaxRRsetLen() int
	// List returns every TXT record set at under and at names below it.
	List(ctx context.Context, under string) ([]TXTRRset, error)
	// Apply applies the changes, returning once the provider has accepted them.
	Apply(ctx context.Context, changes []Change) error
}

func isOpkiValue(value string) bool {
	first, _, _ := strings.Cut(value, ";")
	tag, val, ok := strings.Cut(first, "=")
	return ok && strings.TrimSpace(tag) == "v" && strings.HasPrefix(strings.TrimSpace(val), "opki")
}

func sameRRset(a, b TXTRRset) bool {
	if a.TTL != b.TTL {
		return false
	}
	as, bs := slices.Sorted(slices.Values(a.Values)), slices.Sorted(slices.Values(b.Values))
	return slices.Equal(slices.Compact(as), slices.Compact(bs))
}

// Plan works out what has to change under "_opki.<authority>" so that exactly
// desired is published there.
//
// Missing or different record sets are upserted. Record sets that hold opki
// records and are no longer desired are deleted, which is how a revocation
// reaches DNS. TXT records there that are not opki's are left alone. Every
// record is checked against the backend's limits before anything is changed.
func Plan(ctx context.Context, backend TXTBackend, authority Domain, desired []TXTRRset) ([]Change, error) {
	base := OpkiName(authority)
	suffix := "." + base
	under := func(name string) bool { return name == base || strings.HasSuffix(name, suffix) }

	wanted := map[string]bool{}
	for _, set := range desired {
		switch {
		case !under(set.Name):
			return nil, recordError("%s is not under %s", set.Name, base)
		case wanted[set.Name]:
			return nil, recordError("%s is listed twice", set.Name)
		case len(set.Values) == 0:
			return nil, recordError("%s has no values", set.Name)
		}
		wanted[set.Name] = true
		total := 0
		for _, v := range set.Values {
			if len(v) > backend.MaxValueLen() {
				return nil, errorf(CodeRecordTooLarge, "record too large: a value at %s is %d characters; the provider allows %d", set.Name, len(v), backend.MaxValueLen())
			}
			total += len(v)
		}
		if total > backend.MaxRRsetLen() {
			return nil, errorf(CodeRecordTooLarge, "record too large: the record set at %s is %d characters; the provider allows %d", set.Name, total, backend.MaxRRsetLen())
		}
	}

	listed, err := backend.List(ctx, base)
	if err != nil {
		return nil, err
	}
	existing := map[string]TXTRRset{}
	for _, set := range listed {
		if under(set.Name) {
			existing[set.Name] = set
		}
	}

	var changes []Change
	for _, set := range desired {
		if have, ok := existing[set.Name]; !ok || !sameRRset(have, set) {
			changes = append(changes, UpsertChange(set))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(existing)) {
		if !wanted[name] && slices.ContainsFunc(existing[name].Values, isOpkiValue) {
			changes = append(changes, DeleteChange(name))
		}
	}
	return changes, nil
}

// MemoryBackend is a backend that keeps record sets in memory, for tests and
// dry runs. The zero value is not usable; create one with [NewMemoryBackend].
type MemoryBackend struct {
	mu          sync.Mutex
	sets        map[string]TXTRRset
	maxValueLen int
	maxRRsetLen int
}

// NewMemoryBackend returns an empty zone with Route 53's limits.
func NewMemoryBackend() *MemoryBackend { return NewMemoryBackendWithLimits(3953, 7*3953) }

// NewMemoryBackendWithLimits returns an empty zone with the given limits.
func NewMemoryBackendWithLimits(maxValueLen, maxRRsetLen int) *MemoryBackend {
	return &MemoryBackend{sets: map[string]TXTRRset{}, maxValueLen: maxValueLen, maxRRsetLen: maxRRsetLen}
}

func cloneRRset(set TXTRRset) TXTRRset {
	set.Values = slices.Clone(set.Values)
	return set
}

// Insert puts a record set in the zone directly, as if something else had written it.
func (m *MemoryBackend) Insert(set TXTRRset) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sets[set.Name] = cloneRRset(set)
}

// Get returns the record set at a name, if there is one.
func (m *MemoryBackend) Get(name string) (TXTRRset, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	set, ok := m.sets[name]
	return cloneRRset(set), ok
}

// All returns everything in the zone, ordered by name.
func (m *MemoryBackend) All() []TXTRRset {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]TXTRRset, 0, len(m.sets))
	for _, name := range slices.Sorted(maps.Keys(m.sets)) {
		out = append(out, cloneRRset(m.sets[name]))
	}
	return out
}

func (m *MemoryBackend) MaxValueLen() int { return m.maxValueLen }

func (m *MemoryBackend) MaxRRsetLen() int { return m.maxRRsetLen }

func (m *MemoryBackend) List(_ context.Context, under string) ([]TXTRRset, error) {
	suffix := "." + under
	var out []TXTRRset
	for _, set := range m.All() {
		if set.Name == under || strings.HasSuffix(set.Name, suffix) {
			out = append(out, set)
		}
	}
	return out, nil
}

func (m *MemoryBackend) Apply(_ context.Context, changes []Change) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, change := range changes {
		if change.IsDelete() {
			delete(m.sets, change.Name)
		} else {
			m.sets[change.Name] = cloneRRset(*change.Upsert)
		}
	}
	return nil
}
