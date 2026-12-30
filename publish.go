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

// existingAt returns the record set at exactly a name, if the provider has
// one there.
func existingAt(ctx context.Context, backend TXTBackend, at string) (TXTRRset, bool, error) {
	listed, err := backend.List(ctx, at)
	if err != nil {
		return TXTRRset{}, false, err
	}
	for _, set := range listed {
		if set.Name == at {
			return set, true, nil
		}
	}
	return TXTRRset{}, false, nil
}

// notOpki returns the values of a record set that are not opki's: they are
// somebody's, and stay.
func notOpki(values []string) []string {
	var others []string
	for _, value := range values {
		if !isOpkiValue(value) {
			others = append(others, value)
		}
	}
	return others
}

// sameValues reports whether a record set that is there has a TTL and the
// values that are wanted, in whatever order.
func sameValues(have TXTRRset, ttl uint32, values []string) bool {
	return sameRRset(have, TXTRRset{Name: have.Name, TTL: ttl, Values: values})
}

func totalLen(values []string) int {
	total := 0
	for _, value := range values {
		total += len(value)
	}
	return total
}

// PlanSigned works out what has to change at a name's signature records so
// that signed are published there, with nothing else touched.
//
// This is for whoever holds a signing key and no more of a PKI: a pipeline
// that publishes the builds it has just signed. Only the record set at
// "<name>._sig._opki.<authority>" is read, and only it is changed.
//
//   - A new record takes the place of every record that is there for the
//     same URI: what is at a URI is one file, and a signature over what was
//     there before says nothing of what is there now.
//   - Every other signature record that is there stays.
//   - Values at the name that are not signature records are left as they are.
//
// Nothing is returned where the record set is already as it would be.
func PlanSigned(ctx context.Context, backend TXTBackend, authority Domain, name string, signed []Signed, ttl uint32) ([]Change, error) {
	if len(signed) == 0 {
		return nil, recordError("there are no signatures to publish")
	}
	at, err := SigName(authority, name)
	if err != nil {
		return nil, err
	}
	existing, there, err := existingAt(ctx, backend, at)
	if err != nil {
		return nil, err
	}
	var kept []Signed
	if there {
		before, err := ParseSigned(existing.Values)
		if err != nil {
			return nil, err
		}
		for _, was := range before {
			if !slices.ContainsFunc(signed, func(now Signed) bool { return now.URI == was.URI }) {
				kept = append(kept, was)
			}
		}
	}
	kept = append(kept, signed...)
	wanted, err := SignedRecords(authority, name, kept, ttl)
	if err != nil {
		return nil, err
	}
	// what is there and is not opki's is somebody's, and stays
	wanted.Values = append(wanted.Values, notOpki(existing.Values)...)
	for _, value := range wanted.Values {
		if len(value) > backend.MaxValueLen() {
			return nil, errorf(CodeRecordTooLarge, "record too large: a value at %s is %d characters; the provider allows %d", at, len(value), backend.MaxValueLen())
		}
	}
	if total := totalLen(wanted.Values); total > backend.MaxRRsetLen() {
		return nil, errorf(CodeRecordTooLarge, "record too large: the record set at %s is %d characters; the provider allows %d", at, total, backend.MaxRRsetLen())
	}
	if there && sameValues(existing, wanted.TTL, wanted.Values) {
		return nil, nil
	}
	return []Change{UpsertChange(wanted)}, nil
}

// PlanWithdrawn works out what has to change at a name's signature records
// so that none is published there for any of uris: a build that is
// withdrawn. Every other record at the name stays. The record set is deleted
// where nothing is left in it.
//
// Nothing is returned where there was no record for any of them.
func PlanWithdrawn(ctx context.Context, backend TXTBackend, authority Domain, name string, uris []string) ([]Change, error) {
	at, err := SigName(authority, name)
	if err != nil {
		return nil, err
	}
	existing, there, err := existingAt(ctx, backend, at)
	if err != nil || !there {
		return nil, err
	}
	before, err := ParseSigned(existing.Values)
	if err != nil {
		return nil, err
	}
	var kept []Signed
	for _, was := range before {
		if !slices.Contains(uris, was.URI) {
			kept = append(kept, was)
		}
	}
	if len(kept) == len(before) {
		return nil, nil
	}
	var values []string
	if len(kept) > 0 {
		set, err := SignedRecords(authority, name, kept, existing.TTL)
		if err != nil {
			return nil, err
		}
		values = set.Values
	}
	// what is there and is not opki's is somebody's, and stays
	values = append(values, notOpki(existing.Values)...)
	if len(values) == 0 {
		return []Change{DeleteChange(at)}, nil
	}
	return []Change{UpsertChange(TXTRRset{Name: at, TTL: existing.TTL, Values: values})}, nil
}

// PlanRepos works out what has to change at a domain's repository records so
// that add are published there and none is published under any of the names
// in remove, with nothing else touched.
//
// A repository that is added takes the place of one of its name. Every other
// repository stays, and so do values there that are not opki's. The record
// set is deleted where nothing is left in it.
//
// Nothing is returned where the record set is already as it would be.
func PlanRepos(ctx context.Context, backend TXTBackend, authority Domain, add []Repo, remove []string, ttl uint32) ([]Change, error) {
	at := RepoName(authority)
	existing, there, err := existingAt(ctx, backend, at)
	if err != nil {
		return nil, err
	}
	var kept []Repo
	if there {
		before, err := ParseRepos(existing.Values)
		if err != nil {
			return nil, err
		}
		for _, was := range before {
			added := slices.ContainsFunc(add, func(now Repo) bool { return now.Name == was.Name })
			if !slices.Contains(remove, was.Name) && !added {
				kept = append(kept, was)
			}
		}
	}
	kept = append(kept, add...)
	// what is only taken from keeps how long it is kept for
	if there && len(add) == 0 {
		ttl = existing.TTL
	}
	var values []string
	if len(kept) > 0 {
		set, err := RepoRecords(authority, kept, ttl)
		if err != nil {
			return nil, err
		}
		values = set.Values
	}
	// what is there and is not opki's is somebody's, and stays
	values = append(values, notOpki(existing.Values)...)
	if total := totalLen(values); total > backend.MaxRRsetLen() {
		return nil, errorf(CodeRecordTooLarge, "record too large: the record set at %s is %d characters; the provider allows %d", at, total, backend.MaxRRsetLen())
	}
	switch {
	case len(values) == 0 && !there:
		return nil, nil
	case len(values) == 0:
		return []Change{DeleteChange(at)}, nil
	case there && sameValues(existing, ttl, values):
		return nil, nil
	}
	return []Change{UpsertChange(TXTRRset{Name: at, TTL: ttl, Values: values})}, nil
}

// OnlyCertificates returns changes without whatever is not a certificate's:
// a signature record, at any name, and the repository records. Those are
// published on their own, with [PlanSigned] and [PlanRepos], and are no part
// of what a PKI's certificates are published with. So a plan that makes a
// zone match a PKI neither writes nor deletes them.
func OnlyCertificates(changes []Change, authority Domain) []Change {
	signatures := "._sig." + OpkiName(authority)
	repositories := RepoName(authority)
	var left []Change
	for _, change := range changes {
		if !strings.HasSuffix(change.Name, signatures) && change.Name != repositories {
			left = append(left, change)
		}
	}
	return left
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
