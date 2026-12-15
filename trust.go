package opki

import (
	"bytes"
	"encoding/json"
	"slices"
	"time"
)

// DomainTrust is a snapshot of what was looked up for one domain: where its
// certificates are published, which roots it lists, and whichever certificates
// were fetched.
//
// It is what verification runs against and what a consumer caches. A
// certificate that is not in the snapshot does not exist as far as
// verification is concerned.
type DomainTrust struct {
	// Domain is the domain this trust is for.
	Domain Domain `json:"domain"`
	// Authority is where the records were found. It equals Domain unless the
	// domain delegates.
	Authority Domain `json:"authority"`
	// Roots is the root list published at the authority, sorted.
	Roots []KeyID `json:"roots"`
	// Certs is whatever certificates were fetched, at most one per key.
	Certs     []*Certificate `json:"certs"`
	FetchedAt time.Time      `json:"fetched_at"`
	ExpiresAt time.Time      `json:"expires_at"`
}

// Cert returns the certificate for a key, or nil if the snapshot does not hold it.
func (t *DomainTrust) Cert(id KeyID) *Certificate {
	for _, c := range t.Certs {
		if c.KeyID() == id {
			return c
		}
	}
	return nil
}

// HasRoot reports whether a key is in the root list.
func (t *DomainTrust) HasRoot(id KeyID) bool { return slices.Contains(t.Roots, id) }

func sortKeyIDs(ids []KeyID) []KeyID {
	out := slices.Clone(ids)
	slices.SortFunc(out, func(a, b KeyID) int { return bytes.Compare(a[:], b[:]) })
	return slices.Compact(out)
}

// Clone returns a copy that shares no slices with t.
func (t *DomainTrust) Clone() *DomainTrust {
	c := *t
	c.Roots = slices.Clone(t.Roots)
	c.Certs = slices.Clone(t.Certs)
	return &c
}

// Merge folds a snapshot of the same domain into this one, growing a cache.
//
// The newer snapshot's root list wins, and a certificate in other replaces one
// here for the same key (a renewal). The result is as old as the older of the
// two and expires as early as the earlier, so merging never makes anything
// look fresher than it is.
func (t *DomainTrust) Merge(other *DomainTrust) error {
	if other.Domain != t.Domain {
		return errorf(CodeTrustMerge, "cannot merge trust snapshots: the snapshots are for different domains")
	}
	if other.Authority != t.Authority {
		return errorf(CodeTrustMerge, "cannot merge trust snapshots: the snapshots were found under different authorities")
	}
	if !other.FetchedAt.Before(t.FetchedAt) {
		t.Roots = slices.Clone(other.Roots)
	}
	for _, cert := range other.Certs {
		if i := slices.IndexFunc(t.Certs, func(c *Certificate) bool { return c.KeyID() == cert.KeyID() }); i >= 0 {
			t.Certs[i] = cert
		} else {
			t.Certs = append(t.Certs, cert)
		}
	}
	if other.FetchedAt.Before(t.FetchedAt) {
		t.FetchedAt = other.FetchedAt
	}
	if other.ExpiresAt.Before(t.ExpiresAt) {
		t.ExpiresAt = other.ExpiresAt
	}
	return nil
}

// RootsPEM returns the listed roots held in the snapshot, as PEM, for other
// X.509 software.
func (t *DomainTrust) RootsPEM() []byte {
	var out []byte
	for _, c := range t.Certs {
		if c.Role() == RoleRoot && t.HasRoot(c.KeyID()) {
			out = append(out, c.PEM()...)
		}
	}
	return out
}

// JSON returns the snapshot as it is written to a file: indented, with a
// trailing newline.
func (t *DomainTrust) JSON() []byte {
	out, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		panic(err) // every field marshals
	}
	return append(out, '\n')
}

// ParseDomainTrust parses a snapshot from JSON.
func ParseDomainTrust(data []byte) (*DomainTrust, error) {
	var t DomainTrust
	if err := json.Unmarshal(data, &t); err != nil {
		return nil, wrap(CodeTrust, err, "invalid trust snapshot: %v", err)
	}
	if t.Domain.IsZero() || t.Authority.IsZero() {
		return nil, errorf(CodeTrust, "invalid trust snapshot: domain and authority are required")
	}
	if slices.Contains(t.Certs, nil) {
		return nil, errorf(CodeTrust, "invalid trust snapshot: a certificate is null")
	}
	t.Roots = sortKeyIDs(t.Roots)
	return &t, nil
}
