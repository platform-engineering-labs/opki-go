package opki

import (
	"context"
	"math"
	"time"
)

// TXTAnswer is the answer to a TXT query, after DNSSEC validation.
type TXTAnswer struct {
	// Values holds the record set's values. It is nil when the name is absent.
	Values []string
	// Absent means there is no such record set, and that was proven (NSEC/NSEC3).
	Absent bool
	// TTL is how long the answer, or the proof of absence, may be kept, in seconds.
	TTL uint32
}

// Lookup answers TXT queries with DNSSEC-validated results.
//
// An implementation must return a nil error only for answers it validated
// itself: an Absent answer means proven absence, never a missing answer.
// Anything it could not validate is an error with code [CodeLookup],
// [CodeBogus] or [CodeUnsigned].
//
// The resolver package provides the real one.
type Lookup interface {
	// LookupTXT looks up name, which is fully qualified without a trailing dot.
	LookupTXT(ctx context.Context, name string) (TXTAnswer, error)
}

// minTTL tracks the smallest TTL among the answers a snapshot was built from.
type minTTL uint32

func (m *minTTL) see(ttl uint32) {
	if minTTL(ttl) < *m {
		*m = minTTL(ttl)
	}
}

// resolveAuthority finds where a domain's certificates are published and which
// roots it lists, following one delegation hop.
func resolveAuthority(ctx context.Context, lookup Lookup, domain Domain, ttl *minTTL) (Domain, []KeyID, error) {
	answer, err := lookup.LookupTXT(ctx, OpkiName(domain))
	if err != nil {
		return Domain{}, nil, err
	}
	ttl.see(answer.TTL)
	if answer.Absent {
		return Domain{}, nil, errorf(CodeNoOpkiRecords, "%s publishes no opki records", domain)
	}
	published, err := ParsePublished(domain, answer.Values)
	if err != nil {
		return Domain{}, nil, err
	}
	if !published.IsDelegate() {
		return domain, published.Roots, nil
	}

	authority := published.Delegate
	noRoots := errorf(CodeDelegation, "invalid delegation: %s delegates to %s, which publishes no roots", domain, authority)
	answer, err = lookup.LookupTXT(ctx, OpkiName(authority))
	if err != nil {
		return Domain{}, nil, err
	}
	ttl.see(answer.TTL)
	if answer.Absent {
		return Domain{}, nil, noRoots
	}
	published, err = ParsePublished(authority, answer.Values)
	switch {
	case CodeOf(err) == CodeNoOpkiRecords:
		return Domain{}, nil, noRoots
	case err != nil:
		return Domain{}, nil, err
	case published.IsDelegate():
		return Domain{}, nil, errorf(CodeDelegation, "invalid delegation: %s delegates to %s, which itself delegates", domain, authority)
	}
	return authority, published.Roots, nil
}

// fetchCert returns the certificate published for a key, or nil if it is proven absent.
func fetchCert(ctx context.Context, lookup Lookup, authority Domain, id KeyID, ttl *minTTL) (*Certificate, error) {
	answer, err := lookup.LookupTXT(ctx, CertName(authority, id))
	if err != nil {
		return nil, err
	}
	ttl.see(answer.TTL)
	if answer.Absent {
		return nil, nil
	}
	return ParseCert(id, answer.Values)
}

func newSnapshot(domain, authority Domain, roots []KeyID, certs []*Certificate, now time.Time, ttl minTTL) *DomainTrust {
	return &DomainTrust{
		Domain:    domain,
		Authority: authority,
		Roots:     roots,
		Certs:     certs,
		FetchedAt: now,
		ExpiresAt: now.Add(time.Duration(ttl) * time.Second),
	}
}

// ResolveRoots looks up where domain publishes, its root list, and the listed
// root certificates.
//
// It follows one delegation hop. A domain with no validated root list has no
// opki trust: that is an error, not an empty snapshot.
func ResolveRoots(ctx context.Context, lookup Lookup, domain Domain, now time.Time) (*DomainTrust, error) {
	ttl := minTTL(math.MaxUint32)
	authority, roots, err := resolveAuthority(ctx, lookup, domain, &ttl)
	if err != nil {
		return nil, err
	}
	var certs []*Certificate
	for _, id := range roots {
		cert, err := fetchCert(ctx, lookup, authority, id, &ttl)
		if err != nil {
			return nil, err
		}
		// a root that is listed but not published simply cannot anchor anything
		if cert != nil {
			certs = append(certs, cert)
		}
	}
	return newSnapshot(domain, authority, roots, certs, now, ttl), nil
}

// ResolveChain looks up the chain for one signer: the signer's certificate by
// KeyID, the issuer it names and the root that issuer names. It makes up to
// five lookups.
func ResolveChain(ctx context.Context, lookup Lookup, domain Domain, signer KeyID, now time.Time) (*DomainTrust, error) {
	ttl := minTTL(math.MaxUint32)
	authority, roots, err := resolveAuthority(ctx, lookup, domain, &ttl)
	if err != nil {
		return nil, err
	}
	var certs []*Certificate
	next := signer
	for _, role := range []Role{RoleSigner, RoleIssuer, RoleRoot} {
		cert, err := fetchCert(ctx, lookup, authority, next, &ttl)
		if err != nil {
			return nil, err
		}
		if cert == nil {
			return nil, errorf(CodeCertificateNotFound, "no published %s certificate for key %s", role, next)
		}
		certs = append(certs, cert)
		if cert.Role() == RoleRoot {
			break
		}
		next = cert.IssuerKeyID()
	}
	return newSnapshot(domain, authority, roots, certs, now, ttl), nil
}

// Refresh looks everything in a snapshot up again.
//
// It re-reads the delegate record and the root list, then every certificate
// the snapshot holds. What is proven absent is dropped, along with any
// certificate left without a chain to a listed root; what was renewed is
// replaced. A lookup that fails fails the refresh, so a revocation is never
// inferred from an error.
func Refresh(ctx context.Context, lookup Lookup, trust *DomainTrust, now time.Time) (*DomainTrust, error) {
	ttl := minTTL(math.MaxUint32)
	authority, roots, err := resolveAuthority(ctx, lookup, trust.Domain, &ttl)
	if err != nil {
		return nil, err
	}
	ids := make([]KeyID, 0, len(trust.Certs)+len(roots))
	for _, c := range trust.Certs {
		ids = append(ids, c.KeyID())
	}
	ids = sortKeyIDs(append(ids, roots...))

	fetched := map[KeyID]*Certificate{}
	for _, id := range ids {
		cert, err := fetchCert(ctx, lookup, authority, id, &ttl)
		if err != nil {
			return nil, err
		}
		if cert != nil {
			fetched[id] = cert
		}
	}
	fresh := newSnapshot(trust.Domain, authority, roots, nil, now, ttl)
	// keep only what still chains to a listed root
	anchored := func(cert *Certificate) bool {
		for range 3 {
			if cert.Role() == RoleRoot {
				return fresh.HasRoot(cert.KeyID())
			}
			parent, ok := fetched[cert.IssuerKeyID()]
			if !ok {
				return false
			}
			cert = parent
		}
		return false
	}
	for _, id := range ids {
		if cert, ok := fetched[id]; ok && anchored(cert) {
			fresh.Certs = append(fresh.Certs, cert)
		}
	}
	return fresh, nil
}

// Found is what a domain publishes at one name, and how long that answer is
// good for.
//
// It is not part of a [DomainTrust]: nothing about verifying a signature
// depends on it. Whoever asked keeps it, until ExpiresAt at the latest.
type Found[T any] struct {
	// Domain is the domain that was asked about.
	Domain Domain
	// Authority is where its records were found: the domain itself unless it
	// delegates.
	Authority Domain
	// Records is what is published. It is empty when the name is proven not
	// to exist.
	Records   []T
	FetchedAt time.Time
	// ExpiresAt is FetchedAt plus the smallest TTL among the answers used.
	ExpiresAt time.Time
}

// resolveUnder reads one record set under a domain's authority, following its
// delegation.
func resolveUnder[T any](ctx context.Context, lookup Lookup, domain Domain, now time.Time,
	name func(authority Domain) (string, error), parse func(values []string) ([]T, error)) (*Found[T], error) {
	ttl := minTTL(math.MaxUint32)
	authority, _, err := resolveAuthority(ctx, lookup, domain, &ttl)
	if err != nil {
		return nil, err
	}
	recordName, err := name(authority)
	if err != nil {
		return nil, err
	}
	answer, err := lookup.LookupTXT(ctx, recordName)
	if err != nil {
		return nil, err
	}
	ttl.see(answer.TTL)
	found := &Found[T]{Domain: domain, Authority: authority, Records: []T{}}
	if !answer.Absent {
		if found.Records, err = parse(answer.Values); err != nil {
			return nil, err
		}
	}
	found.FetchedAt = now
	found.ExpiresAt = found.FetchedAt.Add(time.Duration(ttl) * time.Second)
	return found, nil
}

// ResolveRepos looks up the repositories domain publishes, by name.
//
// It follows one delegation hop, like every lookup for a domain. A domain that
// publishes no repositories gives an empty list; a domain with no opki records
// at all is an error.
func ResolveRepos(ctx context.Context, lookup Lookup, domain Domain, now time.Time) (*Found[Repo], error) {
	return resolveUnder(ctx, lookup, domain, now,
		func(authority Domain) (string, error) { return RepoName(authority), nil }, ParseRepos)
}

// ResolveSigned looks up the signatures domain publishes over the builds of
// the file called name.
//
// Nothing is verified here beyond DNSSEC: each entry holds an envelope, to be
// checked against the file like any other.
func ResolveSigned(ctx context.Context, lookup Lookup, domain Domain, name string, now time.Time) (*Found[Signed], error) {
	return resolveUnder(ctx, lookup, domain, now,
		func(authority Domain) (string, error) { return SigName(authority, name) }, ParseSigned)
}
