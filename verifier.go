package opki

import (
	"context"
	"io"
	"sync"
	"time"
)

// Verifier verifies signatures against what a publisher has in DNS.
//
// It holds a resolver, a policy and an in-memory cache of trust snapshots, one
// per publisher. It is safe for concurrent use; keep one and share it, so that
// each chain is looked up once per TTL.
type Verifier struct {
	lookup       Lookup // nil when offline
	maxClockSkew time.Duration
	maxTrustAge  time.Duration
	now          func() time.Time

	mu    sync.Mutex
	cache map[Domain]*DomainTrust
}

// VerifierOption configures a [Verifier].
type VerifierOption func(*verifierConfig)

type verifierConfig struct {
	lookup       Lookup
	seeds        []*DomainTrust
	maxClockSkew time.Duration
	maxTrustAge  time.Duration
	now          func() time.Time
}

// WithLookup makes the verifier look trust up through lookup, usually a
// resolver.Resolver. Without it the verifier is offline: it never touches the
// network and verifies only against snapshots given with [WithTrust].
func WithLookup(lookup Lookup) VerifierOption {
	return func(c *verifierConfig) { c.lookup = lookup }
}

// WithTrust starts the verifier with this snapshot in its cache. It may be
// given more than once.
func WithTrust(snapshot *DomainTrust) VerifierOption {
	return func(c *verifierConfig) { c.seeds = append(c.seeds, snapshot) }
}

// WithMaxClockSkew sets how far in the future a signature may be dated. The
// default is five minutes.
func WithMaxClockSkew(skew time.Duration) VerifierOption {
	return func(c *verifierConfig) { c.maxClockSkew = skew }
}

// WithMaxTrustAge accepts a snapshot up to this old instead of honouring its
// own expiry.
func WithMaxTrustAge(age time.Duration) VerifierOption {
	return func(c *verifierConfig) { c.maxTrustAge = age }
}

// WithClock replaces the verifier's clock, for tests.
func WithClock(now func() time.Time) VerifierOption {
	return func(c *verifierConfig) { c.now = now }
}

// NewVerifier returns a verifier. Give it [WithLookup] to verify against DNS;
// without one it is offline and uses only the snapshots given with [WithTrust].
func NewVerifier(options ...VerifierOption) (*Verifier, error) {
	config := verifierConfig{maxClockSkew: DefaultMaxClockSkew, now: time.Now}
	for _, option := range options {
		option(&config)
	}
	v := &Verifier{
		lookup:       config.lookup,
		maxClockSkew: config.maxClockSkew,
		maxTrustAge:  config.maxTrustAge,
		now:          config.now,
		cache:        map[Domain]*DomainTrust{},
	}
	for _, seed := range config.seeds {
		if existing, ok := v.cache[seed.Domain]; ok {
			if err := existing.Merge(seed); err != nil {
				return nil, err
			}
		} else {
			v.cache[seed.Domain] = seed.Clone()
		}
	}
	return v, nil
}

func (v *Verifier) policy(now time.Time) VerifyPolicy {
	return VerifyPolicy{Now: now, MaxClockSkew: v.maxClockSkew, MaxTrustAge: v.maxTrustAge}
}

func (v *Verifier) isFresh(trust *DomainTrust, now time.Time) bool {
	if v.maxTrustAge > 0 {
		return now.Sub(trust.FetchedAt) <= v.maxTrustAge
	}
	return !now.After(trust.ExpiresAt)
}

// hasChain reports whether the snapshot holds the whole chain for a signer.
func hasChain(trust *DomainTrust, signer KeyID) bool {
	s := trust.Cert(signer)
	if s == nil {
		return false
	}
	i := trust.Cert(s.IssuerKeyID())
	return i != nil && trust.Cert(i.IssuerKeyID()) != nil
}

// cached returns a private copy of what is cached for a publisher, or nil.
func (v *Verifier) cached(publisher Domain) *DomainTrust {
	v.mu.Lock()
	defer v.mu.Unlock()
	if trust, ok := v.cache[publisher]; ok {
		return trust.Clone()
	}
	return nil
}

// trustFor returns the snapshot to verify an envelope against: the cached one
// if it is fresh and holds the chain, otherwise a freshly resolved one.
func (v *Verifier) trustFor(ctx context.Context, envelope *Envelope, publisher Domain, now time.Time) (*DomainTrust, error) {
	cached := v.cached(publisher)
	if cached != nil && v.isFresh(cached, now) && hasChain(cached, envelope.KeyID) {
		return cached, nil
	}
	if v.lookup == nil {
		// offline: verify against whatever is held and let that give the precise reason
		if cached == nil {
			return nil, errorf(CodeOffline, "no trust is held for %s and the verifier is offline", publisher)
		}
		return cached, nil
	}
	resolved, err := ResolveChain(ctx, v.lookup, publisher, envelope.KeyID, now)
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	// grow a cache that is still good; replace one that is stale or lives elsewhere
	if existing, ok := v.cache[publisher]; ok && v.isFresh(existing, now) && existing.Authority == resolved.Authority {
		if err := existing.Merge(resolved); err != nil {
			return nil, err
		}
		return existing.Clone(), nil
	}
	v.cache[publisher] = resolved
	return resolved.Clone(), nil
}

// Verify verifies a signature over an artifact held in memory.
func (v *Verifier) Verify(ctx context.Context, artifact []byte, envelope *Envelope, publisher Domain) (*Verified, error) {
	return v.VerifyDigest(ctx, DigestOf(artifact), envelope, publisher)
}

// VerifyReader verifies a signature over an artifact read from a stream.
func (v *Verifier) VerifyReader(ctx context.Context, artifact io.Reader, envelope *Envelope, publisher Domain) (*Verified, error) {
	digest, err := DigestReader(artifact)
	if err != nil {
		return nil, err
	}
	return v.VerifyDigest(ctx, digest, envelope, publisher)
}

// VerifyDigest verifies a signature over an artifact that has already been hashed.
func (v *Verifier) VerifyDigest(ctx context.Context, digest Digest, envelope *Envelope, publisher Domain) (*Verified, error) {
	if envelope.Digest != digest {
		// no need to ask DNS about a signature for something else
		return nil, errorf(CodeDigestMismatch, "the signature is for a different artifact")
	}
	now := v.now()
	trust, err := v.trustFor(ctx, envelope, publisher, now)
	if err != nil {
		return nil, err
	}
	return VerifyDigest(digest, envelope, publisher, trust, v.policy(now))
}

// VerifyAny verifies several signatures over one artifact and returns every
// one that verifies, in input order. It succeeds if at least one does;
// otherwise the error has code [CodeNoValidSignature] and its Failures hold
// each envelope's error.
func (v *Verifier) VerifyAny(ctx context.Context, artifact []byte, envelopes []*Envelope, publisher Domain) ([]*Verified, error) {
	return v.VerifyAnyDigest(ctx, DigestOf(artifact), envelopes, publisher)
}

// VerifyAnyDigest is [Verifier.VerifyAny] for an artifact that has already been hashed.
func (v *Verifier) VerifyAnyDigest(ctx context.Context, digest Digest, envelopes []*Envelope, publisher Domain) ([]*Verified, error) {
	var valid []*Verified
	var failures []error
	for _, envelope := range envelopes {
		verified, err := v.VerifyDigest(ctx, digest, envelope, publisher)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		valid = append(valid, verified)
	}
	if len(valid) == 0 {
		return nil, &Error{
			Code:     CodeNoValidSignature,
			Message:  "none of the signatures verifies",
			Failures: failures,
		}
	}
	return valid, nil
}

// Trust returns what is cached for a publisher, to persist and seed a later
// verifier with. It returns nil if nothing is cached.
func (v *Verifier) Trust(publisher Domain) *DomainTrust { return v.cached(publisher) }

// Refresh looks everything cached for a publisher up again now, dropping what
// is no longer published. This is how a revocation reaches a kept snapshot
// before it expires. With nothing cached, it fetches the publisher's roots.
func (v *Verifier) Refresh(ctx context.Context, publisher Domain) (*DomainTrust, error) {
	if v.lookup == nil {
		return nil, errorf(CodeOffline, "no trust is held for %s and the verifier is offline", publisher)
	}
	now := v.now()
	var fresh *DomainTrust
	var err error
	if cached := v.cached(publisher); cached != nil {
		fresh, err = Refresh(ctx, v.lookup, cached, now)
	} else {
		fresh, err = ResolveRoots(ctx, v.lookup, publisher, now)
	}
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	v.cache[publisher] = fresh
	v.mu.Unlock()
	return fresh.Clone(), nil
}
