package opki

import "time"

// DefaultMaxClockSkew is how far in the future a signature may be dated by default.
const DefaultMaxClockSkew = 5 * time.Minute

// VerifyPolicy is the verifier's clock and tolerances.
type VerifyPolicy struct {
	// Now is the verifier's clock. It is used only for the future-date and
	// snapshot-age checks: certificate validity is judged at the time of signing.
	Now time.Time
	// MaxClockSkew is how far in the future a signature may be dated.
	MaxClockSkew time.Duration
	// MaxTrustAge, when positive, accepts a snapshot up to that old instead of
	// honouring the snapshot's own expiry. It is meant for offline use.
	MaxTrustAge time.Duration
}

// PolicyAt returns the default policy for a given clock: five minutes of skew,
// snapshot expiry honoured.
func PolicyAt(now time.Time) VerifyPolicy {
	return VerifyPolicy{Now: now, MaxClockSkew: DefaultMaxClockSkew}
}

// Verified is what a successful verification established.
type Verified struct {
	// Publisher is the publisher the signature was checked against.
	Publisher Domain
	Signer    *Certificate
	Issuer    *Certificate
	Root      *Certificate
	// SignedAt is when the signer says it signed.
	SignedAt time.Time
}

// chain finds the chain of the signer whose key is keyID in trust, and checks
// that it is one for publisher: steps 2 to 4 of the verification algorithm,
// after the snapshot is seen to be the publisher's. It returns the signer, the
// issuer and the root, in that order.
func chain(keyID KeyID, publisher Domain, trust *DomainTrust) ([]*Certificate, error) {
	if trust.Domain != publisher {
		return nil, errorf(CodeTrustDomainMismatch, "the trust snapshot is for %s, not %s", trust.Domain, publisher)
	}

	// 2. find the chain by key id
	find := func(role Role, id KeyID) (*Certificate, error) {
		cert := trust.Cert(id)
		if cert == nil {
			return nil, errorf(CodeCertificateNotFound, "no published %s certificate for key %s", role, id)
		}
		if cert.Role() != role {
			return nil, errorf(CodeWrongRole, "expected a %s certificate, found a %s", role, cert.Role())
		}
		return cert, nil
	}
	signer, err := find(RoleSigner, keyID)
	if err != nil {
		return nil, err
	}
	issuer, err := find(RoleIssuer, signer.IssuerKeyID())
	if err != nil {
		return nil, err
	}
	root, err := find(RoleRoot, issuer.IssuerKeyID())
	if err != nil {
		return nil, err
	}
	if !trust.HasRoot(root.KeyID()) {
		return nil, errorf(CodeRootNotListed, "root %s is not in the domain's root list", root.KeyID())
	}
	certs := []*Certificate{signer, issuer, root}

	// 3. every certificate names the publisher (the profile itself was checked at parse time)
	for _, cert := range certs {
		if cert.Domain() != publisher {
			return nil, errorf(CodePublisherMismatch, "the %s certificate belongs to %s, not to publisher %s", cert.Role(), cert.Domain(), publisher)
		}
	}

	// 4. the chain's signatures
	if err := root.VerifyIssuedBy(root); err != nil {
		return nil, err
	}
	if err := issuer.VerifyIssuedBy(root); err != nil {
		return nil, err
	}
	if err := signer.VerifyIssuedBy(issuer); err != nil {
		return nil, err
	}
	return certs, nil
}

// timely checks that a chain was valid at signedAt, which is not in the
// future, and that trust is fresh: steps 6 and 7 of the verification algorithm.
func timely(certs []*Certificate, signedAt time.Time, trust *DomainTrust, policy VerifyPolicy) error {
	// 6. validity at the time of signing, which must not be in the future
	if signedAt.After(policy.Now.Add(policy.MaxClockSkew)) {
		return errorf(CodeSignedInFuture, "the signature is dated in the future")
	}
	for _, cert := range certs {
		if !cert.IsValidAt(signedAt) {
			return errorf(CodeNotValidAtSigning, "the %s certificate %q was not valid at the time of signing", cert.Role(), cert.Name())
		}
	}

	// 7. the snapshot is fresh
	if policy.MaxTrustAge > 0 {
		if policy.Now.Sub(trust.FetchedAt) > policy.MaxTrustAge {
			return errorf(CodeTrustTooOld, "the trust snapshot is older than the allowed maximum age")
		}
	} else if policy.Now.After(trust.ExpiresAt) {
		return errorf(CodeTrustExpired, "the trust snapshot has expired")
	}
	return nil
}

// VerifyChain verifies that the key keyID is that of a signer certified for
// publisher when it signed at signedAt, using only what is in trust.
//
// This is the verification algorithm without what belongs to opki's own
// envelope: the steps that find the chain in the snapshot, check it and check
// the times (2, 3, 4, 6 and 7), for a signature that is kept in another
// format. The caller checks that signature itself, under the key of the
// signer this returns, with [Certificate.VerifySignature], and checks that its
// algorithm is that key's.
//
// It reads no clock and does no I/O.
func VerifyChain(keyID KeyID, signedAt time.Time, publisher Domain, trust *DomainTrust, policy VerifyPolicy) (*Verified, error) {
	certs, err := chain(keyID, publisher, trust)
	if err != nil {
		return nil, err
	}
	if err := timely(certs, signedAt, trust, policy); err != nil {
		return nil, err
	}
	return &Verified{Publisher: publisher, Signer: certs[0], Issuer: certs[1], Root: certs[2], SignedAt: signedAt}, nil
}

// VerifyDigest verifies that envelope is a signature over digest by a signer
// certified for publisher, using only what is in trust.
//
// It reads no clock and does no I/O. It does not decide whether publisher is
// one the caller should accept; that is the caller's question.
func VerifyDigest(digest Digest, envelope *Envelope, publisher Domain, trust *DomainTrust, policy VerifyPolicy) (*Verified, error) {
	// 1. the envelope is about this artifact, and the snapshot about this publisher
	if envelope.Digest != digest {
		return nil, errorf(CodeDigestMismatch, "the signature is for a different artifact")
	}

	// 2 to 4. the chain, found by key id
	certs, err := chain(envelope.KeyID, publisher, trust)
	if err != nil {
		return nil, err
	}
	signer, issuer, root := certs[0], certs[1], certs[2]

	// 5. the envelope's algorithm is the signer's
	if envelope.Algorithm != signer.Algorithm() {
		return nil, errorf(CodeAlgorithmMismatch, "the envelope says %s but the signer's key is %s", envelope.Algorithm, signer.Algorithm())
	}

	// 6 and 7. the times
	if err := timely(certs, envelope.SignedAt, trust, policy); err != nil {
		return nil, err
	}

	// 8. the signature itself
	if !signer.publicKey.verify(envelope.SignedBytes(), envelope.Signature) {
		return nil, errorf(CodeBadSignature, "the signature does not verify")
	}

	return &Verified{Publisher: publisher, Signer: signer, Issuer: issuer, Root: root, SignedAt: envelope.SignedAt}, nil
}
