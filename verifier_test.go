package opki_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	opki "github.com/platform-engineering-labs/opki-go"
	"github.com/platform-engineering-labs/opki-go/ca"
)

var ctx = context.Background()

func TestVerifierResolvesOnceThenUsesItsCache(t *testing.T) {
	p := newPKI(t, "formae.io", opki.Ed25519)
	z := newZone()
	z.publish(p.records(t, p.domain)...)
	v := newVerifier(t, z)

	envelope := p.sign(t)
	verified := must[*opki.Verified](t)(v.Verify(ctx, artifact, envelope, p.domain))
	if verified.Publisher != p.domain || !verified.Signer.Equal(p.signer) || !verified.Issuer.Equal(p.issuer) || !verified.Root.Equal(p.root) {
		t.Errorf("unexpected result %+v", verified)
	}
	// the root list, then signer, issuer and root by key id
	if z.count() != 4 {
		t.Errorf("%d lookups, want 4", z.count())
	}
	// a second signature by the same signer needs no DNS at all
	must[*opki.Verified](t)(v.Verify(ctx, artifact, p.sign(t), p.domain))
	must[*opki.Verified](t)(v.VerifyReader(ctx, bytes.NewReader(artifact), envelope, p.domain))
	if z.count() != 4 {
		t.Errorf("%d lookups after cached verifications, want 4", z.count())
	}
	snapshot := v.Trust(p.domain)
	if snapshot == nil || snapshot.Authority != p.domain || len(snapshot.Certs) != 3 {
		t.Errorf("unexpected cached snapshot %+v", snapshot)
	}
	if v.Trust(opki.MustParseDomain("example.com")) != nil {
		t.Error("trust for a publisher never seen")
	}

	// a wrong artifact is rejected without asking DNS
	_, err := newVerifier(t, z).Verify(ctx, []byte("something else"), envelope, p.domain)
	wantCode(t, err, opki.CodeDigestMismatch, "wrong artifact")
	if z.count() != 4 {
		t.Error("a digest mismatch caused a lookup")
	}
}

func TestVerifierCacheGrowsWithASecondSigner(t *testing.T) {
	p := newPKI(t, "formae.io", opki.Ed25519)
	secondKey := newKey(t, opki.Ed25519)
	second := must[*opki.Certificate](t)(ca.Signer(p.issuer, p.issuerKey, secondKey.PublicKeyDER(), ca.Params{Name: "ci"}))
	z := newZone()
	z.publish(must[[]opki.TXTRRset](t)(opki.DesiredRecords(p.domain, append(p.certs(), second), 300, 3953))...)
	v := newVerifier(t, z)

	other := must[*opki.Envelope](t)(opki.NewSigner(secondKey).Sign(artifact))
	must[*opki.Verified](t)(v.Verify(ctx, artifact, p.sign(t), p.domain))
	must[*opki.Verified](t)(v.Verify(ctx, artifact, other, p.domain))
	if n := len(v.Trust(p.domain).Certs); n != 4 {
		t.Errorf("cache holds %d certificates, want 4", n)
	}
	before := z.count()
	must[*opki.Verified](t)(v.Verify(ctx, artifact, p.sign(t), p.domain))
	must[*opki.Verified](t)(v.Verify(ctx, artifact, other, p.domain))
	if z.count() != before {
		t.Error("cached chains were looked up again")
	}
}

func TestUnpublishedCertificatesDoNotVerify(t *testing.T) {
	p := newPKI(t, "formae.io", opki.Ed25519)
	for _, cert := range p.certs() {
		z := newZone()
		z.publish(p.records(t, p.domain)...)
		z.remove(opki.CertName(p.domain, cert.KeyID()))
		_, err := newVerifier(t, z).Verify(ctx, artifact, p.sign(t), p.domain)
		wantCode(t, err, opki.CodeCertificateNotFound, string(cert.Role())+" not published")
	}

	// a root that is published but taken off the root list
	other := newPKI(t, "formae.io", opki.Ed25519)
	z := newZone()
	z.publish(p.records(t, p.domain)...)
	z.publish(other.records(t, p.domain)[0])
	_, err := newVerifier(t, z).Verify(ctx, artifact, p.sign(t), p.domain)
	wantCode(t, err, opki.CodeRootNotListed, "root not listed")

	// a domain that publishes nothing
	_, err = newVerifier(t, newZone()).Verify(ctx, artifact, p.sign(t), p.domain)
	wantCode(t, err, opki.CodeNoOpkiRecords, "nothing published")
}

func TestLookupFailuresAreNotRevocations(t *testing.T) {
	p := newPKI(t, "formae.io", opki.Ed25519)
	z := newZone()
	z.publish(p.records(t, p.domain)...)
	z.failing[opki.CertName(p.domain, p.signer.KeyID())] = true
	_, err := newVerifier(t, z).Verify(ctx, artifact, p.sign(t), p.domain)
	wantCode(t, err, opki.CodeLookup, "a lookup that times out")

	z = newZone()
	z.publish(p.records(t, p.domain)...)
	z.unsigned = "formae.io"
	_, err = newVerifier(t, z).Verify(ctx, artifact, p.sign(t), p.domain)
	wantCode(t, err, opki.CodeUnsigned, "an unsigned zone")
}

func TestDelegation(t *testing.T) {
	p := newPKI(t, "formae.io", opki.Ed25519)
	authority := opki.MustParseDomain("formae-io.hosted.platform.engineering")
	z := newZone()
	z.publish(p.records(t, authority)...)
	z.publish(opki.DelegateRecord(p.domain, authority, 300))
	v := newVerifier(t, z)

	// certificates are found under the authority and still name the publisher
	verified := must[*opki.Verified](t)(v.Verify(ctx, artifact, p.sign(t), p.domain))
	if verified.Signer.Domain() != p.domain || v.Trust(p.domain).Authority != authority || z.count() != 5 {
		t.Errorf("unexpected delegated result: authority %s, %d lookups", v.Trust(p.domain).Authority, z.count())
	}
	// the same records do not verify for the authority's own name
	_, err := newVerifier(t, z).Verify(ctx, artifact, p.sign(t), authority)
	wantCode(t, err, opki.CodePublisherMismatch, "the authority as publisher")
	// a host cannot lend one publisher's signers to another
	acme := opki.MustParseDomain("acme.com")
	z.publish(opki.DelegateRecord(acme, authority, 300))
	_, err = newVerifier(t, z).Verify(ctx, artifact, p.sign(t), acme)
	wantCode(t, err, opki.CodePublisherMismatch, "another publisher delegating to the same authority")
	// withdrawing the delegate record ends it
	z.remove("_opki.formae.io")
	_, err = newVerifier(t, z).Verify(ctx, artifact, p.sign(t), p.domain)
	wantCode(t, err, opki.CodeNoOpkiRecords, "delegation withdrawn")
}

func TestDelegationIsOneHopAndFailsClosed(t *testing.T) {
	p := newPKI(t, "formae.io", opki.Ed25519)
	a, b := opki.MustParseDomain("a.example"), opki.MustParseDomain("b.example")

	z := newZone() // the authority delegates again
	z.publish(opki.DelegateRecord(p.domain, a, 300), opki.DelegateRecord(a, b, 300))
	z.publish(p.records(t, b)...)
	_, err := newVerifier(t, z).Verify(ctx, artifact, p.sign(t), p.domain)
	wantCode(t, err, opki.CodeDelegation, "two hops")

	z = newZone() // the authority publishes nothing
	z.publish(opki.DelegateRecord(p.domain, a, 300))
	_, err = newVerifier(t, z).Verify(ctx, artifact, p.sign(t), p.domain)
	wantCode(t, err, opki.CodeDelegation, "empty authority")

	z = newZone() // a delegate record next to the domain's own roots
	own := p.records(t, p.domain)
	own[0].Values = append(own[0].Values, opki.DelegateRecord(p.domain, a, 300).Values[0])
	z.publish(own...)
	_, err = newVerifier(t, z).Verify(ctx, artifact, p.sign(t), p.domain)
	wantCode(t, err, opki.CodeDelegation, "delegate next to roots")
}

func TestVerifyAny(t *testing.T) {
	p, stranger := newPKI(t, "formae.io", opki.Ed25519), newPKI(t, "formae.io", opki.Ed25519)
	z := newZone()
	z.publish(p.records(t, p.domain)...)
	v := newVerifier(t, z)

	good, unknown, broken := p.sign(t), stranger.sign(t), p.sign(t)
	broken.Signature[0] ^= 1

	valid := must[[]*opki.Verified](t)(v.VerifyAny(ctx, artifact, []*opki.Envelope{unknown, good, broken}, p.domain))
	if len(valid) != 1 || !valid[0].Signer.Equal(p.signer) {
		t.Errorf("%d valid signatures, want the one good one", len(valid))
	}

	_, err := v.VerifyAny(ctx, artifact, []*opki.Envelope{unknown, broken}, p.domain)
	var failure *opki.Error
	if !errors.As(err, &failure) || failure.Code != opki.CodeNoValidSignature || len(failure.Failures) != 2 {
		t.Fatalf("unexpected error %v", err)
	}
	wantCode(t, failure.Failures[0], opki.CodeCertificateNotFound, "the unknown signer")
	wantCode(t, failure.Failures[1], opki.CodeBadSignature, "the broken signature")
	_, err = v.VerifyAny(ctx, artifact, nil, p.domain)
	wantCode(t, err, opki.CodeNoValidSignature, "no signatures at all")
}

func TestRefresh(t *testing.T) {
	p := newPKI(t, "formae.io", opki.Ed25519)
	signerName := opki.CertName(p.domain, p.signer.KeyID())
	fresh := func() (*zone, *opki.Verifier, *opki.Envelope) {
		z := newZone()
		z.publish(p.records(t, p.domain)...)
		v := newVerifier(t, z)
		e := p.sign(t)
		must[*opki.Verified](t)(v.Verify(ctx, artifact, e, p.domain))
		return z, v, e
	}

	// renewed: the cache picks up the new certificate
	z, v, envelope := fresh()
	renewed := must[*opki.Certificate](t)(ca.Renew(p.signer, p.issuer, p.issuerKey, p.signer.NotAfter().Add(24*time.Hour)))
	z.publish(must[[]opki.TXTRRset](t)(opki.DesiredRecords(p.domain, []*opki.Certificate{renewed}, 300, 3953))...)
	if got := must[*opki.DomainTrust](t)(v.Refresh(ctx, p.domain)); !got.Cert(p.signer.KeyID()).Equal(renewed) {
		t.Error("refresh did not pick up the renewal")
	}
	must[*opki.Verified](t)(v.Verify(ctx, artifact, envelope, p.domain))

	// revoked while still cached: the cache keeps verifying until it is refreshed
	z.remove(signerName)
	must[*opki.Verified](t)(v.Verify(ctx, artifact, envelope, p.domain))
	if got := must[*opki.DomainTrust](t)(v.Refresh(ctx, p.domain)); got.Cert(p.signer.KeyID()) != nil || len(got.Certs) != 2 {
		t.Errorf("refresh kept a revoked signer: %d certs", len(got.Certs))
	}
	_, err := v.Verify(ctx, artifact, envelope, p.domain)
	wantCode(t, err, opki.CodeCertificateNotFound, "after the revocation was refreshed in")

	// revoking the issuer takes everything beneath it out of the snapshot too
	z, v, _ = fresh()
	z.remove(opki.CertName(p.domain, p.issuer.KeyID()))
	if got := must[*opki.DomainTrust](t)(v.Refresh(ctx, p.domain)); len(got.Certs) != 1 || !got.Certs[0].Equal(p.root) {
		t.Errorf("after revoking the issuer the snapshot holds %d certs", len(got.Certs))
	}

	// a failed lookup fails the refresh and leaves the cache as it was
	z, v, _ = fresh()
	z.failing[signerName] = true
	_, err = v.Refresh(ctx, p.domain)
	wantCode(t, err, opki.CodeLookup, "refresh with a failing lookup")
	if len(v.Trust(p.domain).Certs) != 3 {
		t.Error("a failed refresh changed the cache")
	}

	// with nothing cached, refresh fetches the roots
	z = newZone()
	z.publish(p.records(t, p.domain)...)
	got := must[*opki.DomainTrust](t)(newVerifier(t, z).Refresh(ctx, p.domain))
	if len(got.Certs) != 1 || !got.Certs[0].Equal(p.root) || len(got.Roots) != 1 {
		t.Errorf("unexpected roots-only snapshot %+v", got)
	}
	// the snapshot lives as long as the shortest TTL it was built from
	if got.ExpiresAt.Sub(got.FetchedAt) != 300*time.Second {
		t.Errorf("snapshot lifetime is %v", got.ExpiresAt.Sub(got.FetchedAt))
	}
}

func TestAnExpiredCacheEntryIsResolvedAgain(t *testing.T) {
	p := newPKI(t, "formae.io", opki.Ed25519)
	z := newZone()
	z.publish(p.records(t, p.domain)...)
	clock := time.Now()
	v := newVerifier(t, z, opki.WithClock(func() time.Time { return clock }))

	envelope := p.sign(t)
	must[*opki.Verified](t)(v.Verify(ctx, artifact, envelope, p.domain))
	first := z.count()
	clock = clock.Add(299 * time.Second)
	must[*opki.Verified](t)(v.Verify(ctx, artifact, envelope, p.domain))
	if z.count() != first {
		t.Error("a fresh cache entry was resolved again")
	}
	clock = clock.Add(2 * time.Second) // past the 300-second TTL
	must[*opki.Verified](t)(v.Verify(ctx, artifact, envelope, p.domain))
	if z.count() != 2*first {
		t.Errorf("%d lookups, want %d: an expired entry must be resolved again", z.count(), 2*first)
	}
}

func TestOfflineVerification(t *testing.T) {
	p := newPKI(t, "formae.io", opki.Ed25519)
	z := newZone()
	z.publish(p.records(t, p.domain)...)
	online := newVerifier(t, z)
	envelope := p.sign(t)
	must[*opki.Verified](t)(online.Verify(ctx, artifact, envelope, p.domain))
	snapshot := online.Trust(p.domain)

	// the snapshot survives a round trip through JSON, as a consumer would store it
	stored := must[*opki.DomainTrust](t)(opki.ParseDomainTrust(snapshot.JSON()))
	offline := must[*opki.Verifier](t)(opki.NewVerifier(opki.WithTrust(stored)))
	must[*opki.Verified](t)(offline.Verify(ctx, artifact, envelope, p.domain))

	stranger := newPKI(t, "formae.io", opki.Ed25519)
	_, err := offline.Verify(ctx, artifact, stranger.sign(t), p.domain)
	wantCode(t, err, opki.CodeCertificateNotFound, "a signer not in the snapshot")
	_, err = offline.Verify(ctx, artifact, envelope, opki.MustParseDomain("example.com"))
	wantCode(t, err, opki.CodeOffline, "a publisher with no snapshot")
	_, err = offline.Refresh(ctx, p.domain)
	wantCode(t, err, opki.CodeOffline, "refresh offline")

	// an expired snapshot is an error offline, unless a maximum age is set instead
	old := snapshot.Clone()
	old.FetchedAt = old.FetchedAt.Add(-48 * time.Hour)
	old.ExpiresAt = old.FetchedAt.Add(5 * time.Minute)
	_, err = must[*opki.Verifier](t)(opki.NewVerifier(opki.WithTrust(old))).Verify(ctx, artifact, envelope, p.domain)
	wantCode(t, err, opki.CodeTrustExpired, "expired snapshot")
	lenient := must[*opki.Verifier](t)(opki.NewVerifier(opki.WithTrust(old), opki.WithMaxTrustAge(7*24*time.Hour)))
	must[*opki.Verified](t)(lenient.Verify(ctx, artifact, envelope, p.domain))
	_, err = must[*opki.Verifier](t)(opki.NewVerifier(opki.WithTrust(old), opki.WithMaxTrustAge(24*time.Hour))).Verify(ctx, artifact, envelope, p.domain)
	wantCode(t, err, opki.CodeTrustTooOld, "snapshot older than the maximum age")
}
