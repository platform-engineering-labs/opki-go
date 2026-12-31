package opki_test

// A signer's chain checked for a signature that is kept in another format
// than opki's envelope: VerifyChain, and Certificate.VerifySignature for the
// signature itself.

import (
	"testing"
	"time"

	opki "github.com/platform-engineering-labs/opki-go"
	"github.com/platform-engineering-labs/opki-go/ca"
)

// Certificates start at chainIssued; signatures are made a day later; the
// verifier's clock is a day after that.
var (
	chainIssued = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	chainSigned = time.Date(2026, 6, 2, 0, 0, 0, 0, time.UTC)
	chainNow    = time.Date(2026, 6, 3, 0, 0, 0, 0, time.UTC)
)

type chainPKI struct {
	domain    opki.Domain
	signerKey *opki.PrivateKey
	// root, issuer and signer, in that order
	certs []*opki.Certificate
}

// newChainPKI makes a root, an issuer and a signer for name, the signer's key
// of algorithm.
func newChainPKI(t testing.TB, name string, algorithm opki.Algorithm) *chainPKI {
	t.Helper()
	domain := opki.MustParseDomain(name)
	rootKey, issuerKey := newKey(t, opki.Ed25519), newKey(t, opki.Ed25519)
	signerKey := newKey(t, algorithm)
	p := func(name string) ca.Params { return ca.Params{Name: name, NotBefore: chainIssued} }
	root := must[*opki.Certificate](t)(ca.Root(domain, rootKey, p("root")))
	issuer := must[*opki.Certificate](t)(ca.Issuer(root, rootKey, issuerKey.PublicKeyDER(), p("issuer")))
	signer := must[*opki.Certificate](t)(ca.Signer(issuer, issuerKey, signerKey.PublicKeyDER(), p("images")))
	return &chainPKI{domain: domain, signerKey: signerKey, certs: []*opki.Certificate{root, issuer, signer}}
}

func (p *chainPKI) trust() *opki.DomainTrust {
	return &opki.DomainTrust{
		Domain:    p.domain,
		Authority: p.domain,
		Roots:     []opki.KeyID{p.certs[0].KeyID()},
		Certs:     append([]*opki.Certificate(nil), p.certs...),
		FetchedAt: chainNow,
		ExpiresAt: chainNow.Add(5 * time.Minute),
	}
}

// codeOf is "ok" for no error and the error's code otherwise.
func codeOf(err error) string {
	if err == nil {
		return "ok"
	}
	return string(opki.CodeOf(err))
}

func TestAChainIsVerifiedForAKeyAndATime(t *testing.T) {
	p := newChainPKI(t, "acme.com", opki.ECDSAP256)
	keyID := p.signerKey.KeyID()
	policy := opki.PolicyAt(chainNow)
	verified := must[*opki.Verified](t)(opki.VerifyChain(keyID, chainSigned, p.domain, p.trust(), policy))
	if verified.Publisher != p.domain {
		t.Errorf("publisher is %s, want %s", verified.Publisher, p.domain)
	}
	if !verified.Signer.Equal(p.certs[2]) {
		t.Errorf("signer is %s", verified.Signer)
	}
	if !verified.Issuer.Equal(p.certs[1]) {
		t.Errorf("issuer is %s", verified.Issuer)
	}
	if !verified.Root.Equal(p.certs[0]) {
		t.Errorf("root is %s", verified.Root)
	}
	if !verified.SignedAt.Equal(chainSigned) {
		t.Errorf("signed at %s, want %s", verified.SignedAt, chainSigned)
	}

	// each step that is not the envelope's own refuses as it does for an envelope
	same := func(*opki.DomainTrust) {}
	for _, c := range []struct {
		what      string
		change    func(*opki.DomainTrust)
		at        time.Time
		publisher string
		want      string
	}{
		{"nothing changed", same, chainSigned, "acme.com", "ok"},
		{"another publisher", same, chainSigned, "other.example", "trust-domain-mismatch"},
		{"no signer certificate", func(s *opki.DomainTrust) { s.Certs = s.Certs[:2] }, chainSigned, "acme.com", "certificate-not-found"},
		{"no roots listed", func(s *opki.DomainTrust) { s.Roots = nil }, chainSigned, "acme.com", "root-not-listed"},
		{"signed before the certificates", same, chainIssued.Add(-24 * time.Hour), "acme.com", "not-valid-at-signing"},
		{"signed an hour from now", same, chainNow.Add(time.Hour), "acme.com", "signed-in-future"},
		{"an expired snapshot", func(s *opki.DomainTrust) { s.ExpiresAt = chainNow.Add(-time.Second) }, chainSigned, "acme.com", "trust-expired"},
	} {
		trust := p.trust()
		c.change(trust)
		_, err := opki.VerifyChain(keyID, c.at, opki.MustParseDomain(c.publisher), trust, policy)
		if got := codeOf(err); got != c.want {
			t.Errorf("%s: got %s, want %s", c.what, got, c.want)
		}
	}
	// a key that is an issuer's is not a signer's
	_, err := opki.VerifyChain(p.certs[1].KeyID(), chainSigned, p.domain, p.trust(), policy)
	if got := codeOf(err); got != "wrong-role" {
		t.Errorf("an issuer's key as a signer's: got %s, want wrong-role", got)
	}
	// and a chain of another domain, in a snapshot that says it is this one's
	other := newChainPKI(t, "other.example", opki.ECDSAP256)
	mixed := other.trust()
	mixed.Domain = p.domain
	_, err = opki.VerifyChain(other.signerKey.KeyID(), chainSigned, p.domain, mixed, policy)
	if got := codeOf(err); got != "publisher-mismatch" {
		t.Errorf("another domain's chain: got %s, want publisher-mismatch", got)
	}
}

func TestASignatureOverBytesIsVerifiedUnderACertificate(t *testing.T) {
	for _, algorithm := range []opki.Algorithm{opki.Ed25519, opki.ECDSAP256} {
		t.Run(string(algorithm), func(t *testing.T) {
			p := newChainPKI(t, "acme.com", algorithm)
			signer := p.certs[2]
			signature := must[[]byte](t)(p.signerKey.Sign([]byte("some bytes")))
			if err := signer.VerifySignature([]byte("some bytes"), signature); err != nil {
				t.Fatal(err)
			}
			want := func(err error, what string) {
				t.Helper()
				if got := codeOf(err); got != "bad-signature" {
					t.Errorf("%s: got %s, want bad-signature", what, got)
				}
			}
			want(signer.VerifySignature([]byte("other bytes"), signature), "other bytes")
			changed := append([]byte(nil), signature...)
			changed[10] ^= 1
			want(signer.VerifySignature([]byte("some bytes"), changed), "a changed signature")
			want(signer.VerifySignature([]byte("some bytes"), signature[:63]), "a short signature")
			// under another certificate's key it is no signature
			want(p.certs[1].VerifySignature([]byte("some bytes"), signature), "the issuer's key")
		})
	}
}
