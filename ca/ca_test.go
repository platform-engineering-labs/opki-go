package ca_test

import (
	"bytes"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"

	opki "github.com/platform-engineering-labs/opki-go"
	"github.com/platform-engineering-labs/opki-go/ca"
)

var algorithms = []opki.Algorithm{opki.Ed25519, opki.ECDSAP256, opki.RSASHA256}

func newKey(t testing.TB, alg opki.Algorithm) *opki.PrivateKey {
	t.Helper()
	var key *opki.PrivateKey
	var err error
	if alg == opki.RSASHA256 {
		key, err = opki.GenerateRSAKey(2048) // keeps the tests fast
	} else {
		key, err = opki.GenerateKey(alg)
	}
	if err != nil {
		t.Fatal(err)
	}
	return key
}

type pki struct {
	rootKey, issuerKey, signerKey *opki.PrivateKey
	root, issuer, signer          *opki.Certificate
}

var domain = opki.MustParseDomain("formae.io")

func newPKI(t testing.TB, alg opki.Algorithm) pki {
	t.Helper()
	p := pki{rootKey: newKey(t, alg), issuerKey: newKey(t, alg), signerKey: newKey(t, alg)}
	var err error
	if p.root, err = ca.Root(domain, p.rootKey, ca.Params{Name: "root"}); err != nil {
		t.Fatal(err)
	}
	if p.issuer, err = ca.Issuer(p.root, p.rootKey, p.issuerKey.PublicKeyDER(), ca.Params{Name: "issuer"}); err != nil {
		t.Fatal(err)
	}
	if p.signer, err = ca.Signer(p.issuer, p.issuerKey, p.signerKey.PublicKeyDER(), ca.Params{Name: "release"}); err != nil {
		t.Fatal(err)
	}
	return p
}

func wantCode(t *testing.T, err error, code opki.Code, what string) {
	t.Helper()
	if !errors.Is(err, code) {
		t.Errorf("%s: got %v, want code %s", what, err, code)
	}
}

func TestHierarchyMatchesTheProfile(t *testing.T) {
	for _, alg := range algorithms {
		t.Run(string(alg), func(t *testing.T) {
			p := newPKI(t, alg)
			for _, c := range []struct {
				cert *opki.Certificate
				key  *opki.PrivateKey
				role opki.Role
				name string
				days int
			}{
				{p.root, p.rootKey, opki.RoleRoot, "root", 3650},
				{p.issuer, p.issuerKey, opki.RoleIssuer, "issuer", 730},
				{p.signer, p.signerKey, opki.RoleSigner, "release", 365},
			} {
				if c.cert.Role() != c.role || c.cert.Name() != c.name || c.cert.Domain() != domain || c.cert.Algorithm() != alg {
					t.Errorf("%s: unexpected identity: %v", c.role, c.cert)
				}
				if c.cert.KeyID() != c.key.KeyID() || !c.cert.MatchesKey(c.key) {
					t.Errorf("%s: certificate is not for its key", c.role)
				}
				if got := c.cert.NotAfter().Sub(c.cert.NotBefore()); got != time.Duration(c.days)*24*time.Hour {
					t.Errorf("%s: validity %v", c.role, got)
				}
				if len(c.cert.Serial()) != 16 {
					t.Errorf("%s: serial is %d bytes", c.role, len(c.cert.Serial()))
				}
			}
			if p.root.MatchesKey(p.issuerKey) {
				t.Error("a root must not match another key")
			}
			// the key identifiers are what link the chain
			if p.root.IssuerKeyID() != p.root.KeyID() || p.issuer.IssuerKeyID() != p.root.KeyID() || p.signer.IssuerKeyID() != p.issuer.KeyID() {
				t.Error("key identifiers do not link the chain")
			}
			for _, link := range [][2]*opki.Certificate{{p.root, p.root}, {p.issuer, p.root}, {p.signer, p.issuer}} {
				if err := link[0].VerifyIssuedBy(link[1]); err != nil {
					t.Error(err)
				}
			}

			// the standard library path-validates it too, for code signing and for this domain only
			roots, inter := x509.NewCertPool(), x509.NewCertPool()
			roots.AddCert(p.root.X509())
			inter.AddCert(p.issuer.X509())
			opts := x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: "formae.io", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
			if _, err := p.signer.X509().Verify(opts); err != nil {
				t.Errorf("crypto/x509 rejects the chain: %v", err)
			}
			opts.DNSName = "evil.example"
			if _, err := p.signer.X509().Verify(opts); err == nil {
				t.Error("crypto/x509 accepts the chain for another domain")
			}
		})
	}
}

func TestChainLinksAreChecked(t *testing.T) {
	a, b := newPKI(t, opki.Ed25519), newPKI(t, opki.Ed25519)
	wantCode(t, a.signer.VerifyIssuedBy(a.root), opki.CodeChain, "signer directly under root")
	wantCode(t, a.signer.VerifyIssuedBy(b.issuer), opki.CodeChain, "someone else's issuer")
	wantCode(t, a.issuer.VerifyIssuedBy(b.root), opki.CodeChain, "someone else's root")
	wantCode(t, a.root.VerifyIssuedBy(b.root), opki.CodeChain, "root under another root")
	wantCode(t, a.issuer.VerifyIssuedBy(a.issuer), opki.CodeChain, "issuer under itself")
}

func TestChainsMayMixAlgorithms(t *testing.T) {
	rk, ik, sk := newKey(t, opki.RSASHA256), newKey(t, opki.ECDSAP256), newKey(t, opki.Ed25519)
	root, err := ca.Root(domain, rk, ca.Params{Name: "root"})
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := ca.Issuer(root, rk, ik.PublicKeyDER(), ca.Params{Name: "issuer"})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ca.Signer(issuer, ik, sk.PublicKeyDER(), ca.Params{Name: "s"})
	if err != nil {
		t.Fatal(err)
	}
	if root.Algorithm() != opki.RSASHA256 || issuer.Algorithm() != opki.ECDSAP256 || signer.Algorithm() != opki.Ed25519 {
		t.Error("unexpected algorithms")
	}
}

func TestEncodingsRoundTrip(t *testing.T) {
	p := newPKI(t, opki.Ed25519)
	pemText := p.signer.PEM()
	if !bytes.HasPrefix(pemText, []byte("-----BEGIN CERTIFICATE-----\n")) {
		t.Errorf("unexpected PEM: %s", pemText)
	}
	fromPEM, err := opki.ParseCertificatePEM(pemText)
	if err != nil || !fromPEM.Equal(p.signer) {
		t.Errorf("PEM round trip: %v", err)
	}
	fromDER, err := opki.ParseCertificate(p.signer.DER())
	if err != nil || !fromDER.Equal(p.signer) {
		t.Errorf("DER round trip: %v", err)
	}
	keyPEM, _ := p.signerKey.MarshalPEM()
	if _, err := opki.ParseCertificatePEM(keyPEM); err == nil {
		t.Error("a key parsed as a certificate")
	}
	if _, err := opki.ParseCertificate(append(p.signer.DER(), 0)); err == nil {
		t.Error("trailing data was accepted")
	}
}

func TestAuthoringRefusesWrongInputs(t *testing.T) {
	p := newPKI(t, opki.Ed25519)
	other := newKey(t, opki.Ed25519)
	spki := other.PublicKeyDER()
	named := ca.Params{Name: "x"}

	_, err := ca.Issuer(p.root, p.issuerKey, spki, named)
	wantCode(t, err, opki.CodeKeyMismatch, "issuer signed with a key that is not the root's")
	_, err = ca.Signer(p.issuer, p.rootKey, spki, named)
	wantCode(t, err, opki.CodeKeyMismatch, "signer signed with a key that is not the issuer's")
	_, err = ca.Issuer(p.issuer, p.issuerKey, spki, named)
	wantCode(t, err, opki.CodeWrongRole, "issuer under an issuer")
	_, err = ca.Signer(p.root, p.rootKey, spki, named)
	wantCode(t, err, opki.CodeWrongRole, "signer under a root")
	_, err = ca.Signer(p.signer, p.signerKey, spki, named)
	wantCode(t, err, opki.CodeWrongRole, "signer under a signer")
	_, err = ca.Issuer(p.root, p.rootKey, p.rootKey.PublicKeyDER(), named)
	wantCode(t, err, opki.CodeIssue, "the parent's own key as the subject")

	for _, name := range []string{"", strings.Repeat("a", 65), "a\nb", " padded "} {
		_, err = ca.Root(domain, other, ca.Params{Name: name})
		wantCode(t, err, opki.CodeInvalidName, "name "+name)
	}
	_, err = ca.Issuer(p.root, p.rootKey, []byte("junk"), named)
	wantCode(t, err, opki.CodeInvalidPublicKey, "a public key that is not one")
	_, err = ca.Root(domain, other, ca.Params{Name: "r", Validity: -time.Hour})
	wantCode(t, err, opki.CodeIssue, "negative validity")
}

func TestChosenValidityWindow(t *testing.T) {
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	root, err := ca.Root(domain, newKey(t, opki.Ed25519), ca.Params{Name: "r", NotBefore: start, Validity: 30 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	end := start.Add(30 * 24 * time.Hour)
	if !root.NotBefore().Equal(start) || !root.NotAfter().Equal(end) {
		t.Errorf("window is %v to %v", root.NotBefore(), root.NotAfter())
	}
	if !root.IsValidAt(start) || !root.IsValidAt(end) || root.IsValidAt(start.Add(-time.Second)) || root.IsValidAt(end.Add(time.Second)) {
		t.Error("IsValidAt disagrees with the window")
	}
}

func TestRequests(t *testing.T) {
	for _, alg := range algorithms {
		t.Run(string(alg), func(t *testing.T) {
			p := newPKI(t, alg)
			holder := newKey(t, alg)

			req, err := ca.NewRequest(holder, "ci@platform.engineering")
			if err != nil {
				t.Fatal(err)
			}
			if req.Name() != "ci@platform.engineering" || !bytes.Equal(req.PublicKeyDER(), holder.PublicKeyDER()) {
				t.Error("the request does not carry the name and key")
			}
			req, err = ca.ParseRequestPEM(req.PEM())
			if err != nil {
				t.Fatal(err)
			}

			// the issuing side needs only the request; the name defaults to the one asked for
			signer, err := ca.SignerFromRequest(p.issuer, p.issuerKey, req, ca.Params{})
			if err != nil {
				t.Fatal(err)
			}
			if signer.Name() != "ci@platform.engineering" || !signer.MatchesKey(holder) {
				t.Errorf("unexpected signer %v", signer)
			}
			// and may override it
			renamed, err := ca.SignerFromRequest(p.issuer, p.issuerKey, req, ca.Params{Name: "ci"})
			if err != nil || renamed.Name() != "ci" {
				t.Errorf("override: %v", err)
			}
			// an issuer under a root works the same way
			issuer, err := ca.IssuerFromRequest(p.root, p.rootKey, req, ca.Params{})
			if err != nil || issuer.Role() != opki.RoleIssuer {
				t.Errorf("issuer from request: %v", err)
			}
		})
	}
}

func TestTamperedRequestIsRejected(t *testing.T) {
	req, err := ca.NewRequest(newKey(t, opki.Ed25519), "release")
	if err != nil {
		t.Fatal(err)
	}
	der := req.DER()
	// flip a bit in the name: the self-signature no longer covers it
	at := bytes.Index(der, []byte("release"))
	der[at] ^= 0x01
	_, err = ca.ParseRequest(der)
	wantCode(t, err, opki.CodeRequest, "tampered request")
	_, err = ca.ParseRequestPEM([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))
	wantCode(t, err, opki.CodePEM, "wrong PEM block")
}

func TestRenewalKeepsKeyNameAndStart(t *testing.T) {
	for _, alg := range algorithms {
		t.Run(string(alg), func(t *testing.T) {
			p := newPKI(t, alg)
			later := p.signer.NotAfter().Add(365 * 24 * time.Hour)

			renewed, err := ca.Renew(p.signer, p.issuer, p.issuerKey, later)
			if err != nil {
				t.Fatal(err)
			}
			if renewed.KeyID() != p.signer.KeyID() || renewed.Name() != p.signer.Name() ||
				!renewed.NotBefore().Equal(p.signer.NotBefore()) || !renewed.NotAfter().Equal(later) ||
				bytes.Equal(renewed.Serial(), p.signer.Serial()) {
				t.Errorf("unexpected renewal %v", renewed)
			}

			issuer, err := ca.Renew(p.issuer, p.root, p.rootKey, p.issuer.NotAfter().Add(24*time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			// children of a renewed certificate carry on verifying
			if err := p.signer.VerifyIssuedBy(issuer); err != nil {
				t.Error(err)
			}
			root, err := ca.Renew(p.root, p.root, p.rootKey, p.root.NotAfter().Add(24*time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			if root.KeyID() != p.root.KeyID() || root.Role() != opki.RoleRoot {
				t.Errorf("unexpected root renewal %v", root)
			}
			if err := p.issuer.VerifyIssuedBy(root); err != nil {
				t.Error(err)
			}

			_, err = ca.Renew(p.signer, p.issuer, p.issuerKey, p.signer.NotAfter())
			wantCode(t, err, opki.CodeIssue, "not later")
			_, err = ca.Renew(p.signer, p.root, p.rootKey, later)
			wantCode(t, err, opki.CodeChain, "wrong parent")
			_, err = ca.Renew(p.signer, p.issuer, p.signerKey, later)
			wantCode(t, err, opki.CodeKeyMismatch, "wrong key")
		})
	}
}
