package route53

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	opki "github.com/platform-engineering-labs/opki-go"
	"github.com/platform-engineering-labs/opki-go/ca"
	"github.com/platform-engineering-labs/opki-go/resolver"
)

var _ opki.TXTBackend = (*Backend)(nil)

func TestQuotingRoundTrips(t *testing.T) {
	long := "v=opki1; k=cert; p=1/1; c=" + strings.Repeat("A", 600)
	for _, value := range []string{"", "short", `with "quotes" and \ backslash`, "café", long} {
		if got := unquote(opki.TXTPresentation(value)); got != value {
			t.Errorf("round trip of %q gave %q", value, got)
		}
	}
	if plainName("_opki.Formae.IO.") != "_opki.formae.io" || plainName(`\052.formae.io.`) != "*.formae.io" {
		t.Error("names are not normalised")
	}
	if got := len(opki.TXTPresentation(strings.Repeat("A", maxValueLen))); got != 4000 {
		t.Errorf("a full value is %d characters as submitted, want exactly Route 53's 4000", got)
	}
}

// TestLivePublishVerifyRevoke publishes a real hierarchy to Route 53, verifies
// through real DNSSEC, revokes, and sees the revocation. It runs only when
// OPKI_LIVE is set and needs AWS credentials that can write the test zone:
//
//	OPKI_LIVE=1 AWS_PROFILE=dev go test -run TestLive ./route53/
func TestLivePublishVerifyRevoke(t *testing.T) {
	if os.Getenv("OPKI_LIVE") == "" {
		t.Skip("OPKI_LIVE is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	backend, err := NewFromEnvironment(ctx)
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// names nobody has asked a resolver about before, so nothing is cached anywhere
	const zone = "test.opki.platform.engineering"
	stamp := time.Now().UnixNano() & 0xffffffffffff
	publisher := opki.MustParseDomain(fmt.Sprintf("gopub-%x.%s", stamp, zone))
	authority := opki.MustParseDomain(fmt.Sprintf("gohost-%x.%s", stamp, zone))
	artifact := []byte("released bytes\n")

	// an RSA root, a P-256 issuer and an Ed25519 signer: the largest records and every algorithm
	rootKey, err := opki.GenerateKey(opki.RSASHA256)
	must(err)
	issuerKey, err := opki.GenerateKey(opki.ECDSAP256)
	must(err)
	signerKey, err := opki.GenerateKey(opki.Ed25519)
	must(err)
	root, err := ca.Root(publisher, rootKey, ca.Params{Name: "root"})
	must(err)
	issuer, err := ca.Issuer(root, rootKey, issuerKey.PublicKeyDER(), ca.Params{Name: "issuer"})
	must(err)
	signer, err := ca.Signer(issuer, issuerKey, signerKey.PublicKeyDER(), ca.Params{Name: "release"})
	must(err)
	envelope, err := opki.NewSigner(signerKey).Sign(artifact)
	must(err)

	cleanup := func() {
		left, err := opki.Plan(ctx, backend, authority, nil)
		if err == nil {
			err = backend.Apply(ctx, append(left, opki.DeleteChange(opki.OpkiName(publisher))))
		}
		if err != nil {
			t.Errorf("cleanup: %v", err)
		}
	}
	defer cleanup()

	// hosted: certificates under the authority, one delegate record at the publisher
	certs := []*opki.Certificate{root, issuer, signer}
	desired, err := opki.DesiredRecords(authority, certs, 5, backend.MaxValueLen())
	must(err)
	changes, err := opki.Plan(ctx, backend, authority, desired)
	must(err)
	if len(changes) != 4 {
		t.Fatalf("first publish: %d changes", len(changes))
	}
	must(backend.Apply(ctx, append(changes, opki.UpsertChange(opki.DelegateRecord(publisher, authority, 5)))))
	if again, err := opki.Plan(ctx, backend, authority, desired); err != nil || len(again) != 0 {
		t.Errorf("the zone does not match what was published: %d changes, %v", len(again), err)
	}

	// verified through real DNS, validated locally, following the delegation
	verifier := func() *opki.Verifier {
		r, err := resolver.New()
		must(err)
		v, err := opki.NewVerifier(opki.WithLookup(r))
		must(err)
		return v
	}
	verified, err := verifier().Verify(ctx, artifact, envelope, publisher)
	must(err)
	if !verified.Signer.Equal(signer) || !verified.Root.Equal(root) {
		t.Errorf("verified against unexpected certificates: %v", verified.Signer)
	}
	if _, err := verifier().Verify(ctx, artifact, envelope, authority); !errors.Is(err, opki.CodePublisherMismatch) {
		t.Errorf("verifying for the authority's own name: %v", err)
	}

	// revoke the signer: the plan deletes exactly its record
	desired, err = opki.DesiredRecords(authority, certs[:2], 5, backend.MaxValueLen())
	must(err)
	changes, err = opki.Plan(ctx, backend, authority, desired)
	must(err)
	if len(changes) != 1 || !changes[0].IsDelete() || changes[0].Name != opki.CertName(authority, signer.KeyID()) {
		t.Fatalf("unexpected revocation plan: %+v", changes)
	}
	must(backend.Apply(ctx, changes))

	// once the old answer's five-second TTL has run out, the signature no longer verifies
	var last error
	for range 12 {
		time.Sleep(5 * time.Second)
		if _, last = verifier().Verify(ctx, artifact, envelope, publisher); last != nil {
			break
		}
	}
	if !errors.Is(last, opki.CodeCertificateNotFound) {
		t.Errorf("after revocation: %v", last)
	}
}
