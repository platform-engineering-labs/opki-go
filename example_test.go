package opki_test

import (
	"context"
	"errors"
	"fmt"
	"os"

	opki "github.com/platform-engineering-labs/opki-go"
	"github.com/platform-engineering-labs/opki-go/ca"
	"github.com/platform-engineering-labs/opki-go/resolver"
	"github.com/platform-engineering-labs/opki-go/route53"
)

// These examples are compiled, not run: they need keys, DNS and AWS.

func ExampleSigner() {
	keyPEM, _ := os.ReadFile("release.key.pem")
	artifact, _ := os.ReadFile("app.tar.gz")

	signer, err := opki.NewSignerFromPEM(keyPEM)
	if err != nil {
		panic(err)
	}
	envelope, err := signer.Sign(artifact)
	if err != nil {
		panic(err)
	}
	_ = os.WriteFile("app.tar.gz.opki.json", envelope.JSON(), 0o644)
}

func ExampleVerifier() {
	ctx := context.Background()
	artifact, _ := os.ReadFile("app.tar.gz")
	envelopeJSON, _ := os.ReadFile("app.tar.gz.opki.json")

	r, err := resolver.New()
	if err != nil {
		panic(err)
	}
	verifier, err := opki.NewVerifier(opki.WithLookup(r))
	if err != nil {
		panic(err)
	}
	envelope, err := opki.ParseEnvelope(envelopeJSON)
	if err != nil {
		panic(err)
	}
	verified, err := verifier.Verify(ctx, artifact, envelope, opki.MustParseDomain("acme.com"))
	switch {
	case errors.Is(err, opki.CodeCertificateNotFound):
		fmt.Println("the signer is not published: unknown, or revoked")
	case errors.Is(err, opki.CodeLookup), errors.Is(err, opki.CodeBogus):
		fmt.Println("DNS could not be validated: not a verdict on the signature")
	case err != nil:
		fmt.Println("rejected:", err)
	default:
		fmt.Printf("signed by %q at %s\n", verified.Signer.Name(), verified.SignedAt)
	}
}

func ExamplePlan() {
	ctx := context.Background()
	requestPEM, _ := os.ReadFile("ci.csr.pem")
	domain := opki.MustParseDomain("acme.com")

	rootKey, _ := opki.GenerateKey(opki.Ed25519)
	root, _ := ca.Root(domain, rootKey, ca.Params{Name: "root"})
	issuerKey, _ := opki.GenerateKey(opki.Ed25519)
	issuer, _ := ca.Issuer(root, rootKey, issuerKey.PublicKeyDER(), ca.Params{Name: "issuer-2027"})

	// a signer for a key someone else holds: only their request travels
	request, _ := ca.ParseRequestPEM(requestPEM)
	signer, _ := ca.SignerFromRequest(issuer, issuerKey, request, ca.Params{})

	// make the zone match: upserts for what is new, deletes for what was withdrawn
	backend, err := route53.NewFromEnvironment(ctx)
	if err != nil {
		panic(err)
	}
	desired, _ := opki.DesiredRecords(domain, []*opki.Certificate{root, issuer, signer}, 300, backend.MaxValueLen())
	changes, err := opki.Plan(ctx, backend, domain, desired)
	if err != nil {
		panic(err)
	}
	if err := backend.Apply(ctx, changes); err != nil {
		panic(err)
	}
}
