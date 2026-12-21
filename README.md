# opki-go

Public key distribution through DNS, in Go.

A domain runs its own X.509 certificate authority, publishes its certificates in DNSSEC-signed DNS, and
signs artifacts that anyone can verify against them. No outside authority signs the root: what makes a
key trusted for `acme.com` is that `acme.com`'s own signed zone publishes it.

This is the Go implementation of [opki](https://github.com/platform-engineering-labs/opki). It is a
library only; the `opki` command line lives in the Rust repository, along with the design document that
specifies the formats, the DNS records and the verification algorithm. Both implementations pass the same
test vectors and interoperate: either one verifies what the other signs and reads the certificates the
other issues.

```sh
go get github.com/platform-engineering-labs/opki-go
```

## Packages

| Package | Holds |
|---|---|
| `opki` | keys, certificates, signing, verification, `Signer`, `Verifier`, DNS record encoding, publish planning, lookup logic |
| `opki/ca` | creating roots, issuers and signers, from a key or a PKCS #10 request; renewal |
| `opki/resolver` | the DNSSEC-validating resolver |
| `opki/route53` | publishing to Amazon Route 53 |

Only what you import is compiled into your program: a consumer that verifies needs `opki` and
`opki/resolver`, and never builds the AWS SDK.

## Sign

Signing needs only a key. The certificate is in DNS, so there is no certificate and no publisher to pass.

```go
signer, err := opki.NewSignerFromPEM(keyPEM)
if err != nil {
	return err
}
envelope, err := signer.Sign(artifact)
if err != nil {
	return err
}
err = os.WriteFile("app.tar.gz.opki.json", envelope.JSON(), 0o644)
```

A key held in a KMS or HSM works the same way: wrap anything that implements `crypto.Signer` with
`opki.NewPrivateKey`.

## Verify

Verifying needs the artifact, the envelope, and the publisher the artifact should be from.

```go
r, err := resolver.New()
if err != nil {
	return err
}
verifier, err := opki.NewVerifier(opki.WithLookup(r))
if err != nil {
	return err
}

envelope, err := opki.ParseEnvelope(envelopeJSON)
if err != nil {
	return err
}
verified, err := verifier.Verify(ctx, artifact, envelope, opki.MustParseDomain("acme.com"))
if err != nil {
	return err // errors.Is(err, opki.CodeCertificateNotFound), opki.CodeBadSignature, ...
}
fmt.Printf("signed by %q at %s\n", verified.Signer.Name(), verified.SignedAt)
```

A `Verifier` caches what it looks up and is safe for concurrent use, so keep one and share it. It can also:

- verify several signatures over one artifact and return the valid ones (`VerifyAny`);
- hand out what it has cached for a publisher (`Trust`), to store and later seed a verifier with
  (`opki.WithTrust`);
- run offline: without `WithLookup` it never touches the network and uses only seeded snapshots;
- look everything up again on demand (`Refresh`), which is how a revocation reaches a stored snapshot.

Verification proves that a signer certified for the publisher signed these bytes. Whether that publisher
is one you should accept is your decision: compare it with what you expected before trusting the result.

## Errors

Every failure is an `*opki.Error` with a stable `Code`, the same codes the Rust implementation and the
test vectors use.

```go
switch {
case errors.Is(err, opki.CodeCertificateNotFound):
	// the signer is not published: unknown, or revoked
case errors.Is(err, opki.CodeLookup), errors.Is(err, opki.CodeBogus):
	// DNS could not be validated: not a verdict on the signature
}
```

## DNS and DNSSEC

`opki/resolver` validates DNSSEC itself, from the IANA root trust anchors down, including proofs that a
record does not exist (NSEC and NSEC3). It does not trust a resolver's word that an answer was validated;
the resolvers it queries only carry the data.

It uses the system's resolvers if they pass DNSSEC data through, which it checks once, and public ones
(`1.1.1.1`, `8.8.8.8`) otherwise. A lookup that fails through one is retried through the other. Because
the fallback makes lookup names visible to those providers, it can be replaced (`resolver.WithFallback`),
turned off (`resolver.WithoutFallback`), or bypassed with resolvers you choose (`resolver.WithUpstreams`).

Two things it deliberately does not do: follow CNAMEs, and accept answers synthesised from a wildcard.
opki's record names are never either, and refusing both keeps the validator small.

## Author and publish

```go
domain := opki.MustParseDomain("acme.com")

rootKey, _ := opki.GenerateKey(opki.Ed25519)
root, err := ca.Root(domain, rootKey, ca.Params{Name: "root"})

issuerKey, _ := opki.GenerateKey(opki.Ed25519)
issuer, err := ca.Issuer(root, rootKey, issuerKey.PublicKeyDER(), ca.Params{Name: "issuer-2027"})

// a signer for a key someone else holds: only their request travels
request, err := ca.ParseRequestPEM(requestPEM)
signer, err := ca.SignerFromRequest(issuer, issuerKey, request, ca.Params{})

// make the zone match: upserts for what is new, deletes for what was withdrawn
backend, err := route53.NewFromEnvironment(ctx)
desired, err := opki.DesiredRecords(domain, []*opki.Certificate{root, issuer, signer}, 300, backend.MaxValueLen())
changes, err := opki.Plan(ctx, backend, domain, desired)
err = backend.Apply(ctx, changes)
```

Revoking a certificate is leaving it out of `DesiredRecords`: the plan then deletes its record.

## Repositories and file signatures

A domain can also say where its repositories are, and publish signatures over files that carry none
of their own: a program fetched by a setup script, for one. Both are looked up with DNSSEC like the
certificates, and follow a domain's delegation.

```go
// where is acme.com/tools?
repos, err := resolver.ResolveRepos(ctx, domain)
for _, repo := range repos.Records {
	fmt.Println(repo.Name, repo.URI)
}

// the builds acme.com publishes for the file called "ops"
builds, err := resolver.ResolveSigned(ctx, domain, "ops")
for _, build := range builds.Records {
	if build.Tags["os"] != "linux" || build.Tags["arch"] != "arm64" {
		continue
	}
	// build.URI is where it is; build.Envelope verifies like any other
	verified, err := verifier.VerifyDigest(ctx, opki.DigestOf(file), build.Envelope, domain)
}
```

The URI of a repository and the tags of a build mean nothing to opki: they are for whoever uses
them. The signature covers the file, not the record, so the location and the tags are to be trusted
as far as the zone they were read from.

To publish them, add `RepoRecords` and `SignedRecords` to what `Plan` is given. Leaving a build out
withdraws it.

## Development

```sh
go test ./...
```

Three kinds of test need more than that:

```sh
# against real DNS
OPKI_LIVE=1 go test ./resolver/

# publishes to the Route 53 test zone, verifies through DNS, revokes, cleans up
OPKI_LIVE=1 AWS_PROFILE=<profile> go test ./route53/

# both directions against the Rust command line
OPKI_RS_BIN=../opki/target/debug/opki go test -run TestRustInterop .
```

`testdata/vectors` is copied from the Rust repository, which generates it. Update it from there when the
cases change. The Interop workflow fails if the two copies differ, and runs the interop test against a
freshly built Rust binary on every push and every night.

## License

Apache License 2.0. See [LICENSE](LICENSE).
