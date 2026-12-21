// Package opki distributes public keys through DNS.
//
// A domain runs its own X.509 certificate authority, publishes its
// certificates in DNSSEC-signed DNS, and signs artifacts that anyone can
// verify against them. No outside authority signs the root: what makes a key
// trusted for a domain is that the domain's own signed zone publishes it.
//
// This is the Go implementation. The formats, the DNS records and the
// verification algorithm are specified in the Rust implementation's design
// document, and both implementations pass the same test vectors
// (testdata/vectors).
//
// # Signing
//
// Signing needs only a key:
//
//	signer, err := opki.NewSignerFromPEM(keyPEM)
//	envelope, err := signer.Sign(artifact)
//	os.WriteFile("app.tar.gz.opki.json", envelope.JSON(), 0o644)
//
// # Verifying
//
// Verifying needs the artifact, the envelope and the publisher the artifact
// should be from. The resolver package looks the publisher up in DNS and
// validates DNSSEC itself:
//
//	r, err := resolver.New()
//	verifier, err := opki.NewVerifier(opki.WithLookup(r))
//	verified, err := verifier.Verify(ctx, artifact, envelope, opki.MustParseDomain("acme.com"))
//
// A Verifier caches what it looks up, so keep one and share it. Verification
// proves that a signer certified for the publisher signed these bytes. Whether
// that publisher is one to accept is the caller's decision.
//
// Without WithLookup a Verifier is offline and verifies against snapshots
// given with WithTrust, such as one saved earlier from Verifier.Trust.
//
// # Layers
//
// Signer and Verifier are the high-level API. Beneath them, SignDigest and
// VerifyDigest are pure functions with no clock and no I/O; DesiredRecords,
// ParsePublished, ParseCert and Plan handle the DNS records; and ResolveRoots,
// ResolveChain and Refresh are the lookup logic, generic over anything that
// implements Lookup.
//
// A domain can say two more things in DNS, beside its trust and not part of
// it: where its repositories are (Repo, RepoRecords, ParseRepos, ResolveRepos)
// and signatures over the builds of a file that carries none of its own
// (Signed, SignedRecords, ParseSigned, ResolveSigned). A lookup returns a
// Found with its own expiry.
//
// The subpackages are ca (authoring certificates), resolver (the
// DNSSEC-validating resolver) and route53 (publishing to Amazon Route 53).
//
// # Errors
//
// Every failure is an *Error carrying a stable Code, shared with other
// implementations:
//
//	if errors.Is(err, opki.CodeCertificateNotFound) { ... }
package opki
