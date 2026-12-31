# Changelog

Notable changes to opki-go, newest first. Versions follow [semantic versioning](https://semver.org);
while the version is 0.x, a minor release may change the API.

## v0.7.0 - 2026-12-31

Follows opki's unreleased additions to its library. Adds to the API; nothing that existed changes.

Added, for a signature that is kept in a format other than opki's envelope:

- **`VerifyChain`** checks that a key is that of a signer certified for a publisher when it
  signed: the steps of the verification algorithm that find the chain in a snapshot, check
  it and check the times, without the envelope's own. `VerifyDigest` does as it did.
- **`Certificate.VerifySignature`** checks a signature over bytes under a certificate's
  key, in the encoding `PrivateKey.Sign` gives.

## v0.6.0 - 2026-12-31

No change to the library. opki's command line is laid out for a person at a terminal, and the
two keep one version.

## v0.5.0 - 2026-12-30

**The version is opki's from here on:** the two are released with one number, which is the same
formats and rules in both, held to the same test vectors. There is no v0.3 or v0.4: they were
passed over to bring the two into step.

Follows opki v0.5.0, whose library has had one change since v0.2.0: signatures and repositories
are published apart from a PKI (opki v0.3.0). Adds to the API; nothing that existed changes.

- `PlanSigned` works out what publishes the builds that were just signed at a name, with nothing
  else touched: a build at a URI takes the place of the one that was there.
- `PlanWithdrawn` works out what withdraws the builds at given URIs.
- `PlanRepos` works out what adds repositories to a domain's records, and removes those of given
  names.
- `OnlyCertificates` takes the signature and repository records out of what `Plan` gives, so that
  making a zone match a PKI neither writes nor deletes them.

opki's later releases changed its command and its `opki.pkl`, which this library has no
counterpart of: the TTLs it publishes with by default are the command's, and a TTL is given to
each function here.

## v0.2.0 - 2026-12-21

Follows the formats and rules of opki v0.2.0. Adds to the API; nothing that existed changes.

- Repository records: a domain says where its repositories are. `Repo`, `RepoRecords`, `ParseRepos`
  and `ResolveRepos`.
- Signature records: a domain publishes signatures over the builds of a named file, with where each
  build is and any other tags to pick one by. `Signed`, `SignedRecords`, `ParseSigned` and
  `ResolveSigned`.
- Both follow a domain's delegation and are published and pruned by `Plan` with the certificates.
  Neither is part of a `DomainTrust`: a lookup returns a `Found` with its own expiry.
- `resolver.Resolver` has `ResolveRepos` and `ResolveSigned`.

## v0.1.2 - 2026-12-21

Follows the formats and rules of opki v0.1.2, which are those of v0.1.0.

- `(*Error).ErrorCode()` returns the code as a string. It is the method the shared tooling in
  [pelz-go](https://github.com/platform-engineering-labs/pelz-go) reads a code through.
- The vector tests use the harness from pelz-go. The vectors are unchanged. This adds pelz-go to
  `go.mod`; nothing outside the tests imports it.

## v0.1.1 - 2026-12-19

No change to the library.

- The Rust implementation's repository is now `platform-engineering-labs/opki` (it was `opki-rs`);
  the documentation and the interop workflow follow it.
- This changelog.

## v0.1.0 - 2026-12-15

The first release: the Go implementation of [opki](https://github.com/platform-engineering-labs/opki),
as a library. It follows the formats and rules of opki v0.1.0, passes the same test vectors, and
interoperates with it in both directions.

- `opki`: keys and signatures in `ed25519`, `ecdsa-p256` and `rsa-sha256`; certificates checked against
  the opki profile; signature envelopes; `Signer` and `Verifier` with `SignDigest` and `VerifyDigest`
  beneath them; trust snapshots, `VerifyAny` and `Refresh`; DNS record encoding and parsing, including
  delegation; publish planning.
- `opki/ca`: creating roots, issuers and signers, from a key or a PKCS #10 request, and renewing them.
- `opki/resolver`: a resolver that validates DNSSEC itself, from the root trust anchors down, including
  NSEC and NSEC3 proofs of absence, using the system's resolvers with public ones as a fallback.
- `opki/route53`: publishing to Amazon Route 53.
- Keys are any `crypto.Signer`, so a key in a KMS or HSM is used like one in memory.
- Errors carry the stable codes shared with the Rust implementation.

There is no command line in this repository; use the `opki` binary from the opki repository.
