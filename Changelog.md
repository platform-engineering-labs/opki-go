# Changelog

Notable changes to opki-go, newest first. Versions follow [semantic versioning](https://semver.org);
while the version is 0.x, a minor release may change the API.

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
