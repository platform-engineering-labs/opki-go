package opki

import (
	"errors"
	"fmt"
)

// Code is a stable, machine-readable name for a kind of failure. Messages are
// for people and may change; codes are what the test vectors and other
// implementations are held to.
type Code string

// The codes shared with every other implementation of opki.
const (
	CodeInvalidDomain       Code = "invalid-domain"
	CodeInvalidKeyID        Code = "invalid-key-id"
	CodeInvalidDigest       Code = "invalid-digest"
	CodeUnknownAlgorithm    Code = "unknown-algorithm"
	CodeRSAKeySize          Code = "rsa-key-size"
	CodeInvalidKey          Code = "invalid-key"
	CodeKeyGeneration       Code = "key-generation"
	CodeSigning             Code = "signing"
	CodeSignatureEncoding   Code = "signature-encoding"
	CodePEM                 Code = "pem"
	CodeInvalidPublicKey    Code = "invalid-public-key"
	CodeCertificate         Code = "certificate"
	CodeProfile             Code = "profile"
	CodeChain               Code = "chain"
	CodeInvalidName         Code = "invalid-name"
	CodeKeyMismatch         Code = "key-mismatch"
	CodeWrongRole           Code = "wrong-role"
	CodeRequest             Code = "request"
	CodeIssue               Code = "issue"
	CodeEnvelope            Code = "envelope"
	CodeUnsupportedVersion  Code = "unsupported-version"
	CodeDigestMismatch      Code = "digest-mismatch"
	CodeTrustDomainMismatch Code = "trust-domain-mismatch"
	CodeCertificateNotFound Code = "certificate-not-found"
	CodeRootNotListed       Code = "root-not-listed"
	CodePublisherMismatch   Code = "publisher-mismatch"
	CodeAlgorithmMismatch   Code = "algorithm-mismatch"
	CodeNotValidAtSigning   Code = "not-valid-at-signing"
	CodeSignedInFuture      Code = "signed-in-future"
	CodeTrustExpired        Code = "trust-expired"
	CodeTrustTooOld         Code = "trust-too-old"
	CodeBadSignature        Code = "bad-signature"
	CodeTrust               Code = "trust"
	CodeTrustMerge          Code = "trust-merge"
	CodeRecord              Code = "record"
	CodeRecordTooLarge      Code = "record-too-large"
	CodeNoOpkiRecords       Code = "no-opki-records"
	CodeDelegation          Code = "delegation"
	CodeKeyIDMismatch       Code = "key-id-mismatch"
	CodeLookup              Code = "lookup"
	CodeBogus               Code = "bogus"
	CodeUnsigned            Code = "unsigned"
	CodeResolverNoDNSSEC    Code = "resolver-no-dnssec"
	CodeOffline             Code = "offline"
	CodeNoValidSignature    Code = "no-valid-signature"
	CodeBackend             Code = "backend"
	CodeIO                  Code = "io"
)

// Error is the error type of this module. Every failure opki reports is an
// *Error, or wraps one.
//
// Compare kinds with errors.Is against a bare code, or read the code with
// [CodeOf]:
//
//	if errors.Is(err, opki.CodeRootNotListed) { ... }
type Error struct {
	Code    Code
	Message string
	// Failures holds each signature's error when Code is CodeNoValidSignature.
	Failures []error
	// Err is the underlying cause, if there is one.
	Err error
}

func (e *Error) Error() string { return e.Message }

func (e *Error) Unwrap() error { return e.Err }

// Is reports whether target is the same code, so that
// errors.Is(err, opki.CodeChain) works.
func (e *Error) Is(target error) bool {
	if c, ok := target.(Code); ok {
		return e.Code == c
	}
	return false
}

// ErrorCode returns the code as a string. It is the method shared tooling
// reads a code through, whatever module the error comes from.
func (e *Error) ErrorCode() string { return string(e.Code) }

// Error lets a Code be used as an errors.Is target.
func (c Code) Error() string { return string(c) }

// CodeOf returns the code of the first *Error in err's chain, or "" if there is none.
func CodeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func errorf(code Code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

func wrap(code Code, err error, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...), Err: err}
}
