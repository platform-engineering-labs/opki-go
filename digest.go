package opki

import (
	"crypto/sha512"
	"encoding/hex"
	"io"
	"strings"
)

// Digest is the SHA-512 digest of an artifact, written as "sha512:<128 hex>".
type Digest [64]byte

// DigestOf hashes an artifact held in memory.
func DigestOf(artifact []byte) Digest { return Digest(sha512.Sum512(artifact)) }

// DigestReader hashes everything r yields, without holding it in memory.
func DigestReader(r io.Reader) (Digest, error) {
	h := sha512.New()
	if _, err := io.Copy(h, r); err != nil {
		return Digest{}, wrap(CodeIO, err, "could not read artifact: %v", err)
	}
	var d Digest
	h.Sum(d[:0])
	return d, nil
}

// ParseDigest parses the canonical text form.
func ParseDigest(s string) (Digest, error) {
	var d Digest
	hexPart, ok := strings.CutPrefix(s, "sha512:")
	if !ok {
		return d, errorf(CodeInvalidDigest, "invalid digest: only sha512 is supported")
	}
	if len(hexPart) != 128 || !isLowerHex(hexPart) {
		return d, errorf(CodeInvalidDigest, "invalid digest: must be 128 lowercase hex characters")
	}
	if _, err := hex.Decode(d[:], []byte(hexPart)); err != nil {
		return d, errorf(CodeInvalidDigest, "invalid digest: must be lowercase hex")
	}
	return d, nil
}

// String returns "sha512:<hex>".
func (d Digest) String() string { return "sha512:" + hex.EncodeToString(d[:]) }

func (d Digest) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

func (d *Digest) UnmarshalText(text []byte) error {
	parsed, err := ParseDigest(string(text))
	if err != nil {
		return err
	}
	*d = parsed
	return nil
}
