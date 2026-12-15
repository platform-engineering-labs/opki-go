package opki

import (
	"io"
	"time"
)

// Signer signs artifacts. It holds a signing key and nothing else: the
// certificate is in DNS, so signing needs no certificate and no publisher.
type Signer struct {
	key *PrivateKey
	now func() time.Time
}

// NewSigner returns a Signer for key.
func NewSigner(key *PrivateKey) *Signer {
	return &Signer{key: key, now: time.Now}
}

// NewSignerFromPEM loads the key from PKCS #8 PEM.
func NewSignerFromPEM(pkcs8PEM []byte) (*Signer, error) {
	key, err := ParsePrivateKeyPEM(pkcs8PEM)
	if err != nil {
		return nil, err
	}
	return NewSigner(key), nil
}

// KeyID returns the identifier of the signing key.
func (s *Signer) KeyID() KeyID { return s.key.KeyID() }

// Sign signs an artifact held in memory, dated now.
func (s *Signer) Sign(artifact []byte) (*Envelope, error) {
	return s.SignDigest(DigestOf(artifact))
}

// SignReader signs an artifact read from a stream, dated now.
func (s *Signer) SignReader(artifact io.Reader) (*Envelope, error) {
	digest, err := DigestReader(artifact)
	if err != nil {
		return nil, err
	}
	return s.SignDigest(digest)
}

// SignDigest signs an artifact that has already been hashed, dated now.
func (s *Signer) SignDigest(digest Digest) (*Envelope, error) {
	return SignDigest(digest, s.key, s.now())
}
