package opki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
)

// Algorithm is a signature algorithm, which also fixes the key type.
type Algorithm string

const (
	// Ed25519 is pure Ed25519 (RFC 8032). Signatures are 64 bytes.
	Ed25519 Algorithm = "ed25519"
	// ECDSAP256 is ECDSA on NIST P-256 with SHA-256. Envelope signatures are
	// fixed-width r || s, 64 bytes.
	ECDSAP256 Algorithm = "ecdsa-p256"
	// RSASHA256 is RSASSA-PKCS1-v1_5 with SHA-256, with 2048 to 4096-bit keys.
	RSASHA256 Algorithm = "rsa-sha256"
)

// Smallest and largest RSA modulus accepted anywhere, in bits.
const (
	rsaMinBits = 2048
	rsaMaxBits = 4096
)

// ParseAlgorithm parses an algorithm name as it appears in envelopes and configuration.
func ParseAlgorithm(s string) (Algorithm, error) {
	switch a := Algorithm(s); a {
	case Ed25519, ECDSAP256, RSASHA256:
		return a, nil
	}
	return "", errorf(CodeUnknownAlgorithm, "unknown algorithm %q", s)
}

func (a Algorithm) String() string { return string(a) }

func (a *Algorithm) UnmarshalText(text []byte) error {
	parsed, err := ParseAlgorithm(string(text))
	if err != nil {
		return err
	}
	*a = parsed
	return nil
}

// publicKey is what is needed from a SubjectPublicKeyInfo to verify with it.
type publicKey struct {
	algorithm Algorithm
	key       crypto.PublicKey
}

// parsePublicKey reads the algorithm and key out of a DER SubjectPublicKeyInfo,
// rejecting anything opki does not implement.
func parsePublicKey(spkiDER []byte) (publicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(spkiDER)
	if err != nil {
		return publicKey{}, errorf(CodeInvalidPublicKey, "invalid public key: not a supported SubjectPublicKeyInfo")
	}
	return classifyPublicKey(parsed)
}

func classifyPublicKey(key crypto.PublicKey) (publicKey, error) {
	switch k := key.(type) {
	case ed25519.PublicKey:
		return publicKey{Ed25519, k}, nil
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return publicKey{}, errorf(CodeInvalidPublicKey, "invalid public key: only the P-256 curve is supported")
		}
		return publicKey{ECDSAP256, k}, nil
	case *rsa.PublicKey:
		if bits := k.N.BitLen(); bits < rsaMinBits || bits > rsaMaxBits {
			return publicKey{}, errorf(CodeRSAKeySize, "unsupported RSA key size: %d bits (2048, 3072 or 4096)", bits)
		}
		return publicKey{RSASHA256, k}, nil
	}
	return publicKey{}, errorf(CodeInvalidPublicKey, "invalid public key: unsupported key type")
}

// verify reports whether sig, in the envelope encoding, is a signature over message.
func (p publicKey) verify(message, sig []byte) bool {
	switch k := p.key.(type) {
	case ed25519.PublicKey:
		return ed25519.Verify(k, message, sig)
	case *ecdsa.PublicKey:
		if len(sig) != 64 {
			return false
		}
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		sum := sha256.Sum256(message)
		return ecdsa.Verify(k, sum[:], r, s)
	case *rsa.PublicKey:
		sum := sha256.Sum256(message)
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sig) == nil
	}
	return false
}

// PrivateKey is a key that can sign, with the algorithm and identity opki
// derives from it.
//
// It wraps a standard [crypto.Signer], so a key held in memory and a key held
// in a KMS or HSM are used the same way: see [NewPrivateKey].
type PrivateKey struct {
	signer       crypto.Signer
	algorithm    Algorithm
	publicKeyDER []byte
}

// NewPrivateKey wraps any crypto.Signer for an Ed25519, ECDSA P-256 or RSA
// key. The signer must follow the standard library's conventions: Ed25519
// signs the message itself, ECDSA returns an ASN.1 DER signature over a
// digest, and RSA signs a digest with PKCS #1 v1.5.
func NewPrivateKey(signer crypto.Signer) (*PrivateKey, error) {
	public, err := classifyPublicKey(signer.Public())
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return nil, wrap(CodeInvalidKey, err, "invalid private key: cannot encode its public key")
	}
	return &PrivateKey{signer: signer, algorithm: public.algorithm, publicKeyDER: der}, nil
}

// GenerateKey generates a key. RSA keys are 3072 bits; use [GenerateRSAKey]
// for another size.
func GenerateKey(algorithm Algorithm) (*PrivateKey, error) {
	var (
		signer crypto.Signer
		err    error
	)
	switch algorithm {
	case Ed25519:
		_, signer, err = ed25519.GenerateKey(rand.Reader)
	case ECDSAP256:
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case RSASHA256:
		return GenerateRSAKey(3072)
	default:
		return nil, errorf(CodeUnknownAlgorithm, "unknown algorithm %q", string(algorithm))
	}
	if err != nil {
		return nil, wrap(CodeKeyGeneration, err, "key generation failed")
	}
	return NewPrivateKey(signer)
}

// GenerateRSAKey generates an RSA key of 2048, 3072 or 4096 bits.
func GenerateRSAKey(bits int) (*PrivateKey, error) {
	switch bits {
	case 2048, 3072, 4096:
	default:
		return nil, errorf(CodeRSAKeySize, "unsupported RSA key size: %d bits (2048, 3072 or 4096)", bits)
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, wrap(CodeKeyGeneration, err, "key generation failed")
	}
	return NewPrivateKey(key)
}

// ParsePrivateKeyDER loads a PKCS #8 private key. The algorithm is read from
// the key itself.
func ParsePrivateKeyDER(der []byte) (*PrivateKey, error) {
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errorf(CodeInvalidKey, "invalid private key: not a PKCS#8 Ed25519, ECDSA P-256 or RSA private key")
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, errorf(CodeInvalidKey, "invalid private key: not a signing key")
	}
	return NewPrivateKey(signer)
}

// ParsePrivateKeyPEM loads a key from PKCS #8 PEM ("-----BEGIN PRIVATE KEY-----").
func ParsePrivateKeyPEM(pemText []byte) (*PrivateKey, error) {
	block, err := singlePEMBlock(pemText, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	return ParsePrivateKeyDER(block)
}

// singlePEMBlock returns the contents of the first PEM block, which must be of the given type.
func singlePEMBlock(pemText []byte, blockType string) ([]byte, error) {
	block, _ := pem.Decode(pemText)
	if block == nil {
		return nil, errorf(CodePEM, "invalid PEM: no PEM block found")
	}
	if block.Type != blockType {
		return nil, errorf(CodePEM, "invalid PEM: expected a %s block, found %s", blockType, block.Type)
	}
	return block.Bytes, nil
}

// Algorithm returns the key's signature algorithm.
func (k *PrivateKey) Algorithm() Algorithm { return k.algorithm }

// PublicKeyDER returns the public key as a DER SubjectPublicKeyInfo.
func (k *PrivateKey) PublicKeyDER() []byte { return append([]byte(nil), k.publicKeyDER...) }

// KeyID returns the key's identifier.
func (k *PrivateKey) KeyID() KeyID { return KeyIDOfPublicKeyDER(k.publicKeyDER) }

// Signer returns the underlying crypto.Signer, for use with crypto/x509.
func (k *PrivateKey) Signer() crypto.Signer { return k.signer }

// Sign signs message, returning the signature in the encoding the algorithm's
// envelope uses: 64 bytes for Ed25519, fixed-width r || s (64 bytes) for ECDSA
// P-256, and modulus-length bytes for RSA.
func (k *PrivateKey) Sign(message []byte) ([]byte, error) {
	failed := func(err error) ([]byte, error) { return nil, wrap(CodeSigning, err, "signing failed") }
	switch k.algorithm {
	case Ed25519:
		sig, err := k.signer.Sign(rand.Reader, message, crypto.Hash(0))
		if err != nil {
			return failed(err)
		}
		return sig, nil
	case ECDSAP256:
		sum := sha256.Sum256(message)
		der, err := k.signer.Sign(rand.Reader, sum[:], crypto.SHA256)
		if err != nil {
			return failed(err)
		}
		return ecdsaDERToFixed(der)
	case RSASHA256:
		sum := sha256.Sum256(message)
		sig, err := k.signer.Sign(rand.Reader, sum[:], crypto.SHA256)
		if err != nil {
			return failed(err)
		}
		return sig, nil
	}
	return failed(nil)
}

// ecdsaDERToFixed re-encodes an ASN.1 DER ECDSA signature as fixed-width r || s.
func ecdsaDERToFixed(der []byte) ([]byte, error) {
	var parsed struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &parsed)
	if err != nil || len(rest) != 0 || parsed.R == nil || parsed.S == nil ||
		parsed.R.Sign() <= 0 || parsed.S.Sign() <= 0 || parsed.R.BitLen() > 256 || parsed.S.BitLen() > 256 {
		return nil, errorf(CodeSignatureEncoding, "invalid signature encoding")
	}
	out := make([]byte, 64)
	parsed.R.FillBytes(out[:32])
	parsed.S.FillBytes(out[32:])
	return out, nil
}

// MarshalPKCS8 returns the key as PKCS #8 DER. It fails for a key that is not
// held in memory.
func (k *PrivateKey) MarshalPKCS8() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k.signer)
	if err != nil {
		return nil, wrap(CodeInvalidKey, err, "invalid private key: it cannot be exported")
	}
	return der, nil
}

// MarshalPEM returns the key as unencrypted PKCS #8 PEM. It fails for a key
// that is not held in memory.
func (k *PrivateKey) MarshalPEM() ([]byte, error) {
	der, err := k.MarshalPKCS8()
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// KeyAlgorithm returns the algorithm of the key in a DER SubjectPublicKeyInfo,
// or an error if opki does not implement it.
func KeyAlgorithm(publicKeyDER []byte) (Algorithm, error) {
	public, err := parsePublicKey(publicKeyDER)
	if err != nil {
		return "", err
	}
	return public.algorithm, nil
}
