package opki

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Role is what a certificate is for. It is derived from the certificate's
// extensions, never from its subject.
type Role string

const (
	// RoleRoot is a self-signed CA, the trust anchor of a domain's hierarchy.
	RoleRoot Role = "root"
	// RoleIssuer is an intermediate CA issued by a root.
	RoleIssuer Role = "issuer"
	// RoleSigner is an end-entity certificate issued by an issuer, whose key
	// signs artifacts. It is the only leaf profile there is so far.
	RoleSigner Role = "signer"
)

func (r Role) String() string { return string(r) }

var (
	oidCommonName       = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidExtKeyUsage      = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidNameConstraints  = asn1.ObjectIdentifier{2, 5, 29, 30}
	oidAuthorityKeyID   = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidSubjectKeyID     = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidSubjectAltName   = asn1.ObjectIdentifier{2, 5, 29, 17}
)

// Certificate is an opki certificate: an X.509 certificate that matches the
// certificate profile.
//
// Parsing checks the profile, so every Certificate is well-formed for its
// role. Whether it chains to anything is checked separately, by
// [Certificate.VerifyIssuedBy] and by verification.
//
// The zero value is not a certificate; obtain one with [ParseCertificate],
// [ParseCertificatePEM] or the ca package.
type Certificate struct {
	x509         *x509.Certificate
	role         Role
	keyID        KeyID
	issuerKeyID  KeyID
	domain       Domain
	name         string
	algorithm    Algorithm
	publicKey    publicKey
	publicKeyDER []byte
}

func profileError(format string, args ...any) error {
	return errorf(CodeProfile, "certificate does not match the opki profile: "+format, args...)
}

// ValidateName checks a certificate name (the subject CN): a human label of 1
// to 64 printable characters.
func ValidateName(name string) error {
	bad := func(why string) error { return errorf(CodeInvalidName, "invalid certificate name: %s", why) }
	if n := utf8.RuneCountInString(name); n == 0 || n > 64 {
		return bad("must be 1 to 64 characters")
	}
	if strings.ContainsFunc(name, unicode.IsControl) {
		return bad("must not contain control characters")
	}
	if name != strings.TrimSpace(name) {
		return bad("must not start or end with whitespace")
	}
	return nil
}

// soleCommonName returns the single CN of a name that must consist of nothing else.
func soleCommonName(rawSubject []byte) (string, error) {
	notOneCN := profileError("subject must be exactly one CN")
	var rdns pkix.RDNSequence
	if rest, err := asn1.Unmarshal(rawSubject, &rdns); err != nil || len(rest) != 0 {
		return "", notOneCN
	}
	if len(rdns) != 1 || len(rdns[0]) != 1 || !rdns[0][0].Type.Equal(oidCommonName) {
		return "", notOneCN
	}
	cn, ok := rdns[0][0].Value.(string)
	if !ok {
		return "", profileError("subject CN is not a string")
	}
	if err := ValidateName(cn); err != nil {
		return "", err
	}
	return cn, nil
}

// authorityKeyID reads an authorityKeyIdentifier extension that must carry a
// key identifier and nothing else.
func authorityKeyID(value []byte) ([]byte, error) {
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(value, &seq); err != nil || len(rest) != 0 || seq.Tag != asn1.TagSequence {
		return nil, profileError("authorityKeyIdentifier is malformed")
	}
	var keyID []byte
	for rest := seq.Bytes; len(rest) > 0; {
		var field asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &field); err != nil {
			return nil, profileError("authorityKeyIdentifier is malformed")
		}
		if field.Class != asn1.ClassContextSpecific || field.Tag != 0 {
			return nil, profileError("authorityKeyIdentifier must carry only a key identifier")
		}
		keyID = field.Bytes
	}
	if keyID == nil {
		return nil, profileError("authorityKeyIdentifier is missing")
	}
	return keyID, nil
}

// ParseCertificate parses a DER certificate and checks it against the profile.
func ParseCertificate(der []byte) (*Certificate, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, wrap(CodeCertificate, err, "invalid certificate: not an X.509 certificate: %v", err)
	}
	if cert.Version != 3 {
		return nil, profileError("must be X.509 v3")
	}

	publicKeyDER := cert.RawSubjectPublicKeyInfo
	public, err := parsePublicKey(publicKeyDER)
	if err != nil {
		return nil, err
	}
	keyID := KeyIDOfPublicKeyDER(publicKeyDER)

	if cert.SerialNumber.Sign() <= 0 || len(cert.SerialNumber.Bytes()) > 20 {
		return nil, profileError("serial number must be positive and at most 20 bytes")
	}
	if !cert.NotAfter.After(cert.NotBefore) {
		return nil, profileError("notAfter must be later than notBefore")
	}
	name, err := soleCommonName(cert.RawSubject)
	if err != nil {
		return nil, err
	}

	var (
		has   = map[string]bool{}
		aki   []byte
		known = []asn1.ObjectIdentifier{oidBasicConstraints, oidKeyUsage, oidExtKeyUsage, oidNameConstraints, oidAuthorityKeyID, oidSubjectKeyID, oidSubjectAltName}
	)
	for _, ext := range cert.Extensions {
		id := ext.Id.String()
		if has[id] {
			return nil, profileError("extension %s appears twice", id)
		}
		has[id] = true
		isKnown := false
		for _, k := range known {
			isKnown = isKnown || ext.Id.Equal(k)
		}
		switch {
		case ext.Id.Equal(oidBasicConstraints) && !ext.Critical:
			return nil, profileError("basicConstraints must be critical")
		case ext.Id.Equal(oidKeyUsage) && !ext.Critical:
			return nil, profileError("keyUsage must be critical")
		case ext.Id.Equal(oidNameConstraints) && !ext.Critical:
			return nil, profileError("nameConstraints must be critical")
		case ext.Id.Equal(oidAuthorityKeyID):
			if aki, err = authorityKeyID(ext.Value); err != nil {
				return nil, err
			}
		case !isKnown && ext.Critical:
			return nil, profileError("unknown critical extension %s", id)
		}
	}
	present := func(oid asn1.ObjectIdentifier) bool { return has[oid.String()] }

	// subjectAltName: exactly one dNSName, in normalised form
	if !present(oidSubjectAltName) {
		return nil, profileError("subjectAltName is missing")
	}
	if len(cert.DNSNames) != 1 || len(cert.EmailAddresses)+len(cert.IPAddresses)+len(cert.URIs) != 0 {
		return nil, profileError("subjectAltName must be exactly one dNSName")
	}
	domain, err := ParseDomain(cert.DNSNames[0])
	if err != nil {
		return nil, profileError("subjectAltName is not a valid domain")
	}
	if domain.String() != cert.DNSNames[0] {
		return nil, profileError("subjectAltName is not in normalised form")
	}

	if !bytes.Equal(cert.SubjectKeyId, keyID[:]) {
		return nil, profileError("subjectKeyIdentifier must be the SHA-256 of the public key")
	}
	if aki == nil {
		return nil, profileError("authorityKeyIdentifier is missing")
	}
	if len(aki) != len(KeyID{}) {
		return nil, profileError("authorityKeyIdentifier must be 32 bytes")
	}
	issuerKeyID := KeyID(aki)

	// the role comes from basicConstraints
	if !present(oidBasicConstraints) || !cert.BasicConstraintsValid {
		return nil, profileError("basicConstraints is missing")
	}
	var role Role
	switch {
	case cert.IsCA && cert.MaxPathLen == 1:
		role = RoleRoot
	case cert.IsCA && cert.MaxPathLen == 0 && cert.MaxPathLenZero:
		role = RoleIssuer
	case cert.IsCA:
		return nil, profileError("a CA must have pathLen 1 (root) or 0 (issuer)")
	case cert.MaxPathLen >= 0 && (cert.MaxPathLen > 0 || cert.MaxPathLenZero):
		return nil, profileError("a leaf must not have a pathLen")
	default:
		role = RoleSigner
	}

	if !present(oidKeyUsage) {
		return nil, profileError("keyUsage is missing")
	}
	if role == RoleSigner {
		if cert.KeyUsage != x509.KeyUsageDigitalSignature {
			return nil, profileError("a signer's keyUsage must be exactly digitalSignature")
		}
		if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageCodeSigning || len(cert.UnknownExtKeyUsage) != 0 {
			return nil, profileError("a signer's extendedKeyUsage must be exactly codeSigning")
		}
	} else {
		if cert.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign {
			return nil, profileError("a CA's keyUsage must be exactly keyCertSign and cRLSign")
		}
		if present(oidExtKeyUsage) {
			return nil, profileError("a CA must not have extendedKeyUsage")
		}
	}

	if role == RoleRoot {
		excluded := len(cert.ExcludedDNSDomains) + len(cert.ExcludedIPRanges) + len(cert.ExcludedEmailAddresses) + len(cert.ExcludedURIDomains)
		otherPermitted := len(cert.PermittedIPRanges) + len(cert.PermittedEmailAddresses) + len(cert.PermittedURIDomains)
		if !present(oidNameConstraints) || excluded != 0 || otherPermitted != 0 ||
			len(cert.PermittedDNSDomains) != 1 || cert.PermittedDNSDomains[0] != domain.String() {
			return nil, profileError("a root must be name-constrained to its own domain")
		}
		if issuerKeyID != keyID {
			return nil, profileError("a root's authorityKeyIdentifier must be its own key")
		}
		if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
			return nil, profileError("a root's issuer must equal its subject")
		}
	} else {
		if present(oidNameConstraints) {
			return nil, profileError("only a root may have nameConstraints")
		}
		if issuerKeyID == keyID {
			return nil, profileError("only a root may be self-issued")
		}
	}

	return &Certificate{
		x509:         cert,
		role:         role,
		keyID:        keyID,
		issuerKeyID:  issuerKeyID,
		domain:       domain,
		name:         name,
		algorithm:    public.algorithm,
		publicKey:    public,
		publicKeyDER: publicKeyDER,
	}, nil
}

// ParseCertificatePEM parses one CERTIFICATE PEM block.
func ParseCertificatePEM(pemText []byte) (*Certificate, error) {
	der, err := singlePEMBlock(pemText, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	return ParseCertificate(der)
}

// DER returns the certificate's DER encoding.
func (c *Certificate) DER() []byte { return append([]byte(nil), c.x509.Raw...) }

// PEM returns the certificate as a CERTIFICATE PEM block.
func (c *Certificate) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.x509.Raw})
}

// X509 returns the parsed certificate, for use with other X.509 software. It
// must not be modified.
func (c *Certificate) X509() *x509.Certificate { return c.x509 }

// Role returns what the certificate is for.
func (c *Certificate) Role() Role { return c.role }

// KeyID returns the KeyID of the key this certificate is for.
func (c *Certificate) KeyID() KeyID { return c.keyID }

// IssuerKeyID returns the KeyID of the key that issued it: the certificate to
// look up next. A root names itself.
func (c *Certificate) IssuerKeyID() KeyID { return c.issuerKeyID }

// Domain returns the domain the certificate belongs to (its single SAN).
func (c *Certificate) Domain() Domain { return c.domain }

// Name returns the human label (subject CN). Nothing is decided from it.
func (c *Certificate) Name() string { return c.name }

// Algorithm returns the algorithm of the certified key.
func (c *Certificate) Algorithm() Algorithm { return c.algorithm }

// PublicKeyDER returns the certified public key as a DER SubjectPublicKeyInfo.
func (c *Certificate) PublicKeyDER() []byte { return append([]byte(nil), c.publicKeyDER...) }

// Serial returns the serial number, big-endian.
func (c *Certificate) Serial() []byte { return c.x509.SerialNumber.Bytes() }

// NotBefore returns the start of the validity period.
func (c *Certificate) NotBefore() time.Time { return c.x509.NotBefore }

// NotAfter returns the end of the validity period.
func (c *Certificate) NotAfter() time.Time { return c.x509.NotAfter }

// IsValidAt reports whether at falls inside the certificate's validity period.
func (c *Certificate) IsValidAt(at time.Time) bool {
	return !at.Before(c.x509.NotBefore) && !at.After(c.x509.NotAfter)
}

// MatchesKey reports whether this certificate is for key.
func (c *Certificate) MatchesKey(key *PrivateKey) bool {
	return bytes.Equal(c.publicKeyDER, key.publicKeyDER)
}

// VerifySignature checks that signature is one over message by the certified
// key, in the encoding [PrivateKey.Sign] gives: 64 bytes for Ed25519,
// fixed-width r || s (64 bytes) for ECDSA P-256, and modulus-length bytes for
// RSA.
//
// This is for a signature that is kept in a format other than opki's envelope,
// by a signer whose chain was checked with [VerifyChain]. It says nothing of
// the certificate itself.
func (c *Certificate) VerifySignature(message, signature []byte) error {
	if !c.publicKey.verify(message, signature) {
		return errorf(CodeBadSignature, "the signature does not verify")
	}
	return nil
}

// Equal reports whether two certificates are byte-for-byte the same.
func (c *Certificate) Equal(other *Certificate) bool {
	return c != nil && other != nil && bytes.Equal(c.x509.Raw, other.x509.Raw)
}

// VerifyIssuedBy checks that parent issued this certificate: roles fit, names
// and key identifiers link, and the signature verifies. A root is its own parent.
func (c *Certificate) VerifyIssuedBy(parent *Certificate) error {
	chain := func(why string) error {
		return errorf(CodeChain, "certificate chain: %s %q: %s", c.role, c.name, why)
	}
	expected := RoleRoot
	if c.role == RoleSigner {
		expected = RoleIssuer
	}
	if parent.role != expected {
		return chain(fmt.Sprintf("must be issued by a %s, not a %s", expected, parent.role))
	}
	if c.role == RoleRoot && !c.Equal(parent) {
		return chain("a root is issued only by itself")
	}
	if c.issuerKeyID != parent.keyID {
		return chain("authorityKeyIdentifier does not name the parent's key")
	}
	if c.domain != parent.domain {
		return chain("belongs to a different domain than its parent")
	}
	if !bytes.Equal(c.x509.RawIssuer, parent.x509.RawSubject) {
		return chain("issuer name does not match the parent's subject")
	}
	var want x509.SignatureAlgorithm
	switch parent.algorithm {
	case Ed25519:
		want = x509.PureEd25519
	case ECDSAP256:
		want = x509.ECDSAWithSHA256
	case RSASHA256:
		want = x509.SHA256WithRSA
	}
	if c.x509.SignatureAlgorithm != want {
		return chain("signature algorithm does not match the parent's key")
	}
	if err := parent.x509.CheckSignature(want, c.x509.RawTBSCertificate, c.x509.Signature); err != nil {
		return chain("signature does not verify under the parent's key")
	}
	return nil
}

// String describes the certificate briefly, for logs.
func (c *Certificate) String() string {
	return fmt.Sprintf("%s %q for %s (%s)", c.role, c.name, c.domain, c.keyID)
}

// MarshalJSON writes the certificate as base64 DER, the form trust snapshots use.
func (c *Certificate) MarshalJSON() ([]byte, error) {
	return json.Marshal(base64.StdEncoding.EncodeToString(c.x509.Raw))
}

func (c *Certificate) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return errorf(CodeCertificate, "invalid certificate: not a string")
	}
	der, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return errorf(CodeCertificate, "invalid certificate: not base64")
	}
	parsed, err := ParseCertificate(der)
	if err != nil {
		return err
	}
	*c = *parsed
	return nil
}
