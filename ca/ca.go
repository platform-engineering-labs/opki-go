// Package ca authors opki certificates: creating roots, issuers and signers,
// from a key held locally or from a PKCS #10 request, and renewing them.
//
// Every function returns a certificate that has already been parsed back and
// checked against the profile and against its parent.
package ca

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"time"

	opki "github.com/platform-engineering-labs/opki-go"
)

// Params is what the caller chooses about a certificate. Everything else comes
// from the profile.
type Params struct {
	// Name is the human label (subject CN). It is required, except when
	// issuing from a Request, where it defaults to the name in the request.
	Name string
	// Validity is how long the certificate is valid. Zero means the default
	// for the role: see DefaultValidity.
	Validity time.Duration
	// NotBefore is the start of validity. Zero means now.
	NotBefore time.Time
}

const day = 24 * time.Hour

// DefaultValidity returns the default validity for a role: 10 years for a
// root, 2 for an issuer, 1 for a signer, where a year is 365 days.
func DefaultValidity(role opki.Role) time.Duration {
	switch role {
	case opki.RoleRoot:
		return 3650 * day
	case opki.RoleIssuer:
		return 730 * day
	default:
		return 365 * day
	}
}

func issueError(format string, args ...any) error {
	return &opki.Error{Code: opki.CodeIssue, Message: "could not issue certificate: " + fmt.Sprintf(format, args...)}
}

func codeError(code opki.Code, format string, args ...any) error {
	return &opki.Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// serial returns 16 random bytes with the top bit clear and the next one set:
// always positive, always exactly 16 bytes in DER.
func serial() (*big.Int, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, issueError("no randomness for the serial number")
	}
	b[0] = b[0]&0x7f | 0x40
	return new(big.Int).SetBytes(b), nil
}

func window(role opki.Role, p Params) (time.Time, time.Time) {
	notBefore := p.NotBefore
	if notBefore.IsZero() {
		notBefore = time.Now()
	}
	notBefore = notBefore.UTC().Truncate(time.Second)
	validity := p.Validity
	if validity == 0 {
		validity = DefaultValidity(role)
	}
	return notBefore, notBefore.Add(validity).Truncate(time.Second)
}

// template builds the certificate for a role, exactly as the profile says.
func template(role opki.Role, domain opki.Domain, name string, publicKeyDER []byte, notBefore, notAfter time.Time) (*x509.Certificate, error) {
	if err := opki.ValidateName(name); err != nil {
		return nil, err
	}
	if !notAfter.After(notBefore) {
		return nil, issueError("the certificate would expire before it starts")
	}
	number, err := serial()
	if err != nil {
		return nil, err
	}
	keyID := opki.KeyIDOfPublicKeyDER(publicKeyDER)
	t := &x509.Certificate{
		SerialNumber:          number,
		Subject:               pkix.Name{CommonName: name},
		DNSNames:              []string{domain.String()},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		SubjectKeyId:          keyID[:],
		BasicConstraintsValid: true,
	}
	switch role {
	case opki.RoleRoot:
		t.IsCA, t.MaxPathLen = true, 1
		t.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		t.PermittedDNSDomainsCritical = true
		t.PermittedDNSDomains = []string{domain.String()}
		// a root names itself as its issuer
		t.AuthorityKeyId = keyID[:]
	case opki.RoleIssuer:
		t.IsCA, t.MaxPathLen, t.MaxPathLenZero = true, 0, true
		t.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	default:
		t.KeyUsage = x509.KeyUsageDigitalSignature
		t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	}
	return t, nil
}

func parsePublicKey(publicKeyDER []byte) (crypto.PublicKey, error) {
	key, err := x509.ParsePKIXPublicKey(publicKeyDER)
	if err != nil {
		return nil, codeError(opki.CodeInvalidPublicKey, "invalid public key: not a supported SubjectPublicKeyInfo")
	}
	return key, nil
}

func requireRole(cert *opki.Certificate, role opki.Role) error {
	if cert.Role() != role {
		return codeError(opki.CodeWrongRole, "expected a %s certificate, found a %s", role, cert.Role())
	}
	return nil
}

func requireKey(cert *opki.Certificate, key *opki.PrivateKey) error {
	if !cert.MatchesKey(key) {
		return codeError(opki.CodeKeyMismatch, "the key does not match the certificate %s %q", cert.Role(), cert.Name())
	}
	return nil
}

func requireName(p Params) error {
	if p.Name == "" {
		return codeError(opki.CodeInvalidName, "invalid certificate name: a name is required")
	}
	return nil
}

// issueUnder issues a child certificate under parent, signed with parentKey.
func issueUnder(role opki.Role, parent *opki.Certificate, parentKey *opki.PrivateKey, publicKeyDER []byte, name string, notBefore, notAfter time.Time) (*opki.Certificate, error) {
	if err := requireKey(parent, parentKey); err != nil {
		return nil, err
	}
	if bytes.Equal(publicKeyDER, parent.PublicKeyDER()) {
		return nil, issueError("the new certificate must have a different key than its parent")
	}
	public, err := parsePublicKey(publicKeyDER)
	if err != nil {
		return nil, err
	}
	t, err := template(role, parent.Domain(), name, publicKeyDER, notBefore, notAfter)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, t, parent.X509(), public, parentKey.Signer())
	if err != nil {
		return nil, issueError("%v", err)
	}
	cert, err := opki.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if err := cert.VerifyIssuedBy(parent); err != nil {
		return nil, err
	}
	return cert, nil
}

func selfIssue(domain opki.Domain, key *opki.PrivateKey, name string, notBefore, notAfter time.Time) (*opki.Certificate, error) {
	t, err := template(opki.RoleRoot, domain, name, key.PublicKeyDER(), notBefore, notAfter)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Signer().Public(), key.Signer())
	if err != nil {
		return nil, issueError("%v", err)
	}
	cert, err := opki.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if err := cert.VerifyIssuedBy(cert); err != nil {
		return nil, err
	}
	return cert, nil
}

// Root creates a self-signed root for domain.
func Root(domain opki.Domain, key *opki.PrivateKey, p Params) (*opki.Certificate, error) {
	if err := requireName(p); err != nil {
		return nil, err
	}
	notBefore, notAfter := window(opki.RoleRoot, p)
	return selfIssue(domain, key, p.Name, notBefore, notAfter)
}

// Issuer issues an issuer under a root, for a public key given as a DER
// SubjectPublicKeyInfo.
func Issuer(root *opki.Certificate, rootKey *opki.PrivateKey, publicKeyDER []byte, p Params) (*opki.Certificate, error) {
	if err := requireRole(root, opki.RoleRoot); err != nil {
		return nil, err
	}
	if err := requireName(p); err != nil {
		return nil, err
	}
	notBefore, notAfter := window(opki.RoleIssuer, p)
	return issueUnder(opki.RoleIssuer, root, rootKey, publicKeyDER, p.Name, notBefore, notAfter)
}

// Signer issues a signer under an issuer, for a public key given as a DER
// SubjectPublicKeyInfo.
func Signer(issuer *opki.Certificate, issuerKey *opki.PrivateKey, publicKeyDER []byte, p Params) (*opki.Certificate, error) {
	if err := requireRole(issuer, opki.RoleIssuer); err != nil {
		return nil, err
	}
	if err := requireName(p); err != nil {
		return nil, err
	}
	notBefore, notAfter := window(opki.RoleSigner, p)
	return issueUnder(opki.RoleSigner, issuer, issuerKey, publicKeyDER, p.Name, notBefore, notAfter)
}

// IssuerFromRequest issues an issuer for the key in a request. The name comes
// from p, or from the request.
func IssuerFromRequest(root *opki.Certificate, rootKey *opki.PrivateKey, req *Request, p Params) (*opki.Certificate, error) {
	if p.Name == "" {
		p.Name = req.Name()
	}
	return Issuer(root, rootKey, req.PublicKeyDER(), p)
}

// SignerFromRequest issues a signer for the key in a request. The name comes
// from p, or from the request.
func SignerFromRequest(issuer *opki.Certificate, issuerKey *opki.PrivateKey, req *Request, p Params) (*opki.Certificate, error) {
	if p.Name == "" {
		p.Name = req.Name()
	}
	return Signer(issuer, issuerKey, req.PublicKeyDER(), p)
}

// Renew re-issues cert with a later expiry: same key, name and start of
// validity, new serial number. It needs only the parent's key. For a root,
// parent is the root itself.
func Renew(cert, parent *opki.Certificate, parentKey *opki.PrivateKey, notAfter time.Time) (*opki.Certificate, error) {
	notAfter = notAfter.UTC().Truncate(time.Second)
	if !notAfter.After(cert.NotAfter()) {
		return nil, issueError("a renewal must expire later than the certificate it replaces")
	}
	if err := cert.VerifyIssuedBy(parent); err != nil {
		return nil, err
	}
	if cert.Role() == opki.RoleRoot {
		if err := requireKey(cert, parentKey); err != nil {
			return nil, err
		}
		return selfIssue(cert.Domain(), parentKey, cert.Name(), cert.NotBefore(), notAfter)
	}
	return issueUnder(cert.Role(), parent, parentKey, cert.PublicKeyDER(), cert.Name(), cert.NotBefore(), notAfter)
}

// Request is a PKCS #10 certificate request: a name and a public key, signed
// by that key. The issuing side takes only those two things from it.
type Request struct {
	der          []byte
	name         string
	publicKeyDER []byte
}

func requestError(format string, args ...any) error {
	return codeError(opki.CodeRequest, "invalid certificate request: "+format, args...)
}

// NewRequest creates a request for key, asking for the name name.
func NewRequest(key *opki.PrivateKey, name string) (*Request, error) {
	if err := opki.ValidateName(name); err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: name},
	}, key.Signer())
	if err != nil {
		return nil, issueError("%v", err)
	}
	return ParseRequest(der)
}

// ParseRequest parses a DER request and verifies that it is signed by the key
// it carries.
func ParseRequest(der []byte) (*Request, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, requestError("not a PKCS#10 request")
	}
	// reject key types opki does not implement before trusting anything else
	if _, err := opki.KeyAlgorithm(csr.RawSubjectPublicKeyInfo); err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, requestError("not signed by the key it carries")
	}
	name := csr.Subject.CommonName
	if name == "" {
		return nil, requestError("the subject has no common name")
	}
	if err := opki.ValidateName(name); err != nil {
		return nil, err
	}
	return &Request{der: csr.Raw, name: name, publicKeyDER: csr.RawSubjectPublicKeyInfo}, nil
}

// ParseRequestPEM parses one CERTIFICATE REQUEST PEM block.
func ParseRequestPEM(pemText []byte) (*Request, error) {
	block, _ := pem.Decode(pemText)
	if block == nil {
		return nil, codeError(opki.CodePEM, "invalid PEM: no PEM block found")
	}
	if block.Type != "CERTIFICATE REQUEST" {
		return nil, codeError(opki.CodePEM, "invalid PEM: expected a CERTIFICATE REQUEST block, found %s", block.Type)
	}
	return ParseRequest(block.Bytes)
}

// DER returns the request's DER encoding.
func (r *Request) DER() []byte { return append([]byte(nil), r.der...) }

// PEM returns the request as a CERTIFICATE REQUEST PEM block.
func (r *Request) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: r.der})
}

// Name returns the name the requester asks for.
func (r *Request) Name() string { return r.name }

// PublicKeyDER returns the requester's public key as a DER SubjectPublicKeyInfo.
func (r *Request) PublicKeyDER() []byte { return append([]byte(nil), r.publicKeyDER...) }
