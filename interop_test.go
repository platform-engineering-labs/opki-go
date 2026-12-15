package opki_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	opki "github.com/platform-engineering-labs/opki-go"
)

// TestRustInterop checks both directions against the Rust implementation's
// command line. It runs only when OPKI_RS_BIN names the opki binary:
//
//	OPKI_RS_BIN=../opki-rs/target/debug/opki go test -run TestRustInterop .
func TestRustInterop(t *testing.T) {
	bin := os.Getenv("OPKI_RS_BIN")
	if bin == "" {
		t.Skip("OPKI_RS_BIN is not set")
	}
	bin = must[string](t)(filepath.Abs(bin))
	for _, alg := range algorithms {
		t.Run(string(alg), func(t *testing.T) {
			dir := t.TempDir()
			run := func(args ...string) string {
				t.Helper()
				cmd := exec.Command(bin, args...)
				cmd.Dir = dir
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("opki %s: %v\n%s", strings.Join(args, " "), err, out)
				}
				return string(out)
			}
			write := func(name string, data []byte) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			read := func(name string) []byte {
				t.Helper()
				return must[[]byte](t)(os.ReadFile(filepath.Join(dir, name)))
			}
			now := time.Now().UTC().Truncate(time.Second)

			// Go authors and signs; Rust parses the certificates and verifies.
			p := newPKI(t, "acme.com", alg)
			for _, cert := range p.certs() {
				write(string(cert.Role())+".pem", cert.PEM())
				var shown struct {
					Role  string `json:"role"`
					KeyID string `json:"key_id"`
				}
				if err := json.Unmarshal([]byte(run("--json", "cert", "show", string(cert.Role())+".pem")), &shown); err != nil {
					t.Fatal(err)
				}
				if shown.Role != string(cert.Role()) || shown.KeyID != cert.KeyID().String() {
					t.Errorf("Rust reads the Go %s as %+v", cert.Role(), shown)
				}
			}
			write("artifact", artifact)
			write("artifact.opki.json", p.sign(t).JSON())
			trust := &opki.DomainTrust{Domain: p.domain, Authority: p.domain, Roots: []opki.KeyID{p.root.KeyID()}, Certs: p.certs(), FetchedAt: now, ExpiresAt: now.Add(time.Hour)}
			write("go-trust.json", trust.JSON())
			if out := run("verify", "artifact", "--publisher", "acme.com", "--trust", "go-trust.json"); !strings.Contains(out, "OK  artifact.opki.json") {
				t.Errorf("Rust did not verify the Go signature:\n%s", out)
			}
			// Rust signs with the Go key
			write("go.key", must[[]byte](t)(p.signerKey.MarshalPEM()))
			run("sign", "artifact", "--key", "go.key", "-o", "rust-with-go-key.json")
			envelope := must[*opki.Envelope](t)(opki.ParseEnvelope(read("rust-with-go-key.json")))
			if _, err := opki.VerifyDigest(opki.DigestOf(artifact), envelope, p.domain, trust, opki.PolicyAt(now.Add(time.Minute))); err != nil {
				t.Errorf("Go did not verify a Rust signature made with the Go key: %v", err)
			}

			// Rust authors and signs; Go parses everything and verifies.
			if err := os.MkdirAll(filepath.Join(dir, "pki"), 0o755); err != nil {
				t.Fatal(err)
			}
			write("pki/opki.pkl", []byte("domain = \"acme.com\"\nalgorithm = \""+string(alg)+"\"\nrsaBits = 2048\n"))
			run("ca", "init")
			run("ca", "issuer", "issuer")
			run("ca", "signer", "release")
			run("sign", "artifact", "--signer", "release", "-o", "rust.json")
			var sets []opki.TXTRRset
			if err := json.Unmarshal([]byte(run("--json", "dns", "records")), &sets); err != nil {
				t.Fatal(err)
			}
			published := must[opki.Published](t)(opki.ParsePublished(p.domain, sets[0].Values))
			rustTrust := &opki.DomainTrust{Domain: p.domain, Authority: p.domain, Roots: published.Roots, FetchedAt: now, ExpiresAt: now.Add(time.Hour)}
			for _, file := range []string{"pki/roots/root.cert.pem", "pki/issuers/issuer.cert.pem", "pki/signers/release.cert.pem"} {
				cert := must[*opki.Certificate](t)(opki.ParseCertificatePEM(read(file)))
				// what Rust publishes for it is what Go reassembles
				set := findSet(t, sets, opki.CertName(p.domain, cert.KeyID()))
				if got := must[*opki.Certificate](t)(opki.ParseCert(cert.KeyID(), set.Values)); !got.Equal(cert) {
					t.Errorf("%s: record does not reassemble to the certificate", file)
				}
				rustTrust.Certs = append(rustTrust.Certs, cert)
			}
			rustEnvelope := must[*opki.Envelope](t)(opki.ParseEnvelope(read("rust.json")))
			verified, err := opki.VerifyDigest(opki.DigestOf(artifact), rustEnvelope, p.domain, rustTrust, opki.PolicyAt(now.Add(time.Minute)))
			if err != nil {
				t.Fatalf("Go did not verify the Rust signature: %v", err)
			}
			if verified.Signer.Name() != "release" {
				t.Errorf("unexpected signer %v", verified.Signer)
			}
			// Go loads the Rust key and Rust verifies what Go signs with it
			rustKey := must[*opki.PrivateKey](t)(opki.ParsePrivateKeyPEM(read("pki/signers/release.key.pem")))
			if !verified.Signer.MatchesKey(rustKey) {
				t.Error("the Rust key does not match the Rust signer certificate")
			}
			write("go-with-rust-key.json", must[*opki.Envelope](t)(opki.NewSigner(rustKey).Sign(artifact)).JSON())
			write("rust-trust.json", rustTrust.JSON())
			run("verify", "artifact", "--sig", "go-with-rust-key.json", "--publisher", "acme.com", "--trust", "rust-trust.json")
		})
	}
}
