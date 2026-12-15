package opki_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	opki "github.com/platform-engineering-labs/opki-go"
	"github.com/platform-engineering-labs/opki-go/ca"
)

var algorithms = []opki.Algorithm{opki.Ed25519, opki.ECDSAP256, opki.RSASHA256}

var artifact = []byte("an artifact\n")

func newKey(t testing.TB, alg opki.Algorithm) *opki.PrivateKey {
	t.Helper()
	var key *opki.PrivateKey
	var err error
	if alg == opki.RSASHA256 {
		key, err = opki.GenerateRSAKey(2048) // keeps the tests fast
	} else {
		key, err = opki.GenerateKey(alg)
	}
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func must[T any](t testing.TB) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func wantCode(t *testing.T, err error, code opki.Code, what string) {
	t.Helper()
	if !errors.Is(err, code) {
		t.Errorf("%s: got %v, want code %s", what, err, code)
	}
}

type pki struct {
	domain                        opki.Domain
	rootKey, issuerKey, signerKey *opki.PrivateKey
	root, issuer, signer          *opki.Certificate
}

func newPKI(t testing.TB, domain string, alg opki.Algorithm) *pki {
	t.Helper()
	p := &pki{domain: opki.MustParseDomain(domain), rootKey: newKey(t, alg), issuerKey: newKey(t, alg), signerKey: newKey(t, alg)}
	p.root = must[*opki.Certificate](t)(ca.Root(p.domain, p.rootKey, ca.Params{Name: "root"}))
	p.issuer = must[*opki.Certificate](t)(ca.Issuer(p.root, p.rootKey, p.issuerKey.PublicKeyDER(), ca.Params{Name: "issuer"}))
	p.signer = must[*opki.Certificate](t)(ca.Signer(p.issuer, p.issuerKey, p.signerKey.PublicKeyDER(), ca.Params{Name: "release"}))
	return p
}

func (p *pki) certs() []*opki.Certificate { return []*opki.Certificate{p.root, p.issuer, p.signer} }

func (p *pki) records(t testing.TB, authority opki.Domain) []opki.TXTRRset {
	t.Helper()
	return must[[]opki.TXTRRset](t)(opki.DesiredRecords(authority, p.certs(), 300, 3953))
}

func (p *pki) sign(t testing.TB) *opki.Envelope {
	t.Helper()
	return must[*opki.Envelope](t)(opki.NewSigner(p.signerKey).Sign(artifact))
}

// ---- identity types ----

func TestDomain(t *testing.T) {
	for input, want := range map[string]string{
		"formae.io":      "formae.io",
		"Formae.IO.":     "formae.io",
		"bücher.example": "xn--bcher-kva.example",
		"a-b.c0.example": "a-b.c0.example",
	} {
		got, err := opki.ParseDomain(input)
		if err != nil || got.String() != want {
			t.Errorf("ParseDomain(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{"", ".", "a..b", "_opki.formae.io", "-a.example", "a-.example", "a b.example", "*.example", strings.Repeat("a", 64) + ".example"} {
		_, err := opki.ParseDomain(input)
		wantCode(t, err, opki.CodeInvalidDomain, input)
	}
}

func TestKeyIDAndDigestText(t *testing.T) {
	id := opki.KeyIDOfPublicKeyDER([]byte("not really a key"))
	text := id.String()
	if parsed, err := opki.ParseKeyID(text); err != nil || parsed != id || id.Short() != text[:32] {
		t.Errorf("key id round trip failed: %v", err)
	}
	for _, bad := range []string{strings.ToUpper(strings.Repeat("ab", 32)), text[:62], text + "00", strings.Repeat("zz", 32)} {
		_, err := opki.ParseKeyID(bad)
		wantCode(t, err, opki.CodeInvalidKeyID, bad)
	}

	// SHA-512("abc"), FIPS 180-2
	const abc = "sha512:ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
	if got := opki.DigestOf([]byte("abc")).String(); got != abc {
		t.Errorf("digest of abc = %s", got)
	}
	big := bytes.Repeat([]byte{7}, 200_000)
	if streamed, err := opki.DigestReader(bytes.NewReader(big)); err != nil || streamed != opki.DigestOf(big) {
		t.Errorf("streamed digest differs: %v", err)
	}
	for _, bad := range []string{"sha256:00", strings.ToUpper(abc), abc[:100]} {
		_, err := opki.ParseDigest(bad)
		wantCode(t, err, opki.CodeInvalidDigest, bad)
	}
}

// ---- keys ----

func TestKeysSignAndRoundTrip(t *testing.T) {
	sizes := map[opki.Algorithm]int{opki.Ed25519: 64, opki.ECDSAP256: 64, opki.RSASHA256: 256}
	for _, alg := range algorithms {
		t.Run(string(alg), func(t *testing.T) {
			key := newKey(t, alg)
			if key.Algorithm() != alg {
				t.Fatalf("algorithm is %s", key.Algorithm())
			}
			if got := must[opki.Algorithm](t)(opki.KeyAlgorithm(key.PublicKeyDER())); got != alg {
				t.Errorf("public key algorithm is %s", got)
			}
			sig := must[[]byte](t)(key.Sign([]byte("message")))
			if len(sig) != sizes[alg] {
				t.Errorf("signature is %d bytes, want %d", len(sig), sizes[alg])
			}
			pemText := must[[]byte](t)(key.MarshalPEM())
			if !bytes.HasPrefix(pemText, []byte("-----BEGIN PRIVATE KEY-----\n")) {
				t.Errorf("unexpected PEM: %s", pemText)
			}
			again := must[*opki.PrivateKey](t)(opki.ParsePrivateKeyPEM(pemText))
			if again.KeyID() != key.KeyID() || again.Algorithm() != alg {
				t.Error("the reloaded key is a different key")
			}
		})
	}
	_, err := opki.ParsePrivateKeyPEM([]byte("not pem"))
	wantCode(t, err, opki.CodePEM, "not PEM")
	_, err = opki.ParsePrivateKeyDER([]byte{0x30, 0x00})
	wantCode(t, err, opki.CodeInvalidKey, "not a key")
	_, err = opki.GenerateRSAKey(1024)
	wantCode(t, err, opki.CodeRSAKeySize, "1024-bit RSA")
	_, err = opki.ParseAlgorithm("ml-dsa-65")
	wantCode(t, err, opki.CodeUnknownAlgorithm, "unknown algorithm")
	_, err = opki.ParseAlgorithm("ED25519")
	wantCode(t, err, opki.CodeUnknownAlgorithm, "uppercase algorithm")
}

// ---- envelope ----

func TestEnvelope(t *testing.T) {
	e := &opki.Envelope{
		Algorithm: opki.Ed25519,
		KeyID:     opki.KeyID(bytes.Repeat([]byte{0x9f}, 32)),
		SignedAt:  time.Date(2026, 12, 14, 15, 4, 5, 0, time.UTC),
		Digest:    opki.Digest(bytes.Repeat([]byte{0xab}, 64)),
		Signature: []byte{1, 2, 3, 4, 5},
	}
	want := "opki-signature-v1\nkey_id=" + strings.Repeat("9f", 32) + "\nsigned_at=2026-12-14T15:04:05Z\ndigest=sha512:" + strings.Repeat("ab", 64) + "\n"
	if string(e.SignedBytes()) != want {
		t.Errorf("preimage is %q", e.SignedBytes())
	}
	text := string(e.JSON())
	for _, part := range []string{`"v": 1`, `"signed_at": "2026-12-14T15:04:05Z"`, `"sig": "AQIDBAU="`} {
		if !strings.Contains(text, part) {
			t.Errorf("JSON lacks %s:\n%s", part, text)
		}
	}
	again := must[*opki.Envelope](t)(opki.ParseEnvelope(e.JSON()))
	if again.KeyID != e.KeyID || !again.SignedAt.Equal(e.SignedAt) || again.Digest != e.Digest || !bytes.Equal(again.Signature, e.Signature) {
		t.Error("JSON round trip changed the envelope")
	}
	// timestamps are written in UTC with whole seconds
	local := time.Date(2026, 12, 14, 17, 4, 5, 750_000_000, time.FixedZone("", 2*3600))
	signed := must[*opki.Envelope](t)(opki.SignDigest(opki.DigestOf(nil), newKey(t, opki.Ed25519), local))
	if !strings.Contains(string(signed.JSON()), `"signed_at": "2026-12-14T15:04:05Z"`) {
		t.Errorf("unexpected timestamp in %s", signed.JSON())
	}
}

// ---- snapshots ----

func TestSnapshotJSONAndMerge(t *testing.T) {
	p := newPKI(t, "formae.io", opki.Ed25519)
	now := time.Now().UTC().Truncate(time.Second)
	trust := &opki.DomainTrust{
		Domain: p.domain, Authority: p.domain, Roots: []opki.KeyID{p.root.KeyID()}, Certs: p.certs(),
		FetchedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour),
	}
	again := must[*opki.DomainTrust](t)(opki.ParseDomainTrust(trust.JSON()))
	if again.Domain != trust.Domain || len(again.Certs) != 3 || !again.Certs[2].Equal(p.signer) || !again.ExpiresAt.Equal(trust.ExpiresAt) {
		t.Error("JSON round trip changed the snapshot")
	}
	// RootsPEM holds exactly the listed roots
	if root := must[*opki.Certificate](t)(opki.ParseCertificatePEM(trust.RootsPEM())); !root.Equal(p.root) || bytes.Count(trust.RootsPEM(), []byte("BEGIN CERTIFICATE")) != 1 {
		t.Error("RootsPEM is not the root")
	}

	// a cache that knows only the roots grows as chains are resolved
	cache := trust.Clone()
	cache.Certs = nil
	cache.FetchedAt, cache.ExpiresAt = now.Add(-3*time.Hour), now.Add(3*time.Hour)
	if err := cache.Merge(trust); err != nil {
		t.Fatal(err)
	}
	// never fresher than its oldest part
	if len(cache.Certs) != 3 || !cache.FetchedAt.Equal(now.Add(-3*time.Hour)) || !cache.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Errorf("unexpected merge result: %d certs, %v to %v", len(cache.Certs), cache.FetchedAt, cache.ExpiresAt)
	}
	// a renewal replaces the certificate for the same key
	renewed := must[*opki.Certificate](t)(ca.Renew(p.signer, p.issuer, p.issuerKey, p.signer.NotAfter().Add(24*time.Hour)))
	newer := trust.Clone()
	newer.Certs = []*opki.Certificate{renewed}
	if err := cache.Merge(newer); err != nil || len(cache.Certs) != 3 || !cache.Cert(p.signer.KeyID()).Equal(renewed) {
		t.Errorf("renewal was not merged in place: %v", err)
	}
	// other domains and other authorities do not mix
	foreign := trust.Clone()
	foreign.Domain = opki.MustParseDomain("example.com")
	wantCode(t, cache.Merge(foreign), opki.CodeTrustMerge, "another domain")
	elsewhere := trust.Clone()
	elsewhere.Authority = opki.MustParseDomain("hosted.example.com")
	wantCode(t, cache.Merge(elsewhere), opki.CodeTrustMerge, "another authority")
}

// ---- records ----

func TestDesiredRecordsRoundTrip(t *testing.T) {
	authority := opki.MustParseDomain("formae.io")
	for _, alg := range algorithms {
		p := newPKI(t, "formae.io", alg)
		sets := p.records(t, authority)
		if len(sets) != 4 || sets[0].Name != "_opki.formae.io" || sets[0].Values[0] != "v=opki1; k=root; id="+p.root.KeyID().String() {
			t.Fatalf("%s: unexpected record sets: %+v", alg, sets[0])
		}
		published := must[opki.Published](t)(opki.ParsePublished(authority, sets[0].Values))
		if published.IsDelegate() || len(published.Roots) != 1 || published.Roots[0] != p.root.KeyID() {
			t.Errorf("%s: root list does not round trip", alg)
		}
		for _, cert := range p.certs() {
			set := findSet(t, sets, opki.CertName(authority, cert.KeyID()))
			if len(set.Values) != 1 || !strings.HasPrefix(set.Values[0], "v=opki1; k=cert; p=1/1; c=") {
				t.Errorf("%s: every v1 certificate fits in one part, got %d", alg, len(set.Values))
			}
			if got := must[*opki.Certificate](t)(opki.ParseCert(cert.KeyID(), set.Values)); !got.Equal(cert) {
				t.Errorf("%s: certificate does not round trip", alg)
			}
		}
	}
}

func findSet(t testing.TB, sets []opki.TXTRRset, name string) opki.TXTRRset {
	t.Helper()
	for _, s := range sets {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no record set named %s", name)
	return opki.TXTRRset{}
}

func TestCertificatesAreCutToFit(t *testing.T) {
	p := newPKI(t, "formae.io", opki.RSASHA256)
	authority := opki.MustParseDomain("formae.io")
	for _, max := range []int{200, 255, 400, 1000} {
		sets := must[[]opki.TXTRRset](t)(opki.DesiredRecords(authority, []*opki.Certificate{p.signer}, 60, max))
		values := sets[0].Values
		if len(values) < 2 {
			t.Fatalf("max %d: expected several parts", max)
		}
		for i, v := range values {
			if len(v) > max || !strings.HasPrefix(v, "v=opki1; k=cert; p="+itoa(i+1)+"/"+itoa(len(values))+"; c=") {
				t.Errorf("max %d: bad part %d: %.40s", max, i+1, v)
			}
		}
		reversed := append([]string(nil), values...)
		for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
			reversed[i], reversed[j] = reversed[j], reversed[i]
		}
		if got := must[*opki.Certificate](t)(opki.ParseCert(p.signer.KeyID(), reversed)); !got.Equal(p.signer) {
			t.Errorf("max %d: reassembly failed", max)
		}
	}
	_, err := opki.DesiredRecords(authority, []*opki.Certificate{p.signer}, 60, 20)
	wantCode(t, err, opki.CodeRecordTooLarge, "too small to hold anything")
	_, err = opki.DesiredRecords(authority, []*opki.Certificate{p.signer, p.signer}, 60, 3953)
	wantCode(t, err, opki.CodeRecord, "the same key twice")
}

func itoa(n int) string { return string(rune('0' + n)) }

func TestTXTPresentation(t *testing.T) {
	long := "v=opki1; k=cert; p=1/1; c=" + strings.Repeat("A", 600)
	quoted := opki.TXTPresentation(long)
	if parts := strings.Split(quoted, `" "`); len(parts) != 3 || len(parts[0]) != 256 {
		t.Errorf("unexpected split: %d parts", len(parts))
	}
	// a full-size value lands exactly on Route 53's limit
	if got := len(opki.TXTPresentation(strings.Repeat("A", 3953))); got != 4000 {
		t.Errorf("a full value is %d characters quoted", got)
	}
	if got := opki.TXTPresentation(`a "b" \`); got != `"a \"b\" \\"` {
		t.Errorf("escaping: %s", got)
	}
}

// ---- planning ----

func TestPublishThenNothingThenRevoke(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t, "formae.io", opki.Ed25519)
	zone := opki.NewMemoryBackend()

	desired := p.records(t, p.domain)
	changes := must[[]opki.Change](t)(opki.Plan(ctx, zone, p.domain, desired))
	if len(changes) != 4 {
		t.Fatalf("first publish: %d changes", len(changes))
	}
	for _, c := range changes {
		if c.IsDelete() {
			t.Errorf("first publish deletes %s", c.Name)
		}
	}
	if err := zone.Apply(ctx, changes); err != nil {
		t.Fatal(err)
	}
	if again := must[[]opki.Change](t)(opki.Plan(ctx, zone, p.domain, desired)); len(again) != 0 {
		t.Errorf("publishing again changes %d things", len(again))
	}

	// revoking the signer is deleting its record, and only that
	desired = must[[]opki.TXTRRset](t)(opki.DesiredRecords(p.domain, p.certs()[:2], 300, 3953))
	changes = must[[]opki.Change](t)(opki.Plan(ctx, zone, p.domain, desired))
	if len(changes) != 1 || !changes[0].IsDelete() || changes[0].Name != opki.CertName(p.domain, p.signer.KeyID()) {
		t.Errorf("unexpected revocation plan: %+v", changes)
	}

	// a TTL change is an update of everything
	desired = must[[]opki.TXTRRset](t)(opki.DesiredRecords(p.domain, p.certs(), 60, 3953))
	if changes = must[[]opki.Change](t)(opki.Plan(ctx, zone, p.domain, desired)); len(changes) != 4 {
		t.Errorf("TTL change: %d changes", len(changes))
	}
}

func TestPlanTouchesOnlyItsOwnRecords(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t, "formae.io", opki.Ed25519)
	zone := opki.NewMemoryBackend()
	stale := strings.Repeat("0", 32) + "._opki.formae.io"
	others := []string{"formae.io", "_dmarc.formae.io", "challenge._opki.formae.io", "_opki.sub.formae.io", "x_opki.formae.io"}
	zone.Insert(opki.TXTRRset{Name: "formae.io", TTL: 300, Values: []string{"v=spf1 -all"}})
	zone.Insert(opki.TXTRRset{Name: "_dmarc.formae.io", TTL: 300, Values: []string{"v=DMARC1; p=reject"}})
	zone.Insert(opki.TXTRRset{Name: "challenge._opki.formae.io", TTL: 300, Values: []string{"someone else's token"}})
	zone.Insert(opki.TXTRRset{Name: "_opki.sub.formae.io", TTL: 300, Values: []string{"v=opki1; k=root; id=00"}})
	zone.Insert(opki.TXTRRset{Name: "x_opki.formae.io", TTL: 300, Values: []string{"v=opki1; k=root; id=00"}})
	zone.Insert(opki.TXTRRset{Name: stale, TTL: 300, Values: []string{"v=opki1; k=cert; p=1/1; c=AAAA"}})

	desired := must[[]opki.TXTRRset](t)(opki.DesiredRecords(p.domain, []*opki.Certificate{p.root}, 300, 3953))
	changes := must[[]opki.Change](t)(opki.Plan(ctx, zone, p.domain, desired))
	var deleted []string
	for _, c := range changes {
		if c.IsDelete() {
			deleted = append(deleted, c.Name)
		}
	}
	if len(deleted) != 1 || deleted[0] != stale {
		t.Errorf("deletes %v, want only the stale opki record", deleted)
	}
	if err := zone.Apply(ctx, changes); err != nil {
		t.Fatal(err)
	}
	for _, name := range others {
		if _, ok := zone.Get(name); !ok {
			t.Errorf("%s must be left alone", name)
		}
	}
}

func TestPlanChecksLimitsFirst(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t, "formae.io", opki.RSASHA256)
	desired := must[[]opki.TXTRRset](t)(opki.DesiredRecords(p.domain, []*opki.Certificate{p.signer}, 300, 3953))
	_, err := opki.Plan(ctx, opki.NewMemoryBackendWithLimits(255, 100_000), p.domain, desired)
	wantCode(t, err, opki.CodeRecordTooLarge, "value limit")
	_, err = opki.Plan(ctx, opki.NewMemoryBackendWithLimits(3953, 500), p.domain, desired)
	wantCode(t, err, opki.CodeRecordTooLarge, "record set limit")
	_, err = opki.Plan(ctx, opki.NewMemoryBackend(), p.domain, []opki.TXTRRset{{Name: "www.formae.io", TTL: 300, Values: []string{"v=opki1; k=root; id=00"}}})
	wantCode(t, err, opki.CodeRecord, "a record outside _opki")
}

// ---- a fake validated zone, for the lookup logic and the Verifier ----

type zone struct {
	mu       sync.Mutex
	sets     map[string]opki.TXTRRset
	failing  map[string]bool
	unsigned string
	queries  int
}

func newZone() *zone { return &zone{sets: map[string]opki.TXTRRset{}, failing: map[string]bool{}} }

func (z *zone) publish(sets ...opki.TXTRRset) {
	z.mu.Lock()
	defer z.mu.Unlock()
	for _, s := range sets {
		z.sets[s.Name] = s
	}
}

func (z *zone) remove(name string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	delete(z.sets, name)
}

func (z *zone) count() int {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.queries
}

func (z *zone) LookupTXT(_ context.Context, name string) (opki.TXTAnswer, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.queries++
	if z.failing[name] {
		return opki.TXTAnswer{}, &opki.Error{Code: opki.CodeLookup, Message: name + ": timed out"}
	}
	if z.unsigned != "" && strings.HasSuffix(name, z.unsigned) {
		return opki.TXTAnswer{}, &opki.Error{Code: opki.CodeUnsigned, Message: name + " is not in a DNSSEC-signed zone"}
	}
	if set, ok := z.sets[name]; ok {
		return opki.TXTAnswer{Values: set.Values, TTL: set.TTL}, nil
	}
	return opki.TXTAnswer{Absent: true, TTL: 60}, nil
}

func newVerifier(t testing.TB, z *zone, options ...opki.VerifierOption) *opki.Verifier {
	t.Helper()
	return must[*opki.Verifier](t)(opki.NewVerifier(append([]opki.VerifierOption{opki.WithLookup(z)}, options...)...))
}
