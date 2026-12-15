package opki_test

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"

	opki "github.com/platform-engineering-labs/opki-go"
)

// The vectors are shared with the Rust implementation, which generates them.
// Both must give the same outcome for every case.

type verifyCase struct {
	Name               string           `json:"name"`
	Step               int              `json:"step"`
	Publisher          string           `json:"publisher"`
	ArtifactB64        string           `json:"artifact_b64"`
	Envelope           json.RawMessage  `json:"envelope"`
	Trust              opki.DomainTrust `json:"trust"`
	Now                time.Time        `json:"now"`
	MaxClockSkewSecs   int64            `json:"max_clock_skew_seconds"`
	MaxTrustAgeSeconds *int64           `json:"max_trust_age_seconds"`
	Expect             string           `json:"expect"`
}

func (c *verifyCase) run() (string, error) {
	publisher, err := opki.ParseDomain(c.Publisher)
	if err != nil {
		return string(opki.CodeOf(err)), err
	}
	envelope, err := opki.ParseEnvelope(c.Envelope)
	if err != nil {
		return string(opki.CodeOf(err)), err
	}
	artifact, err := base64.StdEncoding.DecodeString(c.ArtifactB64)
	if err != nil {
		return "", err
	}
	policy := opki.VerifyPolicy{Now: c.Now, MaxClockSkew: time.Duration(c.MaxClockSkewSecs) * time.Second}
	if c.MaxTrustAgeSeconds != nil {
		policy.MaxTrustAge = time.Duration(*c.MaxTrustAgeSeconds) * time.Second
	}
	if _, err := opki.VerifyDigest(opki.DigestOf(artifact), envelope, publisher, &c.Trust, policy); err != nil {
		return string(opki.CodeOf(err)), err
	}
	return "ok", nil
}

func TestVerifyVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/vectors/verify.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []verifyCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 40 {
		t.Fatalf("only %d cases: the vector file looks truncated", len(cases))
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			got, err := c.run()
			if got != c.Expect {
				t.Errorf("got %q, want %q (error: %v)", got, c.Expect, err)
			}
		})
	}
}
