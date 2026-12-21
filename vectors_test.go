package opki_test

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	opki "github.com/platform-engineering-labs/opki-go"
	pelz "github.com/platform-engineering-labs/pelz-go"
	"github.com/platform-engineering-labs/pelz-go/vectortest"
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

func (c *verifyCase) run() error {
	publisher, err := opki.ParseDomain(c.Publisher)
	if err != nil {
		return err
	}
	envelope, err := opki.ParseEnvelope(c.Envelope)
	if err != nil {
		return err
	}
	artifact, err := base64.StdEncoding.DecodeString(c.ArtifactB64)
	if err != nil {
		return err
	}
	policy := opki.VerifyPolicy{Now: c.Now, MaxClockSkew: time.Duration(c.MaxClockSkewSecs) * time.Second}
	if c.MaxTrustAgeSeconds != nil {
		policy.MaxTrustAge = time.Duration(*c.MaxTrustAgeSeconds) * time.Second
	}
	_, err = opki.VerifyDigest(opki.DigestOf(artifact), envelope, publisher, &c.Trust, policy)
	return err
}

func TestVerifyVectors(t *testing.T) {
	vectortest.Run(t, "testdata/vectors/verify.json", 40,
		func(c verifyCase) string { return c.Name },
		func(t *testing.T, c verifyCase) {
			err := c.run()
			if got := pelz.Outcome(err); got != c.Expect {
				t.Errorf("got %q, want %q (error: %v)", got, c.Expect, err)
			}
		})
}
