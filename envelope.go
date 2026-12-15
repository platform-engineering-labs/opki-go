package opki

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"time"
)

// EnvelopeVersion is the only envelope version there is.
const EnvelopeVersion = 1

// timestampLayout is RFC 3339 in UTC with whole seconds and a Z suffix: the one
// spelling opki writes and accepts.
const timestampLayout = "2006-01-02T15:04:05Z"

func formatTimestamp(t time.Time) string { return t.UTC().Format(timestampLayout) }

func parseTimestamp(s string) (time.Time, bool) {
	t, err := time.Parse(timestampLayout, s)
	// time.Parse is lenient in places (a fractional second after the seconds
	// field, for one); round-tripping makes the check exact
	if err != nil || formatTimestamp(t) != s {
		return time.Time{}, false
	}
	return t, true
}

func wholeSeconds(t time.Time) time.Time { return t.UTC().Truncate(time.Second) }

// Envelope is the detached signature for one artifact by one signer.
//
// It names the signing key and nothing else: no certificates and no publisher.
type Envelope struct {
	Algorithm Algorithm
	KeyID     KeyID
	SignedAt  time.Time
	Digest    Digest
	Signature []byte
}

type envelopeWire struct {
	V        uint64 `json:"v"`
	Alg      string `json:"alg"`
	KeyID    string `json:"key_id"`
	SignedAt string `json:"signed_at"`
	Digest   string `json:"digest"`
	Sig      string `json:"sig"`
}

// Preimage returns the exact bytes a signature is computed over.
func Preimage(keyID KeyID, signedAt time.Time, digest Digest) []byte {
	return []byte("opki-signature-v1\nkey_id=" + keyID.String() +
		"\nsigned_at=" + formatTimestamp(signedAt) +
		"\ndigest=" + digest.String() + "\n")
}

// SignedBytes returns the bytes this envelope's signature must verify over.
func (e *Envelope) SignedBytes() []byte { return Preimage(e.KeyID, e.SignedAt, e.Digest) }

func (e *Envelope) wire() envelopeWire {
	return envelopeWire{
		V:        EnvelopeVersion,
		Alg:      string(e.Algorithm),
		KeyID:    e.KeyID.String(),
		SignedAt: formatTimestamp(e.SignedAt),
		Digest:   e.Digest.String(),
		Sig:      base64.StdEncoding.EncodeToString(e.Signature),
	}
}

// MarshalJSON writes the envelope in its file form, on one line.
func (e Envelope) MarshalJSON() ([]byte, error) { return json.Marshal(e.wire()) }

// JSON returns the envelope as it is written to a ".opki.json" file: indented,
// with a trailing newline.
func (e *Envelope) JSON() []byte {
	out, err := json.MarshalIndent(e.wire(), "", "  ")
	if err != nil {
		panic(err) // strings and a number always marshal
	}
	return append(out, '\n')
}

// ParseEnvelope parses an envelope. Unknown fields are ignored; an unknown
// version is rejected.
func ParseEnvelope(data []byte) (*Envelope, error) {
	bad := func(why string) (*Envelope, error) {
		return nil, errorf(CodeEnvelope, "invalid signature envelope: %s", why)
	}
	// the version decides how everything else is read, so look at it first
	var probe struct {
		V json.RawMessage `json:"v"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return bad(err.Error())
	}
	var version uint64
	if probe.V == nil || bytes.HasPrefix(bytes.TrimSpace(probe.V), []byte(`"`)) || json.Unmarshal(probe.V, &version) != nil {
		return bad("missing or malformed version")
	}
	if version != EnvelopeVersion {
		return nil, errorf(CodeUnsupportedVersion, "unsupported envelope version %d", version)
	}
	var wire envelopeWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return bad(err.Error())
	}
	alg, err := ParseAlgorithm(wire.Alg)
	if err != nil {
		return nil, err
	}
	keyID, err := ParseKeyID(wire.KeyID)
	if err != nil {
		return nil, err
	}
	signedAt, ok := parseTimestamp(wire.SignedAt)
	if !ok {
		return bad("signed_at must be RFC 3339 in UTC with whole seconds, like 2026-12-14T15:04:05Z")
	}
	digest, err := ParseDigest(wire.Digest)
	if err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(wire.Sig)
	if err != nil {
		return bad("sig is not standard base64")
	}
	return &Envelope{Algorithm: alg, KeyID: keyID, SignedAt: signedAt, Digest: digest, Signature: sig}, nil
}

func (e *Envelope) UnmarshalJSON(data []byte) error {
	parsed, err := ParseEnvelope(data)
	if err != nil {
		return err
	}
	*e = *parsed
	return nil
}

// SignDigest signs a digest with key, dated signedAt (truncated to whole seconds).
//
// It reads no clock, and needs only the key, because the certificate is in DNS.
func SignDigest(digest Digest, key *PrivateKey, signedAt time.Time) (*Envelope, error) {
	signedAt = wholeSeconds(signedAt)
	keyID := key.KeyID()
	sig, err := key.Sign(Preimage(keyID, signedAt, digest))
	if err != nil {
		return nil, err
	}
	return &Envelope{Algorithm: key.Algorithm(), KeyID: keyID, SignedAt: signedAt, Digest: digest, Signature: sig}, nil
}
