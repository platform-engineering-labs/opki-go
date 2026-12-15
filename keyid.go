package opki

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// KeyID is the SHA-256 of a key's DER SubjectPublicKeyInfo, written as 64
// lowercase hex characters. It is the one identifier used in envelopes,
// certificates and DNS names.
type KeyID [32]byte

// KeyIDOfPublicKeyDER returns the KeyID of the key whose DER
// SubjectPublicKeyInfo this is.
func KeyIDOfPublicKeyDER(spkiDER []byte) KeyID {
	return KeyID(sha256.Sum256(spkiDER))
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// ParseKeyID parses the canonical text form: exactly 64 lowercase hex characters.
func ParseKeyID(s string) (KeyID, error) {
	var id KeyID
	if len(s) != 64 {
		return id, errorf(CodeInvalidKeyID, "invalid key id: must be 64 hex characters")
	}
	if !isLowerHex(s) {
		return id, errorf(CodeInvalidKeyID, "invalid key id: must be lowercase hex")
	}
	if _, err := hex.Decode(id[:], []byte(s)); err != nil {
		return id, errorf(CodeInvalidKeyID, "invalid key id: must be lowercase hex")
	}
	return id, nil
}

// String returns the 64-character hex form.
func (id KeyID) String() string { return hex.EncodeToString(id[:]) }

// Short returns the first 32 hex characters: the DNS label a certificate is
// published under.
func (id KeyID) Short() string { return hex.EncodeToString(id[:16]) }

func (id KeyID) MarshalText() ([]byte, error) { return []byte(id.String()), nil }

func (id *KeyID) UnmarshalText(text []byte) error {
	parsed, err := ParseKeyID(string(text))
	if err != nil {
		return err
	}
	*id = parsed
	return nil
}

func (id KeyID) MarshalJSON() ([]byte, error) { return json.Marshal(id.String()) }

func (id *KeyID) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return errorf(CodeInvalidKeyID, "invalid key id: not a string")
	}
	return id.UnmarshalText([]byte(s))
}
