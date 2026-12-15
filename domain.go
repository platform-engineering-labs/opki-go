package opki

import (
	"strings"

	"golang.org/x/net/idna"
)

// Domain is a DNS domain name, normalised: lowercase, IDNA A-labels, no
// trailing dot. It is the unit of trust; in the signing layer the same type is
// the publisher.
//
// The zero value is not a valid domain. Obtain one with [ParseDomain].
type Domain struct {
	name string
}

var idnaProfile = idna.New(idna.MapForLookup(), idna.Transitional(false))

// ParseDomain normalises and validates a domain name.
func ParseDomain(s string) (Domain, error) {
	bad := func(why string) (Domain, error) {
		return Domain{}, errorf(CodeInvalidDomain, "invalid domain name %q: %s", s, why)
	}
	trimmed := strings.TrimSuffix(s, ".")
	if trimmed == "" {
		return bad("empty")
	}
	ascii, err := idnaProfile.ToASCII(trimmed)
	if err != nil {
		return bad("not a valid IDNA name")
	}
	if len(ascii) > 253 {
		return bad("longer than 253 characters")
	}
	for _, label := range strings.Split(ascii, ".") {
		if label == "" || len(label) > 63 {
			return bad("labels must be 1 to 63 characters")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' {
				return bad("labels may contain only letters, digits and hyphens")
			}
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return bad("labels must not start or end with a hyphen")
		}
	}
	return Domain{name: ascii}, nil
}

// MustParseDomain is ParseDomain for names known to be valid. It panics otherwise.
func MustParseDomain(s string) Domain {
	d, err := ParseDomain(s)
	if err != nil {
		panic(err)
	}
	return d
}

// String returns the normalised name.
func (d Domain) String() string { return d.name }

// IsZero reports whether d is the zero value, which is not a domain.
func (d Domain) IsZero() bool { return d.name == "" }

func (d Domain) MarshalText() ([]byte, error) { return []byte(d.name), nil }

func (d *Domain) UnmarshalText(text []byte) error {
	parsed, err := ParseDomain(string(text))
	if err != nil {
		return err
	}
	*d = parsed
	return nil
}
