package opki

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const recordVersion = "opki1"

// maxParts is the most parts a certificate record may have. It is far more
// than any provider allows; it only bounds what a reader will try to reassemble.
const maxParts = 64

// TXTRRset is one TXT record set: every value published at a name.
//
// Name is fully qualified, lowercase, without a trailing dot. Each value is
// the logical content of one TXT record; cutting it into 255-byte strings is
// the backend's job. The order of values means nothing.
type TXTRRset struct {
	Name   string   `json:"name"`
	TTL    uint32   `json:"ttl"`
	Values []string `json:"values"`
}

// OpkiName returns "_opki.<domain>": where a domain's root list, or its
// delegate record, lives.
func OpkiName(domain Domain) string { return "_opki." + domain.String() }

// CertName returns "<short-id>._opki.<authority>": where the certificate for a
// key is published.
func CertName(authority Domain, id KeyID) string {
	return id.Short() + "._opki." + authority.String()
}

func recordError(format string, args ...any) error {
	return errorf(CodeRecord, "malformed opki DNS record: "+format, args...)
}

// certValues cuts data into the fewest parts whose full record value fits maxValueLen.
func certValues(data string, maxValueLen int) ([]string, error) {
	for n := 1; n <= maxParts; n++ {
		// the longest header any part of an n-part record has
		header := len(fmt.Sprintf("v=%s; k=cert; p=%d/%d; c=", recordVersion, n, n))
		room := maxValueLen - header
		if room <= 0 {
			break
		}
		if len(data) > room*n {
			continue
		}
		size := (len(data) + n - 1) / n
		values := make([]string, 0, n)
		for i := 0; i*size < len(data); i++ {
			end := min((i+1)*size, len(data))
			values = append(values, fmt.Sprintf("v=%s; k=cert; p=%d/%d; c=%s", recordVersion, i+1, n, data[i*size:end]))
		}
		return values, nil
	}
	return nil, errorf(CodeRecordTooLarge, "record too large: a certificate does not fit in %d values of %d characters", maxParts, maxValueLen)
}

// DesiredRecords returns the record sets that publish certs under authority:
// the root list naming every root among them, then one set per certificate in
// KeyID order.
//
// The certificates say which domain they belong to; authority is only where
// they are published. maxValueLen is the provider's limit on one value.
func DesiredRecords(authority Domain, certs []*Certificate, ttl uint32, maxValueLen int) ([]TXTRRset, error) {
	sorted := slices.Clone(certs)
	slices.SortFunc(sorted, func(a, b *Certificate) int { return strings.Compare(a.KeyID().String(), b.KeyID().String()) })
	for i := 1; i < len(sorted); i++ {
		switch a, b := sorted[i-1].KeyID(), sorted[i].KeyID(); {
		case a == b:
			return nil, recordError("two certificates for key %s: a key has one certificate at a time", a)
		case a.Short() == b.Short():
			// short ids are what name the records, so they must not collide either
			return nil, recordError("two keys share the short id %s", a.Short())
		}
	}

	var sets []TXTRRset
	var roots []string
	for _, cert := range sorted {
		if cert.Role() == RoleRoot {
			roots = append(roots, fmt.Sprintf("v=%s; k=root; id=%s", recordVersion, cert.KeyID()))
		}
	}
	if len(roots) > 0 {
		sets = append(sets, TXTRRset{Name: OpkiName(authority), TTL: ttl, Values: roots})
	}
	for _, cert := range sorted {
		values, err := certValues(base64.StdEncoding.EncodeToString(cert.DER()), maxValueLen)
		if err != nil {
			return nil, err
		}
		sets = append(sets, TXTRRset{Name: CertName(authority, cert.KeyID()), TTL: ttl, Values: values})
	}
	return sets, nil
}

// DelegateRecord returns the record a domain publishes to say its certificates
// live under authority.
func DelegateRecord(domain, authority Domain, ttl uint32) TXTRRset {
	return TXTRRset{
		Name:   OpkiName(domain),
		TTL:    ttl,
		Values: []string{fmt.Sprintf("v=%s; k=delegate; d=%s", recordVersion, authority)},
	}
}

// parseTags returns the tags of one opki record, or nil if the value is not an
// opki record of a version this code reads (which is then ignored, so the
// format can grow).
func parseTags(value string) (map[string]string, error) {
	tags := map[string]string{}
	for i, pair := range strings.Split(value, ";") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue // a trailing separator is fine
		}
		tag, val, ok := strings.Cut(pair, "=")
		if !ok {
			if i == 0 {
				return nil, nil
			}
			return nil, recordError("malformed tag %q", pair)
		}
		tag, val = strings.TrimSpace(tag), strings.TrimSpace(val)
		if i == 0 && (tag != "v" || val != recordVersion) {
			return nil, nil
		}
		if _, dup := tags[tag]; dup {
			return nil, recordError("tag %q appears twice", tag)
		}
		tags[tag] = val
	}
	if len(tags) == 0 {
		return nil, nil
	}
	return tags, nil
}

// Published is what an "_opki.<domain>" name says: either the domain's own
// root list, or the authority it delegates to. Exactly one of the two is set.
type Published struct {
	// Roots is the domain's root list, sorted, when it publishes its own certificates.
	Roots []KeyID
	// Delegate is the authority the domain's certificates are published under
	// instead. It is the zero Domain when the domain does not delegate.
	Delegate Domain
}

// IsDelegate reports whether the name holds a delegate record.
func (p Published) IsDelegate() bool { return !p.Delegate.IsZero() }

// ParsePublished reads the record set at "_opki.<domain>".
//
// It fails closed: more than one delegate record, a delegate record next to
// root records, or anything malformed is an error. Values that are not opki
// records are ignored.
func ParsePublished(domain Domain, values []string) (Published, error) {
	var roots []KeyID
	var delegates []Domain
	for _, value := range values {
		tags, err := parseTags(value)
		if err != nil {
			return Published{}, err
		}
		if tags == nil {
			continue
		}
		kind, ok := tags["k"]
		if !ok {
			return Published{}, recordError("record without a k")
		}
		switch kind {
		case "root":
			text, ok := tags["id"]
			if !ok {
				return Published{}, recordError("root record without an id")
			}
			id, err := ParseKeyID(text)
			if err != nil {
				return Published{}, recordError("root record with a malformed id")
			}
			roots = append(roots, id)
		case "delegate":
			d, ok := tags["d"]
			if !ok {
				return Published{}, recordError("delegate record without a d")
			}
			authority, err := ParseDomain(d)
			if err != nil {
				return Published{}, errorf(CodeDelegation, "invalid delegation: %q is not a valid domain", d)
			}
			if authority.String() != d {
				return Published{}, errorf(CodeDelegation, "invalid delegation: %q is not in normalised form", d)
			}
			delegates = append(delegates, authority)
		}
	}
	switch {
	case len(roots) == 0 && len(delegates) == 0:
		return Published{}, errorf(CodeNoOpkiRecords, "%s publishes no opki records", domain)
	case len(delegates) == 0:
		return Published{Roots: sortKeyIDs(roots)}, nil
	case len(roots) > 0:
		return Published{}, errorf(CodeDelegation, "invalid delegation: a delegate record next to root records")
	case len(delegates) > 1:
		return Published{}, errorf(CodeDelegation, "invalid delegation: more than one delegate record")
	case delegates[0] == domain:
		return Published{}, errorf(CodeDelegation, "invalid delegation: a domain cannot delegate to itself")
	}
	return Published{Delegate: delegates[0]}, nil
}

// partNumber parses a plain decimal number: no sign, no leading zero, at most three digits.
func partNumber(s string) (int, bool) {
	if s == "" || len(s) > 3 || s[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

// ParseCert reassembles the certificate published at a certificate name and
// checks that it is the one for expected.
func ParseCert(expected KeyID, values []string) (*Certificate, error) {
	parts := map[int]string{}
	total := 0
	for _, value := range values {
		tags, err := parseTags(value)
		if err != nil {
			return nil, err
		}
		if tags == nil {
			continue
		}
		kind, ok := tags["k"]
		if !ok {
			return nil, recordError("record without a k")
		}
		if kind != "cert" {
			continue
		}
		p, ok := tags["p"]
		if !ok {
			return nil, recordError("certificate record without a p")
		}
		iText, nText, _ := strings.Cut(p, "/")
		i, okI := partNumber(iText)
		n, okN := partNumber(nText)
		if !okI || !okN {
			return nil, recordError("malformed part number %q", p)
		}
		if n > maxParts || i > n {
			return nil, recordError("part number %q out of range", p)
		}
		if total == 0 {
			total = n
		} else if total != n {
			return nil, recordError("parts disagree about how many there are")
		}
		c, ok := tags["c"]
		if !ok {
			return nil, recordError("certificate record without a c")
		}
		if _, dup := parts[i]; dup {
			return nil, recordError("part %d appears twice", i)
		}
		parts[i] = c
	}
	if total == 0 {
		return nil, recordError("no certificate record at this name")
	}
	if len(parts) != total {
		return nil, recordError("%d of %d parts are present", len(parts), total)
	}
	var joined strings.Builder
	for i := 1; i <= total; i++ {
		joined.WriteString(parts[i])
	}
	der, err := base64.StdEncoding.Strict().DecodeString(joined.String())
	if err != nil {
		return nil, recordError("certificate is not valid base64")
	}
	cert, err := ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if cert.KeyID() != expected {
		return nil, errorf(CodeKeyIDMismatch, "the certificate published for key %s is for key %s", expected, cert.KeyID())
	}
	return cert, nil
}

// TXTPresentation returns a TXT value in DNS presentation form, as a zone file
// or Route 53 wants it: 255-byte strings, each quoted, separated by spaces.
func TXTPresentation(value string) string {
	if value == "" {
		return `""`
	}
	var out strings.Builder
	for start := 0; start < len(value); start += 255 {
		if start > 0 {
			out.WriteByte(' ')
		}
		out.WriteByte('"')
		for _, b := range []byte(value[start:min(start+255, len(value))]) {
			switch {
			case b == '"' || b == '\\':
				out.WriteByte('\\')
				out.WriteByte(b)
			case b >= 0x20 && b <= 0x7e:
				out.WriteByte(b)
			default:
				fmt.Fprintf(&out, "\\%03o", b)
			}
		}
		out.WriteByte('"')
	}
	return out.String()
}
