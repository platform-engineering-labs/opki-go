package opki

import (
	"encoding/base64"
	"fmt"
	"slices"
	"sort"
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

// maxURI is the longest URI a record may carry.
const maxURI = 2048

// RepoName returns "_repo._opki.<authority>": where a domain's repository
// records are published.
func RepoName(authority Domain) string { return "_repo._opki." + authority.String() }

// SigName returns "<name>._sig._opki.<authority>": where the signatures over
// the builds of a named file are published.
//
// It fails if name is not a DNS label: 1 to 63 characters of a-z, 0-9 and
// '-', not starting or ending with a hyphen.
func SigName(authority Domain, name string) (string, error) {
	if err := checkLabel(name); err != nil {
		return "", err
	}
	return name + "._sig._opki." + authority.String(), nil
}

// checkLabel checks a name that is used as one DNS label.
func checkLabel(name string) error {
	if len(name) == 0 || len(name) > 63 {
		return errorf(CodeInvalidName, "invalid name: must be 1 to 63 characters")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' {
			return errorf(CodeInvalidName, "invalid name: may contain only lowercase letters, digits and hyphens")
		}
	}
	if name[0] == '-' || name[len(name)-1] == '-' {
		return errorf(CodeInvalidName, "invalid name: must not start or end with a hyphen")
	}
	return nil
}

// isTagText reports whether every byte is a visible ASCII character other
// than ';', which separates the tags of a record.
func isTagText(text string) bool {
	for i := 0; i < len(text); i++ {
		if c := text[i]; c < 0x21 || c > 0x7e || c == ';' {
			return false
		}
	}
	return true
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// checkURI checks a location as a record carries it: a URI with a scheme,
// opaque beyond that. It returns what is wrong, or "".
func checkURI(uri string) string {
	if len(uri) > maxURI {
		return "the URI is longer than 2048 characters"
	}
	if !isTagText(uri) {
		return "the URI has whitespace, a ';' or a character that is not visible ASCII"
	}
	scheme, rest, found := strings.Cut(uri, ":")
	if !found || scheme == "" || !isLetter(scheme[0]) {
		return "the URI has no scheme"
	}
	for i := 1; i < len(scheme); i++ {
		c := scheme[i]
		if !isLetter(c) && !(c >= '0' && c <= '9') && c != '+' && c != '-' && c != '.' {
			return "the URI has no scheme"
		}
	}
	if rest == "" {
		return "the URI has nothing after its scheme"
	}
	return ""
}

// Repo is a repository a domain publishes: a name, and where it is.
//
// The URI is opaque here. What its scheme and path mean is for whoever uses
// the repository.
type Repo struct {
	// Name is 1 to 63 characters of a-z, 0-9 and '-'.
	Name string `json:"name"`
	URI  string `json:"uri"`
}

// NewRepo returns a repository. It fails if the name is not a label, or the
// URI has no scheme or has a character a record cannot hold.
func NewRepo(name, uri string) (Repo, error) {
	if err := checkLabel(name); err != nil {
		return Repo{}, err
	}
	if why := checkURI(uri); why != "" {
		return Repo{}, recordError("%s", why)
	}
	return Repo{Name: name, URI: uri}, nil
}

// RepoRecords returns the record set that publishes a domain's repositories
// under authority. It fails if there are none, a repository is not valid, or
// two have the same name.
func RepoRecords(authority Domain, repos []Repo, ttl uint32) (TXTRRset, error) {
	if len(repos) == 0 {
		return TXTRRset{}, recordError("there are no repositories to publish")
	}
	names := map[string]bool{}
	set := TXTRRset{Name: RepoName(authority), TTL: ttl}
	for _, repo := range repos {
		if _, err := NewRepo(repo.Name, repo.URI); err != nil {
			return TXTRRset{}, err
		}
		if names[repo.Name] {
			return TXTRRset{}, recordError("two repositories are named %q", repo.Name)
		}
		names[repo.Name] = true
		set.Values = append(set.Values, fmt.Sprintf("v=%s; k=repo; n=%s; u=%s", recordVersion, repo.Name, repo.URI))
	}
	return set, nil
}

// ParseRepos reads the record set at "_repo._opki.<authority>": the
// repositories, by name.
//
// It fails closed: a malformed repository record, or two with the same name,
// is an error. Values that are not repository records are ignored.
func ParseRepos(values []string) ([]Repo, error) {
	byName := map[string]Repo{}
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
		if kind != "repo" {
			continue
		}
		name, ok := tags["n"]
		if !ok {
			return nil, recordError("repository record without an n")
		}
		uri, ok := tags["u"]
		if !ok {
			return nil, recordError("repository record without a u")
		}
		if checkLabel(name) != nil {
			return nil, recordError("%q is not a repository name", name)
		}
		if why := checkURI(uri); why != "" {
			return nil, recordError("%s", why)
		}
		if _, dup := byName[name]; dup {
			return nil, recordError("two repositories are named %q", name)
		}
		byName[name] = Repo{Name: name, URI: uri}
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	repos := make([]Repo, 0, len(names))
	for _, name := range names {
		repos = append(repos, byName[name])
	}
	return repos, nil
}

// signedTags are the tags of a signature record that say where the file is
// and who signed it.
var signedTags = map[string]bool{"v": true, "k": true, "u": true, "alg": true, "id": true, "at": true, "d": true, "s": true}

// Signed is a signature a domain publishes for one build of a named file:
// where the build is, an envelope over its bytes, and whatever else the record
// says.
//
// The other tags are handed back as they are written. They are for whoever
// agrees on their meaning, such as a version and a platform by which to pick
// a build. The signature does not cover them: they are to be trusted as far
// as the record itself is, which is as far as the zone it was read from.
type Signed struct {
	URI      string    `json:"uri"`
	Envelope *Envelope `json:"envelope"`
	// Tags holds every tag of the record that is not one of opki's own.
	Tags map[string]string `json:"tags"`
}

// value returns the record's value: opki's tags in a fixed order, then the
// others by name.
func (s Signed) value() string {
	var out strings.Builder
	fmt.Fprintf(&out, "v=%s; k=sig; u=%s; alg=%s; id=%s; at=%s; d=%s; s=%s",
		recordVersion, s.URI, s.Envelope.Algorithm, s.Envelope.KeyID, formatTimestamp(s.Envelope.SignedAt),
		s.Envelope.Digest, base64.StdEncoding.EncodeToString(s.Envelope.Signature))
	names := make([]string, 0, len(s.Tags))
	for name := range s.Tags {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(&out, "; %s=%s", name, s.Tags[name])
	}
	return out.String()
}

// check checks that the record can be written and read back as itself.
func (s Signed) check() error {
	if s.Envelope == nil {
		return recordError("a signature record needs an envelope")
	}
	if why := checkURI(s.URI); why != "" {
		return recordError("%s", why)
	}
	for name, value := range s.Tags {
		named := len(name) >= 1 && len(name) <= 32 && name[0] >= 'a' && name[0] <= 'z'
		for i := 1; named && i < len(name); i++ {
			c := name[i]
			named = c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
		}
		if !named {
			return recordError("%q is not a tag name: use up to 32 lowercase letters, digits, '-' and '_', starting with a letter", name)
		}
		if signedTags[name] {
			return recordError("the tag %q is one of opki's own", name)
		}
		if value == "" || len(value) > 255 || !isTagText(value) {
			return recordError("the value of %q must be 1 to 255 visible ASCII characters, without ';'", name)
		}
	}
	return nil
}

// SignedRecords returns the record set that publishes the signatures over the
// builds of the file called name under authority. It fails if there are none,
// the name is not a label, or a record cannot be written.
func SignedRecords(authority Domain, name string, signed []Signed, ttl uint32) (TXTRRset, error) {
	if len(signed) == 0 {
		return TXTRRset{}, recordError("there are no signatures to publish")
	}
	seen := map[string]bool{}
	var values []string
	for _, one := range signed {
		if err := one.check(); err != nil {
			return TXTRRset{}, err
		}
		if value := one.value(); !seen[value] {
			seen[value] = true
			values = append(values, value)
		}
	}
	sort.Strings(values)
	recordName, err := SigName(authority, name)
	if err != nil {
		return TXTRRset{}, err
	}
	return TXTRRset{Name: recordName, TTL: ttl, Values: values}, nil
}

// ParseSigned reads the record set at a signature name: one entry per build,
// in a fixed order.
//
// A malformed signature record is an error. Values that are not signature
// records are ignored.
func ParseSigned(values []string) ([]Signed, error) {
	byValue := map[string]Signed{}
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
		if kind != "sig" {
			continue
		}
		for _, name := range []string{"u", "alg", "id", "at", "d", "s"} {
			if _, ok := tags[name]; !ok {
				return nil, recordError("signature record without %q", name)
			}
		}
		if why := checkURI(tags["u"]); why != "" {
			return nil, recordError("%s", why)
		}
		envelope := &Envelope{}
		if envelope.Algorithm, err = ParseAlgorithm(tags["alg"]); err != nil {
			return nil, recordError("signature record with an unknown algorithm")
		}
		if envelope.KeyID, err = ParseKeyID(tags["id"]); err != nil {
			return nil, recordError("signature record with a malformed id")
		}
		if envelope.SignedAt, ok = parseTimestamp(tags["at"]); !ok {
			return nil, recordError("signature record with a time that is not like 2026-12-14T15:04:05Z")
		}
		if envelope.Digest, err = ParseDigest(tags["d"]); err != nil {
			return nil, recordError("signature record with a malformed digest")
		}
		if envelope.Signature, err = base64.StdEncoding.DecodeString(tags["s"]); err != nil {
			return nil, recordError("signature record with a signature that is not base64")
		}
		one := Signed{URI: tags["u"], Envelope: envelope, Tags: map[string]string{}}
		for name, value := range tags {
			if !signedTags[name] {
				one.Tags[name] = value
			}
		}
		byValue[one.value()] = one
	}
	written := make([]string, 0, len(byValue))
	for value := range byValue {
		written = append(written, value)
	}
	sort.Strings(written)
	signed := make([]Signed, 0, len(written))
	for _, value := range written {
		signed = append(signed, byValue[value])
	}
	return signed, nil
}
