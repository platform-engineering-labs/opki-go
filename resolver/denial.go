package resolver

import (
	"bytes"
	"context"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

// denialResult is what a validated negative response established.
type denialResult struct {
	// unsigned: the response carries no proof because the zone is provably unsigned.
	unsigned bool
	// optOut: the name falls in an NSEC3 opt-out span, so an unsigned
	// delegation may exist there.
	optOut bool
	// delegation: the name is a delegation point without DS records (only for DS queries).
	delegation bool
	// ttl is how long the proof may be kept.
	ttl uint32
}

func hasType(bitmap []uint16, t uint16) bool { return slices.Contains(bitmap, t) }

// wireLabels returns a name's labels in wire form, lowercased, root last omitted.
func wireLabels(name string) [][]byte {
	buf := make([]byte, 256)
	n, err := dns.PackDomainName(dns.Fqdn(name), buf, 0, nil, false)
	if err != nil {
		return nil
	}
	var labels [][]byte
	for off := 0; off < n; {
		size := int(buf[off])
		if size == 0 {
			break
		}
		labels = append(labels, bytes.ToLower(buf[off+1:off+1+size]))
		off += 1 + size
	}
	return labels
}

// compareCanonical orders names as RFC 4034 section 6.1 does: by label, from
// the rightmost, as lowercase octet strings.
func compareCanonical(a, b string) int {
	la, lb := wireLabels(a), wireLabels(b)
	for i, j := len(la)-1, len(lb)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if c := bytes.Compare(la[i], lb[j]); c != 0 {
			return c
		}
	}
	return len(la) - len(lb)
}

// nsecCovers reports whether name falls strictly between an NSEC's owner and
// its next name, allowing for the last NSEC in a zone wrapping to the apex.
func nsecCovers(nsec *dns.NSEC, name string) bool {
	owner, next := nsec.Hdr.Name, nsec.NextDomain
	afterOwner := compareCanonical(name, owner) > 0
	beforeNext := compareCanonical(name, next) < 0
	if compareCanonical(owner, next) >= 0 { // the last record in the zone
		return afterOwner || beforeNext
	}
	return afterOwner && beforeNext
}

// commonAncestor returns the longest name that is an ancestor of, or equal to, both.
func commonAncestor(a, b string) string {
	la := dns.SplitDomainName(a)
	n := dns.CompareDomainName(a, b)
	if n == 0 {
		return "."
	}
	return dns.Fqdn(strings.Join(la[len(la)-n:], "."))
}

// isReferral reports whether a type bitmap is the parent's side of a zone cut:
// names at and below it belong to the child, so the record proves nothing about them.
func isReferral(bitmap []uint16) bool {
	return hasType(bitmap, dns.TypeNS) && !hasType(bitmap, dns.TypeSOA)
}

// denial validates the NSEC or NSEC3 records in a negative response and works
// out what they prove about (name, qtype).
func (v *validator) denial(ctx context.Context, msg *dns.Msg, name string, qtype uint16) (denialResult, error) {
	authority := collect(msg.Ns)
	var nsecs []*dns.NSEC
	var nsec3s []*dns.NSEC3
	ttl := ^uint32(0)
	zone := ""
	for owner, types := range authority {
		for _, t := range []uint16{dns.TypeNSEC, dns.TypeNSEC3} {
			set := types[t]
			if set == nil || len(set.rrs) == 0 {
				continue
			}
			properAncestorOf := ""
			if qtype == dns.TypeDS {
				properAncestorOf = name
			}
			setTTL, signer, insecure, err := v.verifyProof(ctx, owner, name, set, properAncestorOf)
			if err != nil {
				return denialResult{}, err
			}
			if insecure {
				return denialResult{unsigned: true, ttl: 300}, nil
			}
			if zone != "" && zone != signer {
				return denialResult{}, bogus(name, "the denial is signed by more than one zone")
			}
			zone = signer
			ttl = min(ttl, setTTL)
			for _, rr := range set.rrs {
				switch r := rr.(type) {
				case *dns.NSEC:
					nsecs = append(nsecs, r)
				case *dns.NSEC3:
					nsec3s = append(nsec3s, r)
				}
			}
		}
	}

	switch {
	case len(nsecs) > 0 && len(nsec3s) > 0:
		return denialResult{}, bogus(name, "the denial mixes NSEC and NSEC3")
	case len(nsecs) > 0:
		result, err := nsecDenial(nsecs, name, qtype)
		result.ttl = ttl
		return result, err
	case len(nsec3s) > 0:
		result, err := nsec3Denial(nsec3s, zone, name, qtype)
		result.ttl = ttl
		return result, err
	}
	// no proof at all: acceptable only where the zone is provably unsigned
	insecure, err := v.provablyInsecure(ctx, name, qtype != dns.TypeDS)
	if err != nil {
		return denialResult{}, err
	}
	if insecure {
		return denialResult{unsigned: true, ttl: 300}, nil
	}
	return denialResult{}, bogus(name, "nothing proves that the record does not exist")
}

// verifyProof validates one NSEC or NSEC3 record set. The zone that signed it
// has to enclose the name the proof is about: a proof replayed from another
// zone says nothing about this one.
func (v *validator) verifyProof(ctx context.Context, owner, enclosed string, set *rrset, properAncestorOf string) (uint32, string, bool, error) {
	ttl, signer, insecure, err := v.verifyRRset(ctx, owner, set, properAncestorOf)
	if err != nil || insecure {
		return ttl, signer, insecure, err
	}
	if !dns.IsSubDomain(signer, enclosed) {
		return 0, "", false, bogus(enclosed, "the denial comes from %s, which does not contain the name", signer)
	}
	return ttl, signer, false, nil
}

// noData interprets a record that matches the name exactly.
func noData(bitmap []uint16, name string, qtype uint16) (denialResult, error) {
	if hasType(bitmap, qtype) || hasType(bitmap, dns.TypeCNAME) {
		return denialResult{}, bogus(name, "the denial says the record exists")
	}
	if qtype == dns.TypeDS {
		switch {
		case hasType(bitmap, dns.TypeSOA):
			return denialResult{}, bogus(name, "the denial of a DS record comes from the child zone")
		case hasType(bitmap, dns.TypeNS):
			return denialResult{delegation: true}, nil
		}
		return denialResult{}, nil
	}
	if isReferral(bitmap) {
		return denialResult{}, bogus(name, "the denial comes from the parent side of a zone cut")
	}
	return denialResult{}, nil
}

func nsecDenial(nsecs []*dns.NSEC, name string, qtype uint16) (denialResult, error) {
	for _, nsec := range nsecs {
		if dns.CanonicalName(nsec.Hdr.Name) == name {
			return noData(nsec.TypeBitMap, name, qtype)
		}
	}
	// the name does not exist: one record must cover it...
	var cover *dns.NSEC
	for _, nsec := range nsecs {
		if nsecCovers(nsec, name) {
			cover = nsec
			break
		}
	}
	if cover == nil {
		return denialResult{}, bogus(name, "no NSEC record covers the name")
	}
	owner := dns.CanonicalName(cover.Hdr.Name)
	if owner != name && dns.IsSubDomain(owner, name) && (isReferral(cover.TypeBitMap) || hasType(cover.TypeBitMap, dns.TypeDNAME)) {
		return denialResult{}, bogus(name, "the covering NSEC is the parent side of a zone cut")
	}
	if qtype == dns.TypeDS {
		// no wildcard can supply a DS record
		return denialResult{}, nil
	}
	// ...and no wildcard may stand in for it
	encloser := commonAncestor(name, owner)
	if other := commonAncestor(name, cover.NextDomain); dns.CountLabel(other) > dns.CountLabel(encloser) {
		encloser = other
	}
	wildcard := "*." + encloser
	if encloser == "." {
		wildcard = "*."
	}
	for _, nsec := range nsecs {
		if dns.CanonicalName(nsec.Hdr.Name) == wildcard {
			if hasType(nsec.TypeBitMap, qtype) || hasType(nsec.TypeBitMap, dns.TypeCNAME) {
				return denialResult{}, bogus(name, "a wildcard supplies the record")
			}
			return denialResult{}, nil
		}
		if nsecCovers(nsec, wildcard) {
			return denialResult{}, nil
		}
	}
	return denialResult{}, bogus(name, "nothing proves that no wildcard matches the name")
}

func nsec3Denial(nsec3s []*dns.NSEC3, zone, name string, qtype uint16) (denialResult, error) {
	first := nsec3s[0]
	for _, n := range nsec3s {
		switch {
		case n.Hash != dns.SHA1:
			return denialResult{}, bogus(name, "unknown NSEC3 hash algorithm")
		case n.Iterations > maxNSEC3Iterations:
			return denialResult{}, bogus(name, "NSEC3 iteration count %d is too high", n.Iterations)
		case n.Hash != first.Hash || n.Iterations != first.Iterations || n.Salt != first.Salt:
			return denialResult{}, bogus(name, "the NSEC3 records disagree about their parameters")
		case dns.CanonicalName(n.Hdr.Name) == zone || !dns.IsSubDomain(zone, n.Hdr.Name):
			return denialResult{}, bogus(name, "an NSEC3 record is outside the signing zone")
		}
	}
	match := func(n string) *dns.NSEC3 {
		for _, r := range nsec3s {
			if r.Match(n) {
				return r
			}
		}
		return nil
	}
	cover := func(n string) *dns.NSEC3 {
		for _, r := range nsec3s {
			if r.Cover(n) {
				return r
			}
		}
		return nil
	}

	if exact := match(name); exact != nil {
		return noData(exact.TypeBitMap, name, qtype)
	}
	// closest encloser proof: the longest ancestor that exists, with the next name
	// towards the query proven absent
	labels := dns.SplitDomainName(name)
	for i := 1; i <= len(labels); i++ {
		encloser := dns.Fqdn(strings.Join(labels[i:], "."))
		if !dns.IsSubDomain(zone, encloser) {
			break
		}
		at := match(encloser)
		if at == nil {
			continue
		}
		if isReferral(at.TypeBitMap) || hasType(at.TypeBitMap, dns.TypeDNAME) {
			return denialResult{}, bogus(name, "the closest encloser is the parent side of a zone cut")
		}
		nextCloser := dns.Fqdn(strings.Join(labels[i-1:], "."))
		covering := cover(nextCloser)
		if covering == nil {
			return denialResult{}, bogus(name, "no NSEC3 record covers the next closer name")
		}
		if covering.Flags&1 != 0 {
			// opt-out: an unsigned delegation may exist in this span
			return denialResult{optOut: true}, nil
		}
		if qtype == dns.TypeDS {
			return denialResult{}, nil
		}
		wildcard := "*." + encloser
		if w := match(wildcard); w != nil {
			if hasType(w.TypeBitMap, qtype) || hasType(w.TypeBitMap, dns.TypeCNAME) {
				return denialResult{}, bogus(name, "a wildcard supplies the record")
			}
			return denialResult{}, nil
		}
		if cover(wildcard) != nil {
			return denialResult{}, nil
		}
		return denialResult{}, bogus(name, "nothing proves that no wildcard matches the name")
	}
	return denialResult{}, bogus(name, "the NSEC3 records do not prove a closest encloser")
}
